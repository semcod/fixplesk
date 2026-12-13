"""Read-only filesystem health checks: ro-remounts, disk/inode exhaustion, deleted open files, OOM."""
from __future__ import annotations

import re
from pathlib import Path

from ..security import redact
from ..transport import Runner
from ._exec import JOURNALCTL_CANDIDATES, is_live_root, resolve_bin, safe_run
from .models import RescueFinding

_CRITICAL_MOUNTS = frozenset({"/", "/var", "/etc", "/tmp", "/var/www", "/var/log"})
_DF_PCT_RE = re.compile(r"^(\S+)\s+\S+\s+\d+\s+\d+\s+\d+\s+(\d+)%\s+(\S+)$")
_DF_INODE_RE = re.compile(r"^(\S+)\s+\d+\s+\d+\s+\d+\s+(\d+)%\s+(\S+)$")


def inspect_proc_mounts(content: str) -> list[RescueFinding]:
    """Detect critical filesystems mounted read-only (common after EXT4/XFS I/O errors)."""
    findings: list[RescueFinding] = []
    ro_mounts: list[str] = []
    for raw in content.splitlines():
        parts = raw.split()
        if len(parts) < 4:
            continue
        dev, mount, fstype, opts = parts[0], parts[1], parts[2], parts[3].split(",")
        if fstype in {"squashfs", "tmpfs", "proc", "sysfs", "cgroup2"}:
            continue
        if mount in _CRITICAL_MOUNTS and "ro" in opts:
            ro_mounts.append(f"{mount} ({dev}, {fstype})")
    if ro_mounts:
        findings.append(RescueFinding(
            id="fs-readonly-mount",
            area="filesystem",
            severity="critical",
            title=f"System plików zamontowany tylko do odczytu (ro): {ro_mounts}",
            detail="Przy montowaniu read-only systemd, sshd, MariaDB i Plesk nie mogą zapisać plików PID ani logów.",
            evidence={"mounts": ro_mounts},
            suggested_commands=["grep ' ro[, ]' /proc/mounts", "dmesg -T | tail -n 50", "fsck -f <urządzenie> (z Rescue OS)"],
        ))
    return findings


def inspect_df_usage(stdout: str, *, inode_mode: bool = False) -> list[RescueFinding]:
    """Parse ``df -PT`` or ``df -Pi`` output for >=90% / >=95% capacity alerts."""
    findings: list[RescueFinding] = []
    pattern = _DF_INODE_RE if inode_mode else _DF_PCT_RE
    for raw in stdout.splitlines()[1:]:
        m = pattern.match(raw.strip())
        if not m:
            continue
        dev, pct, mount = m.group(1), int(m.group(2)), m.group(3)
        if dev in {"tmpfs", "devtmpfs"} or mount.startswith("/snap"):
            continue
        if pct >= 90:
            kind = "inodów" if inode_mode else "miejsca na dysku"
            fid = f"fs-inode-exhausted:{mount}" if inode_mode else f"fs-disk-full:{mount}"
            findings.append(RescueFinding(
                id=fid,
                area="filesystem",
                severity="critical" if pct >= 95 else "warning",
                title=f"Krytyczne zużycie {kind} na {mount}: {pct}%",
                detail=f"Partycja {mount} ({dev}) ma zajęte {pct}% {kind}, co blokuje start demonów i logowanie.",
                evidence={"mount": mount, "percent": pct, "inodes": inode_mode},
                suggested_commands=(
                    ["find /var /tmp -xdev -printf '%h\\n' | sort | uniq -c | sort -rn | head -n 20"]
                    if inode_mode
                    else ["fixplesk hygiene analyze --format markdown", f"ncdu -x {mount}"]
                ),
            ))
    return findings


def inspect_kernel_messages(stdout: str) -> list[RescueFinding]:
    """Scan dmesg/journalctl -k for OOM kills and storage/FS errors."""
    findings: list[RescueFinding] = []
    oom_lines = [str(redact(line)) for line in stdout.splitlines() if "out of memory" in line.lower() or "killed process" in line.lower()]
    io_lines = [
        str(redact(line))
        for line in stdout.splitlines()
        if any(tok in line.lower() for tok in ("i/o error", "ext4-fs error", "xfs_error", "remounting filesystem read-only"))
    ]
    if oom_lines:
        findings.append(RescueFinding(
            id="fs-kernel-oom-killer",
            area="filesystem",
            severity="critical",
            title="Jądro uruchomiło OOM-Killera (brak pamięci RAM/swap)",
            detail="Procesy systemowe były zabijane z powodu wyczerpania pamięci operacyjnej.",
            evidence={"sample": oom_lines[-5:]},
            suggested_commands=["free -h", "ps aux --sort=-%mem | head -n 15"],
        ))
    if io_lines:
        findings.append(RescueFinding(
            id="fs-kernel-io-errors",
            area="filesystem",
            severity="critical",
            title="Jądro zgłasza błędy I/O lub systemu plików",
            detail="Błędy dysku/FS w logu jądra często powodują przemontowanie partycji w read-only.",
            evidence={"sample": io_lines[-5:]},
            suggested_commands=["smartctl -H /dev/sda", "journalctl -k -n 60 --no-pager"],
        ))
    return findings


def diagnose_filesystem(
    runner: Runner | None,
    *,
    root: Path = Path("/"),
) -> tuple[list[RescueFinding], list[str]]:
    """Inspect mounts, disk/inode capacity, unlinked open files, and kernel OOM/I/O events."""
    findings: list[RescueFinding] = []
    gaps: list[str] = []

    mounts_file = root / "proc" / "mounts"
    if mounts_file.is_file():
        try:
            findings.extend(inspect_proc_mounts(mounts_file.read_text(encoding="utf-8", errors="replace")))
        except OSError as exc:
            gaps.append(f"/proc/mounts: {redact(str(exc))}")

    if not is_live_root(root) or runner is None:
        return findings, gaps

    df_bin = resolve_bin(("/usr/bin/df", "/bin/df"))
    if df_bin:
        res_pt = safe_run(runner, [df_bin, "-PT"], label="df -PT", gaps=gaps)
        if res_pt is not None and res_pt.returncode == 0:
            findings.extend(inspect_df_usage(res_pt.stdout, inode_mode=False))
        res_pi = safe_run(runner, [df_bin, "-Pi"], label="df -Pi", gaps=gaps)
        if res_pi is not None and res_pi.returncode == 0:
            findings.extend(inspect_df_usage(res_pi.stdout, inode_mode=True))
    else:
        gaps.append("df: brak binarki df")

    lsof_bin = resolve_bin(("/usr/bin/lsof", "/sbin/lsof", "/usr/sbin/lsof"))
    if lsof_bin:
        res_lsof = safe_run(runner, [lsof_bin, "+L1"], label="lsof +L1", gaps=gaps)
        if res_lsof is not None and res_lsof.returncode == 0:
            deleted = [line for line in res_lsof.stdout.splitlines()[1:] if line.strip()]
            if len(deleted) >= 5:
                findings.append(RescueFinding(
                    id="fs-deleted-open-files",
                    area="filesystem",
                    severity="warning",
                    title=f"Wykryto {len(deleted)} otwartych, lecz usuniętych plików (lsof +L1)",
                    detail="Usunięte pliki logów nadal trzymane przez działające procesy blokują zwrot miejsca na dysku do czasu restartu tych usług.",
                    evidence={"sample": [str(redact(x)) for x in deleted[:8]]},
                    suggested_commands=["lsof +L1 | head -n 30"],
                ))

    jnl_bin = resolve_bin(JOURNALCTL_CANDIDATES)
    dmesg_bin = resolve_bin(("/usr/bin/dmesg", "/bin/dmesg"))
    k_stdout = ""
    if jnl_bin:
        res_k = safe_run(runner, [jnl_bin, "-k", "-n", "80", "--no-pager"], label="journalctl -k", gaps=gaps)
        if res_k is not None and res_k.returncode == 0:
            k_stdout = res_k.stdout
    elif dmesg_bin:
        res_d = safe_run(runner, [dmesg_bin, "-T"], label="dmesg -T", gaps=gaps)
        if res_d is not None and res_d.returncode == 0:
            k_stdout = "\n".join(res_d.stdout.splitlines()[-80:])
    if k_stdout:
        findings.extend(inspect_kernel_messages(k_stdout))

    return findings, gaps
