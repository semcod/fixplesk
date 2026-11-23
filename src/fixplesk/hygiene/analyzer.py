"""Read-only post-install & SSH Plesk storage hygiene analyzer."""
from __future__ import annotations

import re
import shlex
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Literal

from pydantic import Field

from ..config import CommandsConfig, Config, Principal, SSHConfig
from ..errors import ConfigurationError
from ..models import Model
from ..transport import LocalRunner, Runner, SSHRunner
from .urtlog_bridge import UrtLogBridge, sha256_json

ARCHIVE_EXTS = (".tar", ".tar.gz", ".tgz", ".zip", ".tzst", ".sql", ".sql.gz")


class DiskStatus(Model):
    mount: str
    filesystem: str = ""
    total_bytes: int = 0
    used_bytes: int = 0
    avail_bytes: int = 0
    used_percent: int = 0


class HygieneFinding(Model):
    finding_id: str
    category: str
    severity: Literal["info", "warning", "critical"]
    title: str
    detail: str
    path: str = ""
    bytes_used: int = 0


class HygieneAction(Model):
    action_id: str
    category: Literal[
        "staging_cleanup",
        "old_release_cleanup",
        "old_db_backup_cleanup",
        "journal_vacuum",
        "apt_clean",
        "nested_archive_cleanup",
        "plesk_dump_delete",
    ]
    risk: Literal["low", "medium", "high"]
    safe_auto: bool = False
    reclaim_bytes: int = 0
    description: str
    target_paths: list[str] = Field(default_factory=list)
    dump_spec: str = ""
    sole_backup: bool = False
    journal_max_mb: int = 150
    command_preview: str = ""


class HygieneReport(Model):
    schema_version: int = 1
    generated_at: str
    host: str
    transport: Literal["local", "ssh"]
    domain: str | None = None
    vhosts_root: str = "/var/www/vhosts"
    active_www_root: str = ""
    active_storage_target: str = ""
    protected_paths: list[str] = Field(default_factory=list)
    disk: DiskStatus
    findings: list[HygieneFinding] = Field(default_factory=list)
    actions: list[HygieneAction] = Field(default_factory=list)
    total_reclaimable_bytes: int = 0
    safe_reclaimable_bytes: int = 0


def make_ssh_runner_from_target(
    ssh_target: str,
    *,
    port: int = 22,
    identity_file: Path | None = None,
    known_hosts: Path | None = None,
    timeout: int = 60,
) -> tuple[Runner, str]:
    """Build a strict SSHRunner (BatchMode=yes, StrictHostKeyChecking=yes) from user@host."""
    if "@" not in ssh_target:
        raise ConfigurationError("Opcja --ssh wymaga formatu uzytkownik@host (np. root@serwer.pl)")
    user, host = ssh_target.split("@", 1)
    ssh_cfg = SSHConfig(host=host, user=user, port=port, identity_file=identity_file, known_hosts=known_hosts)
    cfg = Config(
        principal=Principal(id=f"ssh:{user}", role="admin", tenant_id=host),
        ssh=ssh_cfg,
        commands=CommandsConfig(timeout=timeout),
    )
    return SSHRunner(cfg, LocalRunner(timeout=timeout)), host


def _parse_df_b1(stdout: str) -> DiskStatus:
    lines = [line.strip() for line in stdout.splitlines() if line.strip()]
    for line in lines[1:]:
        parts = line.split()
        if len(parts) >= 6:
            try:
                total = int(parts[1])
                used = int(parts[2])
                avail = int(parts[3])
                pct = int(parts[4].rstrip("%"))
                mount = parts[5]
                return DiskStatus(
                    mount=mount,
                    filesystem=parts[0],
                    total_bytes=total,
                    used_bytes=used,
                    avail_bytes=avail,
                    used_percent=pct,
                )
            except ValueError:
                continue
    return DiskStatus(mount="/")


def _parse_journal_bytes(stdout: str) -> int:
    m = re.search(r"([0-9]+(?:\.[0-9]+)?)\s*([KMGT]?)\b", stdout)
    if not m:
        return 0
    val = float(m.group(1))
    unit = m.group(2).upper()
    mult = {"": 1, "K": 1024, "M": 1024**2, "G": 1024**3, "T": 1024**4}.get(unit, 1)
    return int(val * mult)


def _parse_du_lines(stdout: str) -> list[tuple[int, str]]:
    items: list[tuple[int, str]] = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split("\t", 1)
        if len(parts) != 2:
            parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        try:
            items.append((int(parts[0]), parts[1].strip()))
        except ValueError:
            continue
    return items


def _release_sort_key(name: str) -> tuple[int, tuple[int, ...], str]:
    m = re.search(r"-v(\d+)(?:\.(\d+))?(?:\.(\d+))?", name)
    if not m:
        return (0, (), name)
    nums = tuple(int(g) for g in m.groups() if g is not None)
    return (1, nums, name)


def _safe_run(runner: Runner, argv: list[str]) -> str:
    try:
        res = runner.run(argv)
        return res.stdout if res.returncode == 0 else ""
    except Exception:
        return ""


def _human(n: int) -> str:
    val = float(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if val < 1024 or unit == "TiB":
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024
    return f"{n} B"


def analyze_storage(
    runner: Runner,
    *,
    domain: str | None = None,
    vhosts_root: str = "/var/www/vhosts",
    keep_releases: int = 1,
    keep_backups: int = 3,
    min_archive_mb: int = 200,
    journal_max_mb: int = 150,
    host_label: str = "local",
    transport: Literal["local", "ssh"] = "local",
    bridge: UrtLogBridge | None = None,
) -> HygieneReport:
    """Inspect Plesk host storage locally or via SSH without modifying any files."""
    vroot = str(PurePosixPath(vhosts_root))
    if not vroot.startswith("/") or ".." in PurePosixPath(vroot).parts:
        raise ConfigurationError("Nieprawidłowa ścieżka vhosts_root")

    findings: list[HygieneFinding] = []
    actions: list[HygieneAction] = []
    protected: list[str] = []

    # 1. Disk usage
    df_out = _safe_run(runner, ["/bin/df", "-B1", "/"])
    disk = _parse_df_b1(df_out)
    if disk.used_percent >= 90:
        findings.append(HygieneFinding(
            finding_id="disk-critical",
            category="disk",
            severity="critical",
            title=f"Krytyczna zajętość dysku ({disk.used_percent}%)",
            detail=f"Partycja {disk.mount} ({disk.filesystem}): zajęte {_human(disk.used_bytes)}, wolne {_human(disk.avail_bytes)}.",
            path=disk.mount,
            bytes_used=disk.used_bytes,
        ))
    elif disk.used_percent >= 80:
        findings.append(HygieneFinding(
            finding_id="disk-warning",
            category="disk",
            severity="warning",
            title=f"Wysoka zajętość dysku ({disk.used_percent}%)",
            detail=f"Partycja {disk.mount}: wolne {_human(disk.avail_bytes)}.",
            path=disk.mount,
            bytes_used=disk.used_bytes,
        ))

    # 2. Domain post-install release / staging / DB backup analysis
    active_www_root = ""
    active_storage_target = ""
    if domain:
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}", domain):
            raise ConfigurationError("Nieprawidłowa nazwa domeny")
        vhost_dir = f"{vroot}/{domain}"
        sql = f"SELECT h.www_root FROM hosting h JOIN domains d ON d.id=h.dom_id WHERE d.name='{domain}'"
        plesk_out = _safe_run(runner, ["/usr/sbin/plesk", "db", "-Ne", sql]).strip()
        active_www_root = plesk_out.splitlines()[0].strip() if plesk_out else ""
        active_release_dir = ""
        if active_www_root:
            protected.append(active_www_root)
            p_www = PurePosixPath(active_www_root)
            if p_www.name == "public":
                active_release_dir = str(p_www.parent)
                protected.append(active_release_dir)
                storage_link = f"{active_release_dir}/storage"
                resolved = _safe_run(runner, ["/usr/bin/readlink", "-f", storage_link]).strip()
                if resolved:
                    active_storage_target = resolved
                    protected.append(resolved)
                    protected.append(str(PurePosixPath(resolved).parent))

        # Inspect staging dirs and versioned release dirs inside vhost_dir (directories only)
        probe_script = (
            f"for d in {shlex.quote(vhost_dir)}/*-app-v* {shlex.quote(vhost_dir)}/.*-stage* "
            f"{shlex.quote(vhost_dir)}/.*-staging* {shlex.quote(vhost_dir)}/.telemonit-*; do "
            "[ -d \"$d\" ] && [ ! -L \"$d\" ] && du -sb \"$d\"; done 2>/dev/null || true"
        )
        du_entries = _parse_du_lines(_safe_run(runner, ["/bin/sh", "-c", probe_script]))
        staging_paths: list[tuple[int, str]] = []
        release_paths: list[tuple[int, str]] = []
        for size_b, p in du_entries:
            base = PurePosixPath(p).name
            if base.startswith("."):
                staging_paths.append((size_b, p))
            elif "-app-v" in base:
                release_paths.append((size_b, p))

        if staging_paths:
            total_stg = sum(s for s, _ in staging_paths)
            paths = [p for _, p in staging_paths]
            findings.append(HygieneFinding(
                finding_id="vhost-staging-leftovers",
                category="staging",
                severity="warning",
                title=f"Pozostałe katalogi stagingowe w {domain} ({len(paths)})",
                detail=f"Zajmują {_human(total_stg)}. Bezpieczne do usunięcia po zakończonym wdrożeniu.",
                path=vhost_dir,
                bytes_used=total_stg,
            ))
            actions.append(HygieneAction(
                action_id=f"clean-staging-{domain}",
                category="staging_cleanup",
                risk="low",
                safe_auto=True,
                reclaim_bytes=total_stg,
                description=f"Usuń {len(paths)} pozostałych katalogów stagingowych w {vhost_dir}",
                target_paths=paths,
                command_preview="rm -rf " + " ".join(shlex.quote(p) for p in paths),
            ))

        if release_paths:
            # Never touch active release; keep newest `keep_releases` rollback releases
            non_active = [(s, p) for s, p in release_paths if p != active_release_dir]
            non_active.sort(key=lambda item: _release_sort_key(PurePosixPath(item[1]).name), reverse=True)
            to_keep = non_active[: max(0, keep_releases)]
            for _, kp in to_keep:
                protected.append(kp)
            obsolete = non_active[max(0, keep_releases) :]
            if obsolete:
                total_rel = sum(s for s, _ in obsolete)
                paths = [p for _, p in obsolete]
                findings.append(HygieneFinding(
                    finding_id="vhost-old-releases",
                    category="releases",
                    severity="warning",
                    title=f"Stare katalogi wydań w {domain} ({len(paths)} do usunięcia)",
                    detail=f"Zajmują {_human(total_rel)} (zachowano aktywne wydanie i {len(to_keep)} wydanie rollback).",
                    path=vhost_dir,
                    bytes_used=total_rel,
                ))
                actions.append(HygieneAction(
                    action_id=f"clean-releases-{domain}",
                    category="old_release_cleanup",
                    risk="low",
                    safe_auto=True,
                    reclaim_bytes=total_rel,
                    description=f"Usuń {len(paths)} starszych wydań w {vhost_dir} (zachowując aktywne + {len(to_keep)} rollback)",
                    target_paths=paths,
                    command_preview="rm -rf " + " ".join(shlex.quote(p) for p in paths),
                ))

        # Pre-upgrade DB backups inside storage/private
        if active_storage_target:
            priv = f"{active_storage_target}/private"
            bkp_probe = f"du -sb {shlex.quote(priv)}/*-pre-v*.sqlite 2>/dev/null || true"
            bkps = _parse_du_lines(_safe_run(runner, ["/bin/sh", "-c", bkp_probe]))
            if len(bkps) > keep_backups:
                bkps.sort(key=lambda item: PurePosixPath(item[1]).name, reverse=True)
                old_bkps = bkps[max(1, keep_backups) :]
                total_bkp = sum(s for s, _ in old_bkps)
                paths = [p for _, p in old_bkps]
                findings.append(HygieneFinding(
                    finding_id="vhost-old-db-backups",
                    category="db_backups",
                    severity="info",
                    title=f"Starsze kopie SQLite pre-upgrade w {domain} ({len(paths)})",
                    detail=f"Zajmują {_human(total_bkp)} (zachowano żywą bazę i {keep_backups} najnowsze kopie).",
                    path=priv,
                    bytes_used=total_bkp,
                ))
                actions.append(HygieneAction(
                    action_id=f"clean-db-backups-{domain}",
                    category="old_db_backup_cleanup",
                    risk="low",
                    safe_auto=True,
                    reclaim_bytes=total_bkp,
                    description=f"Usuń {len(paths)} starszych kopii pre-upgrade SQLite z {priv}",
                    target_paths=paths,
                    command_preview="rm -f " + " ".join(shlex.quote(p) for p in paths),
                ))

    # 3. Systemd journal & APT cache
    j_out = _safe_run(runner, ["/usr/bin/journalctl", "--disk-usage"])
    j_bytes = _parse_journal_bytes(j_out)
    j_limit = journal_max_mb * 1024 * 1024
    if j_bytes > j_limit:
        reclaim_j = j_bytes - j_limit
        findings.append(HygieneFinding(
            finding_id="systemd-journal-bloat",
            category="journal",
            severity="info",
            title=f"Rozrośnięty dziennik systemd ({_human(j_bytes)})",
            detail=f"Można bezpiecznie przyciąć do {journal_max_mb} MiB (zwolni ~{_human(reclaim_j)}).",
            path="/var/log/journal",
            bytes_used=j_bytes,
        ))
        actions.append(HygieneAction(
            action_id="vacuum-journal",
            category="journal_vacuum",
            risk="low",
            safe_auto=True,
            reclaim_bytes=reclaim_j,
            description=f"Przytnij journald do {journal_max_mb}M",
            journal_max_mb=journal_max_mb,
            command_preview=f"/usr/bin/journalctl --vacuum-size={journal_max_mb}M",
        ))

    apt_du = _parse_du_lines(_safe_run(runner, ["/usr/bin/du", "-sb", "/var/cache/apt/archives"]))
    if apt_du and apt_du[0][0] > 50 * 1024 * 1024:
        apt_bytes = apt_du[0][0]
        findings.append(HygieneFinding(
            finding_id="apt-cache-bloat",
            category="apt_cache",
            severity="info",
            title=f"Cache pakietów APT ({_human(apt_bytes)})",
            detail="Pobrane archiwa .deb można bezpiecznie wyczyścić przez apt-get clean.",
            path="/var/cache/apt/archives",
            bytes_used=apt_bytes,
        ))
        actions.append(HygieneAction(
            action_id="clean-apt-cache",
            category="apt_clean",
            risk="low",
            safe_auto=True,
            reclaim_bytes=apt_bytes,
            description="Wyczyść cache pakietów /var/cache/apt/archives",
            command_preview="/usr/bin/apt-get clean",
        ))

    # 4. Oversized nested backup archives inside /var/www/vhosts (the 56 GiB telemon.it trap!)
    archive_cmd = (
        f"find {shlex.quote(vroot)} -maxdepth 4 -type f -size +{int(min_archive_mb)}M "
        r"\( -name '*.tar' -o -name '*.tar.gz' -o -name '*.tgz' -o -name '*.zip' -o -name '*.tzst' -o -name '*.sql' \) "
        "-printf '%s\t%p\n' 2>/dev/null | sort -nr | head -n 20"
    )
    nested_archives = _parse_du_lines(_safe_run(runner, ["/bin/sh", "-c", archive_cmd]))
    for idx, (size_b, path) in enumerate(nested_archives, start=1):
        findings.append(HygieneFinding(
            finding_id=f"nested-archive-{idx}",
            category="nested_archive",
            severity="critical" if size_b >= 5 * 1024**3 else "warning",
            title=f"Duże archiwum wewnątrz vhosta ({_human(size_b)})",
            detail=f"Plik {path} zajmuje {_human(size_b)} i może być dodatkowo duplikowany przez kopie Pleska.",
            path=path,
            bytes_used=size_b,
        ))
        actions.append(HygieneAction(
            action_id=f"delete-nested-archive-{idx}",
            category="nested_archive_cleanup",
            risk="high",
            safe_auto=False,
            reclaim_bytes=size_b,
            description=f"Usuń duże archiwum {path} ({_human(size_b)}) — wymaga jawnego zatwierdzenia operatora",
            target_paths=[path],
            command_preview=f"rm -f {shlex.quote(path)}",
        ))

    # 5. Plesk dumps inventory (/var/lib/psa/dumps)
    dumps_xml_out = _safe_run(
        runner,
        ["/bin/sh", "-c", "ls -1t /var/lib/psa/dumps/backup_info_*.xml 2>/dev/null || true"],
    )
    dump_xmls = [PurePosixPath(x.strip()).name for x in dumps_xml_out.splitlines() if x.strip()]
    dumps_du = _parse_du_lines(_safe_run(runner, ["/usr/bin/du", "-sb", "/var/lib/psa/dumps"]))
    dumps_bytes = dumps_du[0][0] if dumps_du else 0
    if dump_xmls and dumps_bytes >= 500 * 1024 * 1024:
        sole = len(dump_xmls) == 1
        findings.append(HygieneFinding(
            finding_id="plesk-dumps-usage",
            category="plesk_dumps",
            severity="warning" if not sole else "info",
            title=f"Lokalne kopie Pleska w /var/lib/psa/dumps ({_human(dumps_bytes)}, sztuk: {len(dump_xmls)})",
            detail=(
                "Na serwerze istnieje tylko jedna lokalna kopia — usunięcie wymaga --allow-sole-backup i --approve-high-risk."
                if sole
                else f"Znaleziono {len(dump_xmls)} kopii lokalnych; starsze można usunąć przez pmm-ras --delete-dump."
            ),
            path="/var/lib/psa/dumps",
            bytes_used=dumps_bytes,
        ))
        # Offer oldest dump(s) for explicit operator deletion
        targets_to_offer = dump_xmls if sole else dump_xmls[1:]
        for idx, xml_name in enumerate(targets_to_offer, start=1):
            actions.append(HygieneAction(
                action_id=f"delete-plesk-dump-{idx}",
                category="plesk_dump_delete",
                risk="high",
                safe_auto=False,
                reclaim_bytes=dumps_bytes if sole else 0,
                description=(
                    f"Usuń {'jedyną ' if sole else 'starszą '}kopię Pleska {xml_name} przez pmm-ras --delete-dump"
                ),
                dump_spec=xml_name,
                sole_backup=sole,
                command_preview=f"/usr/local/psa/admin/bin/pmm-ras --delete-dump --dump-specification={shlex.quote(xml_name)} --session-path=/var/log/plesk/PMM",
            ))

    total_reclaim = sum(a.reclaim_bytes for a in actions)
    safe_reclaim = sum(a.reclaim_bytes for a in actions if a.safe_auto)

    report = HygieneReport(
        generated_at=datetime.now(timezone.utc).isoformat(),
        host=host_label,
        transport=transport,
        domain=domain,
        vhosts_root=vroot,
        active_www_root=active_www_root,
        active_storage_target=active_storage_target,
        protected_paths=sorted(set(protected)),
        disk=disk,
        findings=findings,
        actions=actions,
        total_reclaimable_bytes=total_reclaim,
        safe_reclaimable_bytes=safe_reclaim,
    )

    if bridge is not None:
        bridge.emit_event(
            operation="analyze",
            status="completed",
            stage="analyzed",
            summary=f"Hygiene analysis on {host_label} ({transport}): {len(findings)} findings, {len(actions)} actions, safe reclaim {_human(safe_reclaim)}.",
            payload={
                "host": host_label,
                "transport": transport,
                "domain": domain,
                "disk_used_percent": disk.used_percent,
                "disk_avail_bytes": disk.avail_bytes,
                "findings_count": len(findings),
                "actions_count": len(actions),
                "safe_reclaimable_bytes": safe_reclaim,
                "total_reclaimable_bytes": total_reclaim,
                "report_digest": sha256_json(report.model_dump(mode="json")),
            },
        )
        bridge.emit_access_audit(
            action="hygiene.analyze",
            target_urn=f"urn:uritime:plesk:{host_label}:storage",
            outcome="allow",
            reason=f"read-only analysis via {transport}",
        )
    return report
