"""Read-only system health checks: RAM/swap exhaustion, CPU load, NTP clock sync, MariaDB log, hung D-state tasks, and psa DB reachability."""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Sequence

from ..security import redact
from ..transport import Runner
from ._exec import is_live_root, resolve_bin, safe_run, tail_lines_redacted
from .models import RescueFinding

_MEM_LINE_RE = re.compile(r"^([A-Za-z0-9_()]+):\s+(\d+)\s+kB$")
_MYSQL_FATAL_TOKENS = (
    "innodb: database page corruption",
    "too many connections",
    "can't open and lock privilege tables",
    "mysqld: error",
    "marked as crashed",
    "got error 28",
)


def inspect_meminfo(content: str) -> list[RescueFinding]:
    """Detect low available RAM (<10%) or high swap exhaustion (>=85%) from /proc/meminfo."""
    values: dict[str, int] = {}
    for raw in content.splitlines():
        m = _MEM_LINE_RE.match(raw.strip())
        if m:
            values[m.group(1)] = int(m.group(2))

    findings: list[RescueFinding] = []
    mem_total = values.get("MemTotal", 0)
    mem_avail = values.get("MemAvailable", values.get("MemFree", 0))
    if mem_total > 0:
        avail_ratio = mem_avail / mem_total
        if avail_ratio < 0.10:
            findings.append(
                RescueFinding(
                    id="sys-memory-low",
                    area="system",
                    severity="critical" if avail_ratio < 0.05 else "warning",
                    title=f"Krytycznie niska dostępna pamięć RAM ({round(avail_ratio * 100, 1)}% wolne)",
                    detail=f"MemAvailable={mem_avail // 1024} MiB z MemTotal={mem_total // 1024} MiB — grozi OOM-Killerem.",
                    evidence={"mem_available_kib": mem_avail, "mem_total_kib": mem_total},
                    suggested_commands=["free -m", "ps aux --sort=-%mem | head -n 15"],
                )
            )

    swap_total = values.get("SwapTotal", 0)
    swap_free = values.get("SwapFree", 0)
    if swap_total > 0:
        swap_used_pct = ((swap_total - swap_free) / swap_total) * 100.0
        if swap_used_pct >= 85.0:
            findings.append(
                RescueFinding(
                    id="sys-swap-high",
                    area="system",
                    severity="warning",
                    title=f"Wysokie zużycie pamięci SWAP: {round(swap_used_pct, 1)}%",
                    detail="Silny swapping drastycznie spowalnia apache2/mariadb/php-fpm i wywołuje timeouty.",
                    evidence={"swap_used_percent": round(swap_used_pct, 1)},
                    suggested_commands=["free -m", "vmstat 1 5"],
                )
            )
    return findings


def inspect_loadavg(content: str, *, cpu_count: int = 1) -> list[RescueFinding]:
    """Detect excessive 1m/5m CPU/I/O load average from /proc/loadavg."""
    parts = content.strip().split()
    if len(parts) < 2:
        return []
    try:
        load_1m = float(parts[0])
        load_5m = float(parts[1])
    except ValueError:
        return []
    threshold = max(4.0, float(max(1, cpu_count)) * 2.0)
    if max(load_1m, load_5m) <= threshold:
        return []
    return [
        RescueFinding(
            id="sys-high-load",
            area="system",
            severity="warning" if load_1m < threshold * 2 else "critical",
            title=f"Wysokie obciążenie systemu load average: {load_1m:.2f} / {load_5m:.2f} (próg {threshold:.1f})",
            detail="Przeciążenie CPU lub I/O może blokować odpowiedzi SSH/HTTP i powodować przekroczenia timeoutów.",
            evidence={"load_1m": load_1m, "load_5m": load_5m, "cpu_count": cpu_count, "threshold": threshold},
            suggested_commands=["uptime", "top -b -n1 | head -n 20"],
        )
    ]


def inspect_timedatectl(stdout: str) -> list[RescueFinding]:
    """Flag unsynchronized NTP system clock that breaks TLS/ACME/OIDC validation."""
    if "NTPSynchronized=no" not in stdout:
        return []
    return [
        RescueFinding(
            id="sys-clock-unsynced",
            area="system",
            severity="warning",
            title="Zegar systemowy nie jest zsynchronizowany z NTP (NTPSynchronized=no)",
            detail="Rozjazd zegara psuje weryfikację tokenów OIDC/JWT, TOTP 2FA oraz odnawianie certyfikatów TLS.",
            suggested_commands=["timedatectl status", "systemctl restart systemd-timesyncd || chronyc tracking"],
        )
    ]


def inspect_mysql_error_log(lines: Sequence[str]) -> list[RescueFinding]:
    """Scan MySQL/MariaDB error log tail for crash loops, InnoDB corruption, or connection exhaustion."""
    hits = [
        str(redact(line))
        for line in lines
        if any(tok in line.lower() for tok in _MYSQL_FATAL_TOKENS)
    ]
    if not hits:
        return []
    return [
        RescueFinding(
            id="sys-mariadb-errors",
            area="system",
            severity="critical",
            title=f"Krytyczne błędy w logu MariaDB/MySQL ({len(hits)} wpisów)",
            detail="W logu bazy danych wykryto uszkodzenia InnoDB, wyczerpanie połączeń lub brak miejsca na dysku.",
            evidence={"sample": hits[-6:]},
            suggested_commands=["systemctl status mariadb --no-pager", "journalctl -u mariadb -n 50 --no-pager"],
        )
    ]


def inspect_hung_processes(ps_stdout: str) -> list[RescueFinding]:
    """Detect >=3 processes stuck in uninterruptible sleep (`D`) state."""
    hung = [
        line.strip()
        for line in ps_stdout.splitlines()
        if line.strip() and line.strip().split()[0].startswith("D")
    ]
    if len(hung) < 3:
        return []
    return [
        RescueFinding(
            id="sys-io-hung-processes",
            area="system",
            severity="critical",
            title=f"Wykryto {len(hung)} procesów zablokowanych w stanie I/O (`D`)",
            detail="Liczne procesy w stanie D wskazują na zawieszony dysk, NFS lub problem kontrolera pamięci masowej.",
            evidence={"sample": hung[:15]},
            suggested_commands=["ps -eo stat,pid,wchan:24,comm | grep '^D'", "dmesg -T | tail -n 40"],
        )
    ]


def diagnose_system(
    runner: Runner | None,
    *,
    root: Path = Path("/"),
) -> tuple[list[RescueFinding], list[str]]:
    """Inspect host RAM/swap, load average, NTP sync, MariaDB errors, D-state processes, and `plesk db`."""
    findings: list[RescueFinding] = []
    gaps: list[str] = []

    meminfo = root / "proc" / "meminfo"
    if meminfo.is_file():
        try:
            findings.extend(inspect_meminfo(meminfo.read_text(encoding="utf-8", errors="replace")))
        except OSError as exc:
            gaps.append(f"/proc/meminfo: {redact(str(exc))}")

    loadavg = root / "proc" / "loadavg"
    if loadavg.is_file():
        try:
            cpus = os.cpu_count() or 1
            findings.extend(inspect_loadavg(loadavg.read_text(encoding="utf-8", errors="replace"), cpu_count=cpus))
        except OSError as exc:
            gaps.append(f"/proc/loadavg: {redact(str(exc))}")

    for log_rel in (
        Path("var/log/mysql/error.log"),
        Path("var/log/mariadb/mariadb.log"),
    ):
        tail = tail_lines_redacted(root / log_rel, limit=60)
        if tail:
            findings.extend(inspect_mysql_error_log(tail))

    if not is_live_root(root) or runner is None:
        return findings, gaps

    td_bin = resolve_bin(("/usr/bin/timedatectl", "/bin/timedatectl"))
    if td_bin:
        td_res = safe_run(runner, [td_bin, "show"], label="timedatectl show", gaps=gaps)
        if td_res is not None and td_res.returncode == 0:
            findings.extend(inspect_timedatectl(td_res.stdout))

    ps_bin = resolve_bin(("/usr/bin/ps", "/bin/ps"))
    if ps_bin:
        ps_res = safe_run(runner, [ps_bin, "-eo", "stat,pid,comm", "--no-headers"], label="ps state scan", gaps=gaps)
        if ps_res is not None and ps_res.returncode == 0:
            findings.extend(inspect_hung_processes(ps_res.stdout))

    plesk_bin = resolve_bin(("/usr/sbin/plesk", "/sbin/plesk"))
    if plesk_bin:
        db_res = safe_run(runner, [plesk_bin, "db", "-Ne", "SELECT 1"], label="plesk db health", gaps=gaps)
        if db_res is not None and db_res.returncode != 0:
            findings.append(
                RescueFinding(
                    id="sys-plesk-db-unreachable",
                    area="system",
                    severity="critical",
                    title="Baza Plesk psa (plesk db) nie odpowiada",
                    detail=str(redact((db_res.stderr or db_res.stdout).strip()))[:500] or "Polecenie `plesk db` nie wykonało zapytania SELECT 1.",
                    suggested_commands=["systemctl status mariadb --no-pager", "plesk repair db -n"],
                )
            )

    return findings, gaps
