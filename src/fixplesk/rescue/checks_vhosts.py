"""Read-only Plesk vhost nginx overrides, ulimit KB 213938485, psa.Configurations, and PHP-FPM checks."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Sequence

from ..security import redact
from ..transport import Runner
from ._exec import SYSTEMCTL_CANDIDATES, is_live_root, resolve_bin, safe_run
from .models import RescueFinding

_EXACT_LOCATION_ROOT_RE = re.compile(r"^\s*location\s+/\s*\{", re.MULTILINE)
_WORKER_RLIMIT_RE = re.compile(r"^\s*worker_rlimit_nofile\s+(\d+)\s*;", re.MULTILINE)
_PHP_FPM_LINE_RE = re.compile(r"^(plesk-php\S+\.service)\s+(\S+)\s+(\S+)\s+(\S+)")


def inspect_vhost_nginx_confs(root: Path, domains: Sequence[str] = ()) -> list[RescueFinding]:
    """Scan Plesk system/<domain>/conf/vhost_nginx.conf files for duplicate exact `location / {` blocks."""
    system_dir = root / "var" / "www" / "vhosts" / "system"
    if not system_dir.is_dir():
        return []
    wanted = {d.strip().lower() for d in domains if d.strip()}
    bad_files: list[str] = []
    bad_domains: list[str] = []
    for entry in sorted(system_dir.iterdir()):
        if not entry.is_dir():
            continue
        if wanted and entry.name.lower() not in wanted:
            continue
        cfg = entry / "conf" / "vhost_nginx.conf"
        if not cfg.is_file() or cfg.is_symlink():
            continue
        try:
            text = cfg.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if _EXACT_LOCATION_ROOT_RE.search(text):
            bad_files.append(str(cfg))
            bad_domains.append(entry.name)
    if not bad_files:
        return []
    return [
        RescueFinding(
            id="vhost-duplicate-location-root",
            area="vhosts",
            severity="critical",
            title=f"Zduplikowana dyrektywa `location / {{` w vhost_nginx.conf ({len(bad_domains)} domen)",
            detail=(
                "Dokładne `location / {` w vhost_nginx.conf koliduje ze wygenerowanym przez Plesk `nginx.conf` "
                "(nginx: duplicate location \"/\"). Użyj `location ~ ^/ {` i wykonaj httpdmng --reconfigure-domain."
            ),
            evidence={"domains": bad_domains[:20], "files": bad_files[:20]},
            suggested_commands=[
                f"/opt/psa/admin/bin/httpdmng --reconfigure-domain {d}" for d in bad_domains[:5]
            ] + ["/opt/psa/admin/bin/nginx-config -t"],
        )
    ]


def inspect_nginx_ulimit(
    *,
    limit_nofile: int | None,
    worker_rlimit_nofile: int | None,
    domain_count: int,
) -> list[RescueFinding]:
    """Check Plesk KB 213938485 monotonic worker_rlimit_nofile sizing without lowering LimitNOFILE."""
    if domain_count < 50:
        return []
    recommended = 32768 if domain_count >= 100 else 16384
    if limit_nofile is not None and limit_nofile > recommended:
        recommended = limit_nofile
    if worker_rlimit_nofile is not None and worker_rlimit_nofile >= recommended:
        return []
    return [
        RescueFinding(
            id="vhost-nginx-ulimit-low",
            area="vhosts",
            severity="warning" if domain_count < 100 else "error",
            title=f"Zbyt niski nginx worker_rlimit_nofile ({worker_rlimit_nofile}) dla {domain_count} domen (KB 213938485)",
            detail=(
                f"Przy {domain_count} domenach Plesk zaleca monotoniczne podniesienie "
                f"`worker_rlimit_nofile {recommended};` w `/etc/nginx/ulimit.global_params` "
                "(bez obniżania istniejącego systemd LimitNOFILE)."
            ),
            evidence={
                "domain_count": domain_count,
                "limit_nofile": limit_nofile,
                "worker_rlimit_nofile": worker_rlimit_nofile,
                "recommended_target": recommended,
            },
            suggested_commands=[
                "systemctl show nginx -p LimitNOFILE --value",
                f"printf 'worker_rlimit_nofile {recommended};\\n' > /etc/nginx/ulimit.global_params && nginx -t && systemctl reload nginx",
            ],
        )
    ]


def inspect_psa_configurations(broken_domains_stdout: str) -> list[RescueFinding]:
    """Parse broken domain names from `psa.Configurations WHERE status != 'ok'`."""
    domains = sorted({line.strip() for line in broken_domains_stdout.splitlines() if line.strip()})
    if not domains:
        return []
    return [
        RescueFinding(
            id="vhost-psa-configurations-broken",
            area="vhosts",
            severity="critical",
            title=f"Uszkodzone konfiguracje WWW w bazie psa.Configurations ({len(domains)} domen)",
            detail="Tabela psa.Configurations zawiera wpisy ze statusem różnym od 'ok', co zatrzymuje poprawne przeładowania vhostów.",
            evidence={"domains": domains[:30]},
            suggested_commands=[f"/opt/psa/admin/bin/httpdmng --reconfigure-domain {d}" for d in domains[:5]]
            + ["/opt/psa/admin/bin/nginx-config -t", "/usr/sbin/apache2ctl -t"],
        )
    ]


def inspect_php_fpm_units(systemctl_stdout: str) -> list[RescueFinding]:
    """Detect failed or inactive Plesk PHP-FPM systemd units."""
    down: list[str] = []
    for raw in systemctl_stdout.splitlines():
        m = _PHP_FPM_LINE_RE.match(raw.strip())
        if not m:
            continue
        unit, _load, active, _sub = m.groups()
        if active in {"failed", "inactive", "activating"}:
            down.append(f"{unit}:{active}")
    if not down:
        return []
    return [
        RescueFinding(
            id="vhost-php-fpm-down",
            area="vhosts",
            severity="error",
            title=f"Wyłączone/uszkodzone pule PHP-FPM Plesk ({len(down)})",
            detail="Usługi plesk-php*-fpm są w stanie inactive/failed, co powoduje błędy 502/503 Bad Gateway na domenach PHP.",
            evidence={"units": down},
            suggested_commands=[f"systemctl restart {item.split(':', 1)[0]}" for item in down[:4]],
        )
    ]


def diagnose_vhosts(
    runner: Runner | None,
    *,
    root: Path = Path("/"),
    domains: Sequence[str] = (),
) -> tuple[list[RescueFinding], list[str]]:
    """Inspect vhost nginx overrides, KB 213938485 ulimit, psa.Configurations, PHP-FPM, and single-domain FS."""
    findings: list[RescueFinding] = inspect_vhost_nginx_confs(root, domains=domains)
    gaps: list[str] = []

    if not is_live_root(root) or runner is None:
        return findings, gaps

    plesk_bin = resolve_bin(("/usr/sbin/plesk", "/sbin/plesk"))
    sys_bin = resolve_bin(SYSTEMCTL_CANDIDATES)

    if sys_bin:
        fpm_res = safe_run(
            runner,
            [sys_bin, "list-units", "--type=service", "--all", "--no-legend", "--plain", "plesk-php*-fpm.service"],
            label="systemctl list-units plesk-php-fpm",
            gaps=gaps,
        )
        if fpm_res is not None and fpm_res.returncode == 0:
            findings.extend(inspect_php_fpm_units(fpm_res.stdout))

    if not plesk_bin:
        return findings, gaps

    cfg_res = safe_run(
        runner,
        [plesk_bin, "db", "-Ne", "SELECT DISTINCT d.name FROM Configurations c JOIN domains d ON c.objectId = d.id WHERE c.status != 'ok'"],
        label="plesk db psa.Configurations",
        gaps=gaps,
    )
    if cfg_res is not None and cfg_res.returncode == 0:
        findings.extend(inspect_psa_configurations(cfg_res.stdout))

    sites_res = safe_run(runner, [plesk_bin, "bin", "site", "-l"], label="plesk bin site -l", gaps=gaps)
    domain_count = len([x for x in sites_res.stdout.splitlines() if x.strip()]) if sites_res and sites_res.returncode == 0 else 0

    limit_nofile: int | None = None
    if sys_bin:
        lim_res = safe_run(runner, [sys_bin, "show", "nginx", "-p", "LimitNOFILE", "--value"], label="systemctl show LimitNOFILE", gaps=gaps)
        if lim_res and lim_res.returncode == 0 and lim_res.stdout.strip().isdigit():
            limit_nofile = int(lim_res.stdout.strip())

    worker_rlimit: int | None = None
    ulimit_path = root / "etc" / "nginx" / "ulimit.global_params"
    if ulimit_path.is_file():
        try:
            m = _WORKER_RLIMIT_RE.search(ulimit_path.read_text(encoding="utf-8", errors="replace"))
            if m:
                worker_rlimit = int(m.group(1))
        except OSError as exc:
            gaps.append(f"/etc/nginx/ulimit.global_params: {redact(str(exc))}")

    findings.extend(
        inspect_nginx_ulimit(
            limit_nofile=limit_nofile,
            worker_rlimit_nofile=worker_rlimit,
            domain_count=domain_count,
        )
    )

    for domain in domains:
        info_res = safe_run(runner, [plesk_bin, "bin", "site", "--info", domain], label=f"plesk bin site --info {domain}", gaps=gaps)
        if info_res is None or info_res.returncode != 0:
            findings.append(
                RescueFinding(
                    id=f"vhost-domain-not-found:{domain}",
                    area="vhosts",
                    severity="warning",
                    title=f"Domena {domain} nie została znaleziona na tym hoście Plesk",
                    detail="Sprawdź, czy domena znajduje się na właściwym serwerze VPS lub czy subdomena korzysta z nadrzędnej przestrzeni WWW.",
                    evidence={"domain": domain},
                    suggested_commands=[f"/usr/sbin/plesk bin site --info {domain}", "/usr/sbin/plesk bin site -l"],
                )
            )
            continue

        fs_res = safe_run(runner, [plesk_bin, "repair", "fs", "-n", domain], label=f"plesk repair fs -n {domain}", gaps=gaps)
        if fs_res is not None and fs_res.returncode != 0:
            findings.append(
                RescueFinding(
                    id=f"vhost-fs-permissions-error:{domain}",
                    area="vhosts",
                    severity="error",
                    title=f"Nieprawidłowe uprawnienia plików w przestrzeni domeny {domain}",
                    detail=str(redact((fs_res.stdout + "\n" + fs_res.stderr).strip()))[:500]
                    or f"plesk repair fs -n {domain} zgłosił błąd uprawnień.",
                    evidence={"domain": domain},
                    suggested_commands=[
                        f"/usr/sbin/plesk repair fs -n -verbose {domain}",
                        f"/usr/sbin/plesk repair fs -y {domain}",
                    ],
                )
            )

    return findings, gaps
