"""Inside-the-host Plesk core services, config syntax, dpkg, and installer diagnostics."""
from __future__ import annotations

from pathlib import Path
from typing import Sequence

from ..security import redact
from ..transport import Runner
from ._exec import (
    JOURNALCTL_CANDIDATES,
    SYSTEMCTL_CANDIDATES,
    is_live_root,
    resolve_bin,
    safe_run,
    tail_lines_redacted,
)
from .checks_ssh import parse_systemctl_show
from .models import PortBinding, RescueFinding, ServiceProbe

CORE_UNITS: tuple[str, ...] = (
    "sw-cp-server.service",
    "sw-engine.service",
    "psa.service",
    "mariadb.service",
    "mysql.service",
    "nginx.service",
    "apache2.service",
    "httpd.service",
    "plesk-web-socket.service",
    "postfix.service",
    "dovecot.service",
    "fail2ban.service",
)
CRITICAL_CORE_UNITS = frozenset({
    "sw-cp-server.service",
    "sw-engine.service",
    "psa.service",
    "mariadb.service",
    "mysql.service",
    "nginx.service",
    "apache2.service",
    "httpd.service",
})
_INSTALL_FATAL_WORDS = ("error", "fatal", "failed", "broken", "unable to", "exception")


def _check_static_plesk_paths(root: Path, findings: list[RescueFinding]) -> None:
    install_log = root / "var" / "log" / "plesk" / "install" / "autoinstaller3.log"
    tail = tail_lines_redacted(install_log, limit=40)
    bad = [line for line in tail if any(word in line.lower() for word in _INSTALL_FATAL_WORDS)]
    if bad:
        findings.append(RescueFinding(
            id="plesk-installer-errors",
            area="plesk_core",
            severity="error",
            title="Błędy w logu instalatora/aktualizacji Pleska (autoinstaller3.log)",
            detail=f"Ostatnie wiersze {install_log} wskazują na przerwany lub nieudany przebieg aktualizacji.",
            evidence={"recent_errors": bad[-6:]},
            suggested_commands=["plesk repair installation -n", "plesk repair all -n"],
        ))

    lock_paths = [
        root / "var" / "lib" / "dpkg" / "lock-frontend",
        root / "var" / "lib" / "dpkg" / "lock",
        root / "var" / "lock" / "plesk-installer.lock",
    ]
    present = [str(p) for p in lock_paths if p.exists()]
    if present and not is_live_root(root):
        findings.append(RescueFinding(
            id="plesk-installer-locks-present",
            area="plesk_core",
            severity="warning",
            title="Obecne pliki blokad dpkg/plesk-installer w obrazie dysku",
            detail="Po twardym restarcie w trakcie aktualizacji mogą blokować narzędzia pakietowe po starcie systemu.",
            evidence={"locks": present},
            suggested_commands=["dpkg --audit", "plesk repair installation -n"],
        ))


def diagnose_plesk_core(
    runner: Runner | None,
    *,
    root: Path = Path("/"),
    listening_ports: Sequence[PortBinding] = (),
) -> tuple[list[RescueFinding], list[ServiceProbe], list[str]]:
    """Inspect core Plesk systemd services, nginx/apache syntax, dpkg state, and ports 443/8443."""
    findings: list[RescueFinding] = []
    services: list[ServiceProbe] = []
    gaps: list[str] = []

    _check_static_plesk_paths(root, findings)
    if not is_live_root(root) or runner is None:
        return findings, services, gaps

    sys_bin = resolve_bin(SYSTEMCTL_CANDIDATES)
    jnl_bin = resolve_bin(JOURNALCTL_CANDIDATES)
    loaded_units: dict[str, ServiceProbe] = {}

    if sys_bin:
        res = safe_run(
            runner,
            [sys_bin, "show", "--property=Id,LoadState,ActiveState,SubState", *CORE_UNITS],
            label="systemctl show plesk core",
            gaps=gaps,
        )
        if res is not None and res.returncode == 0:
            for probe in parse_systemctl_show(res.stdout):
                if not probe.exists:
                    continue
                if probe.active_state in {"failed", "inactive", "activating"}:
                    if jnl_bin:
                        jres = safe_run(
                            runner,
                            [jnl_bin, "-u", probe.unit, "-n", "12", "--no-pager"],
                            label=f"journalctl {probe.unit}",
                            gaps=gaps,
                        )
                        if jres is not None and jres.stdout.strip():
                            probe.recent_errors = [str(redact(x)) for x in jres.stdout.splitlines()[-6:] if x.strip()]
                    severity = "critical" if probe.unit in CRITICAL_CORE_UNITS else "warning"
                    findings.append(RescueFinding(
                        id=f"plesk-unit-down:{probe.unit}",
                        area="plesk_core",
                        severity=severity,
                        title=f"Usługa {probe.unit} nie działa ({probe.active_state}/{probe.sub_state})",
                        detail=f"Kluczowy komponent serwera Plesk ({probe.unit}) jest w stanie {probe.active_state}.",
                        evidence={"recent_errors": probe.recent_errors},
                        suggested_commands=[
                            f"systemctl status {probe.unit} --no-pager -n 20",
                            f"journalctl -u {probe.unit} -n 50 --no-pager",
                        ],
                    ))
                services.append(probe)
                loaded_units[probe.unit] = probe

        failed_res = safe_run(runner, [sys_bin, "--failed", "--no-legend", "--plain"], label="systemctl --failed", gaps=gaps)
        if failed_res is not None and failed_res.returncode == 0:
            extra_failed = [
                line.split()[0]
                for line in failed_res.stdout.splitlines()
                if line.strip() and line.split()[0] not in loaded_units
            ]
            if extra_failed:
                findings.append(RescueFinding(
                    id="plesk-other-failed-units",
                    area="plesk_core",
                    severity="error",
                    title=f"Inne uszkodzone jednostki systemd ({len(extra_failed)})",
                    detail="Polecenie systemctl --failed zgłosiło dodatkowe niedziałające jednostki systemowe.",
                    evidence={"units": extra_failed[:20]},
                    suggested_commands=["systemctl --failed --no-pager"],
                ))
    else:
        gaps.append("systemctl: niedostępne przy inspekcji usług Plesk")

    for web_label, candidates, args in (
        ("nginx", ("/usr/sbin/nginx", "/sbin/nginx"), ["-t"]),
        ("apache2ctl", ("/usr/sbin/apache2ctl", "/usr/sbin/httpd"), ["-t"]),
    ):
        bin_path = resolve_bin(candidates)
        if not bin_path:
            continue
        res = safe_run(runner, [bin_path, *args], label=f"{web_label} -t", gaps=gaps)
        if res is not None and res.returncode != 0:
            findings.append(RescueFinding(
                id=f"plesk-web-config-invalid:{web_label}",
                area="plesk_core",
                severity="critical",
                title=f"Błąd składni konfiguracji {web_label} ({web_label} -t)",
                detail=str(redact(res.stderr.strip() or res.stdout.strip() or f"{web_label} -t failed"))[:700],
                suggested_commands=[f"{bin_path} -t", "plesk repair web -n"],
            ))

    dpkg_bin = resolve_bin(("/usr/bin/dpkg",))
    if dpkg_bin:
        res = safe_run(runner, [dpkg_bin, "--audit"], label="dpkg --audit", gaps=gaps)
        if res is not None and (res.returncode != 0 or res.stdout.strip() or res.stderr.strip()):
            detail = str(redact((res.stdout + "\n" + res.stderr).strip()))[:700]
            findings.append(RescueFinding(
                id="plesk-dpkg-audit-dirty",
                area="plesk_core",
                severity="error",
                title="Przerwane lub nieskonfigurowane pakiety APT/dpkg",
                detail=detail or "dpkg --audit wykrył niespójny stan pakietów.",
                suggested_commands=["tmux new -s repair 'dpkg --configure -a && apt-get -f install'", "plesk repair installation -n"],
            ))

    if listening_ports:
        tcp_ports = {b.port for b in listening_ports if b.proto == "tcp"}
        if "sw-cp-server.service" in loaded_units and 8443 not in tcp_ports:
            findings.append(RescueFinding(
                id="plesk-panel-port-missing",
                area="plesk_core",
                severity="error",
                title="Brak nasłuchu panelu Plesk na porcie 8443",
                detail="sw-cp-server jest załadowany, ale port 8443 nie pojawia się w ss -tulpn.",
                suggested_commands=["/usr/sbin/sw-cp-serverd -t", "systemctl restart sw-cp-server sw-engine"],
            ))
        if ({"nginx.service", "apache2.service", "httpd.service"} & set(loaded_units)) and 443 not in tcp_ports:
            findings.append(RescueFinding(
                id="plesk-https-port-missing",
                area="plesk_core",
                severity="critical",
                title="Brak nasłuchu HTTP/HTTPS na porcie 443",
                detail="Usługa WWW jest skonfigurowana, ale nic nie nasłuchuje na TCP/443 — zewnętrzne sondy HTTPS dostają Connection refused.",
                suggested_commands=["nginx -t", "apache2ctl -t", "plesk repair web -n"],
            ))

    return findings, services, gaps
