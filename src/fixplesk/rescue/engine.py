"""Orchestrator and compact text/markdown formatters for `fixplesk rescue`."""
from __future__ import annotations

from pathlib import Path
from typing import Iterable, Sequence

from ..transport import Runner
from ._exec import is_live_root
from .checks_firewall import diagnose_firewall
from .checks_fs import diagnose_filesystem
from .checks_network import diagnose_network
from .checks_plesk import diagnose_plesk_core
from .checks_ssh import diagnose_ssh
from .checks_system import diagnose_system
from .checks_vhosts import diagnose_vhosts
from .models import PortBinding, RescueFinding, RescueReport, ServiceProbe
from .toolkit import inspect_rescue_packages

ALL_SECTIONS: tuple[str, ...] = (
    "ssh",
    "plesk_core",
    "firewall",
    "filesystem",
    "network",
    "vhosts",
    "system",
    "packages",
)
_SEVERITY_ORDER = {"critical": 0, "error": 1, "warning": 2, "info": 3}


def run_rescue_triage(
    runner: Runner | None = None,
    *,
    root: Path = Path("/"),
    ssh_port: int = 22,
    domains: Sequence[str] = (),
    sections: Iterable[str] = ALL_SECTIONS,
) -> RescueReport:
    """Execute read-only host rescue diagnostics without needing config.toml or network."""
    from ..transport import LocalRunner

    chosen = tuple(dict.fromkeys(sections))
    effective_runner = runner or LocalRunner(timeout=15)
    mode = "live" if is_live_root(root) else "chroot_root"

    findings: list[RescueFinding] = []
    services: list[ServiceProbe] = []
    ports: list[PortBinding] = []
    gaps: list[str] = []
    packages = []

    if "ssh" in chosen:
        s_find, s_ports, s_svcs, s_gaps = diagnose_ssh(effective_runner, root=root, expected_port=ssh_port)
        findings.extend(s_find)
        ports.extend(s_ports)
        services.extend(s_svcs)
        gaps.extend(s_gaps)

    if "plesk_core" in chosen:
        p_find, p_svcs, p_gaps = diagnose_plesk_core(effective_runner, root=root, listening_ports=ports)
        findings.extend(p_find)
        services.extend(p_svcs)
        gaps.extend(p_gaps)

    if "firewall" in chosen:
        fw_find, fw_gaps = diagnose_firewall(effective_runner, root=root, watched_ports=(ssh_port, 80, 443, 8443))
        findings.extend(fw_find)
        gaps.extend(fw_gaps)

    if "filesystem" in chosen:
        fs_find, fs_gaps = diagnose_filesystem(effective_runner, root=root)
        findings.extend(fs_find)
        gaps.extend(fs_gaps)

    if "network" in chosen:
        net_find, net_gaps = diagnose_network(effective_runner, root=root)
        findings.extend(net_find)
        gaps.extend(net_gaps)

    if "vhosts" in chosen:
        vh_find, vh_gaps = diagnose_vhosts(effective_runner, root=root, domains=domains)
        findings.extend(vh_find)
        gaps.extend(vh_gaps)

    if "system" in chosen:
        sys_find, sys_gaps = diagnose_system(effective_runner, root=root)
        findings.extend(sys_find)
        gaps.extend(sys_gaps)

    if "packages" in chosen:
        packages = inspect_rescue_packages()

    findings.sort(key=lambda f: (_SEVERITY_ORDER.get(f.severity, 9), f.area, f.id))
    recommended_actions = list(dict.fromkeys(cmd for f in findings for cmd in f.suggested_commands))

    if any(f.severity == "critical" for f in findings):
        overall = "critical"
    elif any(f.severity in {"error", "warning"} for f in findings):
        overall = "degraded"
    else:
        overall = "ok"

    return RescueReport(
        mode=mode,
        root_path=str(root),
        overall_status=overall,
        checks_run=list(chosen),
        gaps=list(dict.fromkeys(gaps)),
        listening_ports=ports,
        services=services,
        findings=findings,
        recommended_actions=recommended_actions,
        packages=packages,
    )


def render_markdown(report: RescueReport) -> str:
    """Render RescueReport as Markdown suitable for operators and runbooks."""
    lines = [
        f"# Raport ratunkowy hosta Plesk ({report.mode}: `{report.root_path}`)",
        f"- Status ogólny: **{report.overall_status.upper()}**",
        f"- Sekcje: {', '.join(report.checks_run)}",
        f"- Rozpoznania: {len(report.findings)}, usługi: {len(report.services)}, otwarte gniazda: {len(report.listening_ports)}",
        "",
        "## Rozpoznania",
    ]
    if not report.findings:
        lines.append("- Brak wykrytych krytycznych usterek w sprawdzonym zakresie.")
    for f in report.findings:
        lines.append(f"- **[{f.severity.upper()}] ({f.area}) {f.title}** — {f.detail}")
        for cmd in f.suggested_commands:
            lines.append(f"  - Polecenie: `{cmd}`")

    if report.services:
        lines.extend(["", "## Usługi systemowe / Plesk"])
        for svc in report.services:
            lines.append(f"- `{svc.unit}`: `{svc.active_state}/{svc.sub_state}`")

    if report.listening_ports:
        lines.extend(["", "## Nasłuchujące porty"])
        for b in report.listening_ports[:30]:
            proc = f" ({b.process})" if b.process else ""
            lines.append(f"- `{b.proto}` `{b.local_addr}:{b.port}`{proc}")

    if report.packages:
        missing = [p for p in report.packages if not p.installed]
        lines.extend(["", f"## Narzędzia ratunkowe (brakujących: {len(missing)}/{len(report.packages)})"])
        for p in missing[:15]:
            lines.append(f"- Brak `{p.package}` ({p.category}): {p.purpose} -> `{p.install_hint}`")

    if report.gaps:
        lines.extend(["", "## Luki obserwacji"])
        for g in report.gaps:
            lines.append(f"- {g}")

    return "\n".join(lines) + "\n"


def render_text(report: RescueReport) -> str:
    """Render compact KVM/VNC-friendly plain text triage output."""
    lines = [
        f"fixplesk rescue [{report.mode}] root={report.root_path} status={report.overall_status.upper()}",
        f"checks={','.join(report.checks_run)} findings={len(report.findings)} ports={len(report.listening_ports)} services={len(report.services)}",
    ]
    if report.findings:
        lines.append("--- FINDINGS ---")
        for f in report.findings:
            lines.append(f"[{f.severity.upper()}] {f.area}: {f.title}")
            lines.append(f"  {f.detail}")
            jails_ev = f.evidence.get("jails")
            if isinstance(jails_ev, dict):
                for jail_name, jail_ips in jails_ev.items():
                    if isinstance(jail_ips, list) and jail_ips:
                        lines.append(f"    jail {jail_name}: {', '.join(str(x) for x in jail_ips[:12])}")
            caller_ev = f.evidence.get("caller_ip")
            if caller_ev:
                lines.append(f"    twoje_ip: {caller_ev}")
            if f.suggested_commands:
                lines.append(f"  -> {f.suggested_commands[0]}")
    if report.recommended_actions:
        lines.append("--- NEXT COMMANDS (READ-ONLY FIRST) ---")
        for cmd in report.recommended_actions[:8]:
            lines.append(f"  $ {cmd}")
    if report.packages:
        missing_sys = [p.package for p in report.packages if not p.installed and p.category != "python_extra"]
        missing_py = [p.package for p in report.packages if not p.installed and p.category == "python_extra"]
        if missing_sys:
            lines.append(f"missing-sys-pkgs: {' '.join(missing_sys)}")
        if missing_py:
            lines.append(f"missing-py-pkgs: {' '.join(missing_py)}")
    if report.gaps:
        lines.append("--- GAPS ---")
        for g in report.gaps[:10]:
            lines.append(f"  - {g}")
    return "\n".join(lines) + "\n"
