"""Read-only network interface, routing, DNS resolver, TCP-wrappers, Rescue-OS boot, and Plesk firewall checks."""
from __future__ import annotations

import re
from pathlib import Path

from ..security import redact
from ..transport import Runner
from ._exec import SYSTEMCTL_CANDIDATES, is_live_root, resolve_bin, safe_run
from .models import RescueFinding

_HOSTS_DENY_RE = re.compile(r"^(ALL|sshd)\s*:\s*(ALL|0\.0\.0\.0/0)", re.IGNORECASE)
_NAMESERVER_RE = re.compile(r"^\s*nameserver\s+(\S+)", re.IGNORECASE | re.MULTILINE)
_RESCUE_CMDLINE_TOKENS = (
    "systemd.unit=rescue.target",
    "systemd.unit=emergency.target",
    "init=/bin/sh",
    "rescue",
    "single",
)
_PLESK_FW_BLOCK_RE = re.compile(r"(?:--dports?\s+([0-9,:]+)).*(?:-j|--jump)\s+(REJECT|DROP)\b", re.IGNORECASE)


def inspect_hosts_deny(content: str) -> list[RescueFinding]:
    """Detect active TCP-wrappers rules blocking SSH or all inbound services."""
    hits: list[str] = []
    for raw in content.splitlines():
        line = raw.split("#", 1)[0].strip()
        if line and _HOSTS_DENY_RE.search(line):
            hits.append(line)
    if not hits:
        return []
    return [
        RescueFinding(
            id="net-tcpwrappers-deny",
            area="network",
            severity="critical",
            title="TCP-wrappers (/etc/hosts.deny) blokuje sshd lub wszystkie połączenia",
            detail="Aktywny wpis w /etc/hosts.deny powoduje natychmiastowe odrzucanie połączeń przychodzących.",
            evidence={"entries": hits[:10]},
            suggested_commands=["grep -v '^#' /etc/hosts.deny /etc/hosts.allow"],
        )
    ]


def inspect_resolv_conf(content: str) -> list[RescueFinding]:
    """Verify at least one DNS nameserver is configured in /etc/resolv.conf."""
    servers = _NAMESERVER_RE.findall(content)
    if servers:
        return []
    return [
        RescueFinding(
            id="net-dns-no-nameserver",
            area="network",
            severity="error",
            title="Brak wpisu nameserver w /etc/resolv.conf",
            detail="Serwer nie ma skonfigurowanego resolvera DNS — aktualizacje, Plesk licensing i ACME mogą zawodzić.",
            suggested_commands=["cat /etc/resolv.conf", "resolvectl status || systemd-resolve --status"],
        )
    ]


def inspect_rescue_cmdline(cmdline: str) -> list[RescueFinding]:
    """Detect whether the host kernel booted into Rescue OS, single-user, or emergency mode."""
    tokens = set(cmdline.strip().split())
    matched = [tok for tok in _RESCUE_CMDLINE_TOKENS if tok in tokens]
    if not matched:
        return []
    return [
        RescueFinding(
            id="net-rescue-or-emergency-boot",
            area="network",
            severity="critical",
            title=f"System uruchomiony w trybie ratunkowym/emergency ({', '.join(matched)})",
            detail="Parametry startowe jądra wskazują na Rescue OS lub tryb single-user zamiast normalnego systemu.",
            evidence={"tokens": matched, "cmdline": str(redact(cmdline.strip()))[:300]},
            suggested_commands=["cat /proc/cmdline", "systemctl get-default", "systemctl list-jobs"],
        )
    ]


def inspect_ip_state(*, ip_addr_stdout: str = "", ip_route_stdout: str = "") -> list[RescueFinding]:
    """Verify at least one non-loopback UP interface with an IP and a default route exist."""
    findings: list[RescueFinding] = []
    if ip_addr_stdout.strip():
        up_with_ip = []
        for raw in ip_addr_stdout.splitlines():
            parts = raw.split()
            if len(parts) < 3:
                continue
            iface, state = parts[0], parts[1].upper()
            addrs = parts[2:]
            if iface == "lo" or iface.startswith("lo@"):
                continue
            if state == "UP" and any("/" in a for a in addrs):
                up_with_ip.append(f"{iface}: {addrs[0]}")
        if not up_with_ip:
            findings.append(
                RescueFinding(
                    id="net-no-up-interface",
                    area="network",
                    severity="critical",
                    title="Brak aktywnego (UP) zewnętrznego interfejsu sieciowego z adresem IP",
                    detail="Polecenie ip -br addr nie wykazało żadnego nie-loopbackowego interfejsu UP z przypisanym IP.",
                    suggested_commands=["ip -br addr", "networkctl status || netplan status"],
                )
            )
    if ip_route_stdout.strip() and not any(line.strip().startswith("default ") for line in ip_route_stdout.splitlines()):
        findings.append(
            RescueFinding(
                id="net-no-default-route",
                area="network",
                severity="critical",
                title="Brak trasy domyślnej (default route) w tablicy routingu",
                detail="Bez bramy domyślnej serwer nie odpowiada na połączenia spoza lokalnej podsieci.",
                suggested_commands=["ip route", "ip -6 route"],
            )
        )
    return findings


def inspect_plesk_firewall_script(content: str) -> list[RescueFinding]:
    """Detect REJECT/DROP rules in Plesk Firewall's active shell script on core ports."""
    watched = {"22", "80", "443", "8443"}
    blocked: list[str] = []
    for raw in content.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = _PLESK_FW_BLOCK_RE.search(line)
        if not m:
            continue
        ports = {tok.strip() for tok in re.split(r"[,:\s]+", m.group(1)) if tok.strip()}
        if ports & watched:
            blocked.append(line)
    if not blocked:
        return []
    return [
        RescueFinding(
            id="net-plesk-firewall-blocking",
            area="network",
            severity="critical",
            title="Skrypt Plesk Firewall (firewall-active.sh) blokuje porty 22/80/443/8443",
            detail="Zapisana konfiguracja modułu Plesk Firewall zawiera reguły REJECT/DROP na kluczowych portach usługi.",
            evidence={"rules": blocked[:10]},
            suggested_commands=[
                "/usr/local/psa/bin/modules/firewall/settings -s || true",
                "iptables -L -n -v --line-numbers",
            ],
        )
    ]


def diagnose_network(
    runner: Runner | None,
    *,
    root: Path = Path("/"),
) -> tuple[list[RescueFinding], list[str]]:
    """Inspect network links, routing, DNS resolver, hosts.deny, Rescue boot state, and Plesk firewall."""
    findings: list[RescueFinding] = []
    gaps: list[str] = []

    hosts_deny = root / "etc" / "hosts.deny"
    if hosts_deny.is_file():
        try:
            findings.extend(inspect_hosts_deny(hosts_deny.read_text(encoding="utf-8", errors="replace")))
        except OSError as exc:
            gaps.append(f"/etc/hosts.deny: {redact(str(exc))}")

    resolv = root / "etc" / "resolv.conf"
    if resolv.is_file():
        try:
            findings.extend(inspect_resolv_conf(resolv.read_text(encoding="utf-8", errors="replace")))
        except OSError as exc:
            gaps.append(f"/etc/resolv.conf: {redact(str(exc))}")
    elif is_live_root(root):
        findings.append(
            RescueFinding(
                id="net-dns-no-nameserver",
                area="network",
                severity="error",
                title="Brak pliku /etc/resolv.conf",
                detail="System nie posiada pliku /etc/resolv.conf do rozwiązywania nazw DNS.",
                suggested_commands=["ls -la /etc/resolv.conf", "resolvectl status"],
            )
        )

    cmdline = root / "proc" / "cmdline"
    if cmdline.is_file():
        try:
            findings.extend(inspect_rescue_cmdline(cmdline.read_text(encoding="utf-8", errors="replace")))
        except OSError as exc:
            gaps.append(f"/proc/cmdline: {redact(str(exc))}")

    plesk_fw = root / "usr" / "local" / "psa" / "var" / "modules" / "firewall" / "firewall-active.sh"
    if plesk_fw.is_file():
        try:
            findings.extend(inspect_plesk_firewall_script(plesk_fw.read_text(encoding="utf-8", errors="replace")))
        except OSError as exc:
            gaps.append(f"firewall-active.sh: {redact(str(exc))}")

    if not is_live_root(root) or runner is None:
        return findings, gaps

    ip_bin = resolve_bin(("/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"))
    if ip_bin:
        addr_res = safe_run(runner, [ip_bin, "-br", "addr"], label="ip -br addr", gaps=gaps)
        route_res = safe_run(runner, [ip_bin, "route"], label="ip route", gaps=gaps)
        findings.extend(
            inspect_ip_state(
                ip_addr_stdout=addr_res.stdout if addr_res and addr_res.returncode == 0 else "",
                ip_route_stdout=route_res.stdout if route_res and route_res.returncode == 0 else "",
            )
        )
    else:
        gaps.append("ip: brak narzędzia iproute2 (ip)")

    sys_bin = resolve_bin(SYSTEMCTL_CANDIDATES)
    if sys_bin:
        for target in ("rescue.target", "emergency.target"):
            res = safe_run(runner, [sys_bin, "is-active", target], label=f"systemctl is-active {target}", gaps=gaps)
            if res is not None and res.stdout.strip() == "active":
                findings.append(
                    RescueFinding(
                        id="net-rescue-or-emergency-boot",
                        area="network",
                        severity="critical",
                        title=f"Jednostka {target} jest aktywna",
                        detail=f"Host znajduje się aktualnie w stanie {target}; usługi sieciowe/WWW są wyłączone.",
                        suggested_commands=["systemctl list-jobs", "systemctl default"],
                    )
                )

    return findings, gaps
