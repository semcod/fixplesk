"""Read-only firewall (nftables, iptables, ufw) and Fail2Ban ban inspection."""
from __future__ import annotations

import re
from pathlib import Path

from ..transport import Runner
from ._exec import is_live_root, resolve_bin, safe_run
from .models import RescueFinding
from .unban import build_ban_entries, collect_fail2ban_bans, detect_caller_ip

_IP_RULE_PORT_RE = re.compile(r"--dports?\s+([0-9,:]+)")
_IP_TARGET_RE = re.compile(r"(?:-j|--jump)\s+(REJECT|DROP)\b", re.IGNORECASE)
_NFT_RULE_RE = re.compile(r"dport\s+(?:\{([^}]+)\}|(\d+)).*\b(reject|drop)\b", re.IGNORECASE)


def _ports_from_spec(spec: str) -> list[int]:
    ports: list[int] = []
    for token in re.split(r"[,\s]+", spec.strip()):
        if not token:
            continue
        if ":" in token:
            lo, _, hi = token.partition(":")
            if lo.isdigit() and hi.isdigit() and int(hi) - int(lo) <= 20:
                ports.extend(range(int(lo), int(hi) + 1))
        elif token.isdigit():
            ports.append(int(token))
    return ports


def inspect_firewall_outputs(
    *,
    iptables_stdout: str = "",
    nft_stdout: str = "",
    ufw_stdout: str = "",
    watched_ports: tuple[int, ...] = (22, 80, 443, 8443),
) -> list[RescueFinding]:
    """Analyze captured iptables/nftables/ufw rulesets for blocks on critical server ports."""
    findings: list[RescueFinding] = []
    watched = set(watched_ports)
    reject_hits: list[tuple[int, str]] = []
    drop_hits: list[tuple[int, str]] = []

    for line in iptables_stdout.splitlines():
        s = line.strip()
        if s.startswith(":INPUT DROP"):
            if "-A INPUT" not in iptables_stdout or "22" not in iptables_stdout:
                findings.append(RescueFinding(
                    id="fw-iptables-input-drop-policy",
                    area="firewall",
                    severity="warning",
                    title="Domyślna polityka INPUT DROP w iptables bez jawnego wyjątku dla SSH",
                    detail="Tablica filter ma politykę :INPUT DROP i brak widocznej reguły przepuszczającej port 22.",
                    suggested_commands=["iptables -S INPUT", "iptables -I INPUT 1 -p tcp --dport 22 -j ACCEPT"],
                ))
        tgt = _IP_TARGET_RE.search(s)
        pm = _IP_RULE_PORT_RE.search(s)
        if tgt and pm and ("-A INPUT" in s or "-A f2b-" in s or "-A ufw" in s):
            verdict = tgt.group(1).upper()
            for port in _ports_from_spec(pm.group(1)):
                if port in watched:
                    (reject_hits if verdict == "REJECT" else drop_hits).append((port, s))

    for line in nft_stdout.splitlines():
        s = line.strip()
        m = _NFT_RULE_RE.search(s)
        if not m:
            continue
        spec = m.group(1) or m.group(2) or ""
        verdict = m.group(3).upper()
        for port in _ports_from_spec(spec):
            if port in watched:
                (reject_hits if verdict == "REJECT" else drop_hits).append((port, s))

    if reject_hits:
        hit_ports = sorted({p for p, _ in reject_hits})
        findings.append(RescueFinding(
            id="fw-port-blocked-reject",
            area="firewall",
            severity="critical",
            title=f"Firewall jawnie odrzuca (REJECT -> Connection refused) ruch na portach {hit_ports}",
            detail="Reguły REJECT wysyłają TCP RST — z zewnątrz wygląda to dokładnie tak jak brak działającej usługi.",
            evidence={"rules": [rule for _, rule in reject_hits[:10]], "ports": hit_ports},
            suggested_commands=["iptables -L -n -v --line-numbers", "nft list ruleset"],
        ))
    if drop_hits:
        hit_ports = sorted({p for p, _ in drop_hits})
        findings.append(RescueFinding(
            id="fw-port-blocked-drop",
            area="firewall",
            severity="error",
            title=f"Firewall wycina (DROP) pakiety na portach {hit_ports}",
            detail="Wykryto reguły DROP na kluczowych portach usługi.",
            evidence={"rules": [rule for _, rule in drop_hits[:10]], "ports": hit_ports},
            suggested_commands=["iptables -L -n -v --line-numbers", "nft list ruleset"],
        ))

    ufw_lower = ufw_stdout.lower()
    if "status: active" in ufw_lower and "deny (incoming)" in ufw_lower:
        if not any(re.search(r"(?m)^22(?:/tcp)?\s+allow\b", line) for line in ufw_lower.splitlines()):
            findings.append(RescueFinding(
                id="fw-ufw-missing-ssh-allow",
                area="firewall",
                severity="error",
                title="UFW aktywny (default deny incoming), brak jawnego ALLOW dla portu 22",
                detail="Zapora UFW odrzuca ruch przychodzący bez jawnej reguły dopuszczającej SSH.",
                suggested_commands=["ufw status verbose", "ufw allow 22/tcp"],
            ))

    return findings


def diagnose_firewall(
    runner: Runner | None,
    *,
    root: Path = Path("/"),
    watched_ports: tuple[int, ...] = (22, 80, 443, 8443),
) -> tuple[list[RescueFinding], list[str]]:
    """Inspect active iptables, nftables, UFW rules, and Fail2Ban jails without mutating state."""
    findings: list[RescueFinding] = []
    gaps: list[str] = []
    if not is_live_root(root) or runner is None:
        return findings, gaps

    iptables_out = ""
    nft_out = ""
    ufw_out = ""

    for label, cands, args in (
        ("iptables-save", ("/usr/sbin/iptables-save", "/sbin/iptables-save"), []),
        ("nft", ("/usr/sbin/nft", "/sbin/nft"), ["list", "ruleset"]),
        ("ufw", ("/usr/sbin/ufw", "/usr/bin/ufw"), ["status", "verbose"]),
    ):
        bin_path = resolve_bin(cands)
        if not bin_path:
            continue
        res = safe_run(runner, [bin_path, *args], label=label, gaps=gaps)
        if res is not None and res.returncode == 0:
            if label == "iptables-save":
                iptables_out = res.stdout
            elif label == "nft":
                nft_out = res.stdout
            else:
                ufw_out = res.stdout

    findings.extend(
        inspect_firewall_outputs(
            iptables_stdout=iptables_out,
            nft_stdout=nft_out,
            ufw_stdout=ufw_out,
            watched_ports=watched_ports,
        )
    )

    f2b_bin = resolve_bin(("/usr/bin/fail2ban-client", "/usr/sbin/fail2ban-client"))
    active_bans = collect_fail2ban_bans(runner, fail2ban_bin=f2b_bin, gaps=gaps)
    if active_bans:
        caller_ip = detect_caller_ip(runner=runner)
        entries = build_ban_entries(active_bans, caller_ip=caller_ip)
        all_ips = [e.ip for e in entries]
        first_jail = next(iter(active_bans))
        target_ip = caller_ip if (caller_ip and caller_ip in all_ips) else all_ips[0]
        preview_ips = ", ".join(all_ips[:6])
        more = f" (+{len(all_ips) - 6} więcej)" if len(all_ips) > 6 else ""
        caller_note = f" Twoje wykryte IP: {caller_ip}." if caller_ip else ""
        findings.append(RescueFinding(
            id="fw-fail2ban-active-bans",
            area="firewall",
            severity="error" if any(k in {"sshd", "ssh", "recidive"} for k in active_bans) else "warning",
            title=f"Fail2Ban aktywnie blokuje {len(all_ips)} adres(ów) IP w {len(active_bans)} jail(ach)",
            detail=f"Zbanowane IP: {preview_ips}{more}.{caller_note} Użyj `fixplesk rescue unban` aby interaktywnie wybrać lub odbanować IP.",
            evidence={"jails": active_bans, "banned_ips": all_ips, "caller_ip": caller_ip},
            suggested_commands=[
                f"fail2ban-client status {first_jail}",
                "fixplesk rescue unban",
                f"fixplesk rescue unban --ip {target_ip} --apply",
                f"fail2ban-client set {first_jail} unbanip {target_ip}",
            ],
        ))

    return findings, gaps
