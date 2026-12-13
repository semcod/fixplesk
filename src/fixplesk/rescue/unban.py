"""Fail2Ban ban inspection, caller-IP detection, allowlisted unban planning, and interactive selector."""
from __future__ import annotations

import ipaddress
import os
import re
from typing import Any, Callable, Literal, Mapping, Sequence

from pydantic import Field

from ..allowlist import CommandAllowlist
from ..errors import ConfigurationError
from ..models import Model
from ..security import redact
from ..transport import LocalRunner, Runner
from ._exec import resolve_bin, safe_run

_JAIL_LIST_RE = re.compile(r"Jail list:\s*(.+)$", re.MULTILINE)
_BANNED_COUNT_RE = re.compile(r"Currently banned:\s*(\d+)")
_BANNED_IPS_RE = re.compile(r"Banned IP list:\s*(.*)$", re.MULTILINE)
_WHO_PARENS_RE = re.compile(r"\(([^()\s]+)\)\s*$")


class BanEntry(Model):
    """Single deduplicated banned IP with all matching Fail2Ban jails."""

    ip: str
    jails: list[str] = Field(default_factory=list)
    is_caller_ip: bool = False


class UnbanPlan(Model):
    """Structured plan and execution record for Fail2Ban IP unbanning."""

    schema_version: Literal["fixplesk.rescue-unban/v1"] = "fixplesk.rescue-unban/v1"
    caller_ip: str | None = None
    bans: list[BanEntry] = Field(default_factory=list)
    selected_ips: list[str] = Field(default_factory=list)
    selected_jails: list[str] = Field(default_factory=list)
    whitelist: bool = False
    commands: list[list[str]] = Field(default_factory=list)
    applied: bool = False
    cancelled: bool = False
    results: list[dict[str, Any]] = Field(default_factory=list)
    gaps: list[str] = Field(default_factory=list)


def validate_ip_address(value: str) -> str:
    """Validate and normalize an IPv4 or IPv6 address."""
    cleaned = str(value or "").strip()
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError as exc:
        raise ConfigurationError(
            f"Nieprawidłowy adres IP: {value!r}",
            error_code="FIXPLESK-RESCUE-IP-001",
        ) from exc


def _try_normalize_ip(candidate: str) -> str | None:
    try:
        return str(ipaddress.ip_address(candidate.strip()))
    except ValueError:
        return None


def detect_caller_ip(
    env: Mapping[str, str] | None = None,
    runner: Runner | None = None,
) -> str | None:
    """Detect caller IP from SSH_CLIENT, SSH_CONNECTION, or `who -m` (returns None on KVM local tty)."""
    source = env if env is not None else os.environ
    for var in ("SSH_CLIENT", "SSH_CONNECTION"):
        raw = str(source.get(var, "") or "").strip()
        if raw:
            first = raw.split()[0]
            normalized = _try_normalize_ip(first)
            if normalized:
                return normalized

    if runner is not None:
        who_bin = resolve_bin(("/usr/bin/who", "/bin/who"))
        if who_bin:
            for args in ([who_bin, "-m", "--ips"], [who_bin, "-m"]):
                try:
                    res = runner.run(args)
                except Exception:
                    continue
                if res.returncode != 0 or not res.stdout.strip():
                    continue
                m = _WHO_PARENS_RE.search(res.stdout.strip().splitlines()[0])
                if m:
                    normalized = _try_normalize_ip(m.group(1))
                    if normalized:
                        return normalized
    return None


def collect_fail2ban_bans(
    runner: Runner | None,
    *,
    fail2ban_bin: str | None = None,
    gaps: list[str] | None = None,
) -> dict[str, list[str]]:
    """Collect active banned IPs per Fail2Ban jail without mutating system state."""
    if runner is None:
        return {}
    bin_path = fail2ban_bin or resolve_bin(("/usr/bin/fail2ban-client", "/usr/sbin/fail2ban-client"))
    if not bin_path:
        return {}
    gap_list = gaps if gaps is not None else []
    res = safe_run(runner, [bin_path, "status"], label="fail2ban-client status", gaps=gap_list)
    if res is None or res.returncode != 0:
        return {}
    jm = _JAIL_LIST_RE.search(res.stdout)
    jails = [j.strip() for j in jm.group(1).split(",") if j.strip()] if jm else []
    active_bans: dict[str, list[str]] = {}
    for jail in jails[:30]:
        jres = safe_run(runner, [bin_path, "status", jail], label=f"fail2ban-client status {jail}", gaps=gap_list)
        if jres is None or jres.returncode != 0:
            continue
        cnt_m = _BANNED_COUNT_RE.search(jres.stdout)
        if cnt_m and int(cnt_m.group(1)) > 0:
            ips_m = _BANNED_IPS_RE.search(jres.stdout)
            ips = [tok.strip() for tok in ips_m.group(1).split() if tok.strip()] if ips_m else []
            if ips:
                active_bans[jail] = ips[:100]
    return active_bans


def build_ban_entries(
    jails_map: Mapping[str, Sequence[str]],
    *,
    caller_ip: str | None = None,
) -> list[BanEntry]:
    """Deduplicate banned IPs across jails, highlighting caller_ip first."""
    by_ip: dict[str, set[str]] = {}
    for jail, ips in jails_map.items():
        for raw_ip in ips:
            norm = _try_normalize_ip(raw_ip) or str(raw_ip).strip()
            if not norm:
                continue
            by_ip.setdefault(norm, set()).add(jail)

    entries = [
        BanEntry(
            ip=ip,
            jails=sorted(jails),
            is_caller_ip=(caller_ip is not None and ip == caller_ip),
        )
        for ip, jails in by_ip.items()
    ]
    entries.sort(key=lambda e: (not e.is_caller_ip, -len(e.jails), e.ip))
    return entries


def build_unban_commands(
    fail2ban_bin: str,
    ips: Sequence[str],
    *,
    jails_map: Mapping[str, Sequence[str]],
    selected_jails: Sequence[str] = (),
    whitelist: bool = False,
) -> list[list[str]]:
    """Build allowlisted `fail2ban-client` commands for the chosen IPs and jails."""
    al = CommandAllowlist()
    normalized_ips = list(dict.fromkeys(validate_ip_address(ip) for ip in ips))
    commands: list[list[str]] = []
    explicit_jails = [j.strip() for j in selected_jails if j.strip()]

    for ip in normalized_ips:
        matching_jails = [
            jail
            for jail, banned in sorted(jails_map.items())
            if ip in [(_try_normalize_ip(x) or x.strip()) for x in banned]
        ]
        target_jails = explicit_jails or matching_jails
        if target_jails:
            for jail in target_jails:
                commands.append(al.validate([fail2ban_bin, "set", jail, "unbanip", ip], require_root=False))
                if whitelist:
                    commands.append(al.validate([fail2ban_bin, "set", jail, "addignoreip", ip], require_root=False))
        else:
            commands.append(al.validate([fail2ban_bin, "unban", ip], require_root=False))
    return commands


def interactive_select_unban(
    entries: Sequence[BanEntry],
    *,
    caller_ip: str | None,
    input_fn: Callable[[str], str] = input,
    output_fn: Callable[[str], None] = print,
) -> tuple[list[str], bool, bool]:
    """Interactively select IP(s) to unban and require fail-closed [t/N] confirmation."""
    output_fn("=== Fail2Ban Rescue Unban ===")
    if caller_ip:
        output_fn(f"Wykryte IP Twojej bieżącej sesji: {caller_ip}")
    else:
        output_fn("Nie wykryto zdalnego IP z SSH_CLIENT/SSH_CONNECTION (np. konsola KVM/VNC).")

    if entries:
        output_fn("Aktualnie zbanowane adresy IP:")
        for idx, entry in enumerate(entries, start=1):
            tag = " <-- TWOJE AKTUALNE IP" if entry.is_caller_ip else ""
            output_fn(f"  [{idx}] {entry.ip} (jaile: {', '.join(entry.jails)}){tag}")
    else:
        output_fn("Brak zbanowanych IP zgłoszonych przez fail2ban-client.")

    if caller_ip:
        prompt = f"Podaj numer z listy, IP lub [Enter={caller_ip}, all=wszystkie, n=anuluj]: "
        default_ips = [caller_ip]
    elif entries:
        prompt = f"Podaj numer (np. 1 lub 1,2), IP lub [Enter={entries[0].ip}, all=wszystkie, n=anuluj]: "
        default_ips = [entries[0].ip]
    else:
        prompt = "Podaj adres IP do odbanowania (lub 'n' aby anulować): "
        default_ips = []

    choice = input_fn(prompt).strip()
    lowered = choice.lower()
    if lowered in {"n", "no", "nie", "q", "quit", "exit"}:
        return [], False, False

    selected: list[str] = []
    if not choice:
        selected = default_ips
    elif lowered in {"all", "wszystkie"}:
        selected = [e.ip for e in entries]
    else:
        for part in [p.strip() for p in choice.split(",") if p.strip()]:
            if part.isdigit():
                idx = int(part)
                if idx < 1 or idx > len(entries):
                    raise ConfigurationError(f"Numer spoza listy zbanowanych IP: {idx}", error_code="FIXPLESK-RESCUE-IP-002")
                selected.append(entries[idx - 1].ip)
            else:
                selected.append(validate_ip_address(part))

    selected = list(dict.fromkeys(selected))
    if not selected:
        return [], False, False

    confirm = input_fn(f"Odbanować wskazane IP ({', '.join(selected)})? [t/N]: ").strip().lower()
    if confirm not in {"t", "tak", "y", "yes"}:
        return selected, False, False

    wl_ans = input_fn("Dodać wskazane IP do ignoreip Fail2Ban (whitelist)? [t/N]: ").strip().lower()
    return selected, True, wl_ans in {"t", "tak", "y", "yes"}


def run_fail2ban_unban(
    runner: Runner | None = None,
    *,
    ips: Sequence[str] = (),
    jails: Sequence[str] = (),
    use_caller_ip: bool = False,
    unban_all: bool = False,
    whitelist: bool = False,
    apply: bool = False,
    dry_run: bool = False,
    interactive: bool = False,
    fail2ban_bin: str | None = None,
    env: Mapping[str, str] | None = None,
    input_fn: Callable[[str], str] = input,
    output_fn: Callable[[str], None] = print,
) -> UnbanPlan:
    """Inspect Fail2Ban bans, resolve target IPs/jails, and optionally execute allowlisted unbans."""
    effective_runner = runner or LocalRunner(timeout=15)
    gaps: list[str] = []
    bin_path = fail2ban_bin or resolve_bin(("/usr/bin/fail2ban-client", "/usr/sbin/fail2ban-client")) or "/usr/bin/fail2ban-client"

    caller_ip = detect_caller_ip(env=env, runner=effective_runner)
    jails_map = collect_fail2ban_bans(effective_runner, fail2ban_bin=bin_path, gaps=gaps)
    entries = build_ban_entries(jails_map, caller_ip=caller_ip)

    chosen_ips: list[str] = [validate_ip_address(ip) for ip in ips]
    if use_caller_ip:
        if not caller_ip:
            raise ConfigurationError(
                "Nie wykryto IP sesji (--me wymaga SSH_CLIENT, SSH_CONNECTION lub `who -m`; użyj --ip lub trybu interaktywnego).",
                error_code="FIXPLESK-RESCUE-IP-003",
            )
        chosen_ips.append(caller_ip)
    if unban_all:
        chosen_ips.extend(e.ip for e in entries)

    cancelled = False
    confirmed_apply = bool(apply and not dry_run)
    effective_whitelist = bool(whitelist)

    if interactive and not dry_run and not chosen_ips:
        chosen_ips, confirmed_apply, wl_choice = interactive_select_unban(
            entries,
            caller_ip=caller_ip,
            input_fn=input_fn,
            output_fn=output_fn,
        )
        effective_whitelist = effective_whitelist or wl_choice
        if not confirmed_apply:
            cancelled = True

    chosen_ips = list(dict.fromkeys(chosen_ips))
    if not chosen_ips and entries and not cancelled and not interactive:
        chosen_ips = [caller_ip] if (caller_ip and any(e.ip == caller_ip for e in entries)) else [entries[0].ip]

    commands = (
        build_unban_commands(
            bin_path,
            chosen_ips,
            jails_map=jails_map,
            selected_jails=jails,
            whitelist=effective_whitelist,
        )
        if chosen_ips
        else []
    )

    results: list[dict[str, Any]] = []
    applied = False
    if confirmed_apply and commands and not dry_run:
        applied = True
        for argv in commands:
            res = safe_run(effective_runner, argv, label=" ".join(argv), gaps=gaps)
            if res is None:
                results.append({"command": argv, "returncode": 1, "stdout": "", "stderr": "execution error"})
            else:
                results.append(
                    {
                        "command": argv,
                        "returncode": res.returncode,
                        "stdout": str(redact(res.stdout.strip())),
                        "stderr": str(redact(res.stderr.strip())),
                    }
                )

    return UnbanPlan(
        caller_ip=caller_ip,
        bans=entries,
        selected_ips=chosen_ips,
        selected_jails=[j.strip() for j in jails if j.strip()],
        whitelist=effective_whitelist,
        commands=commands,
        applied=applied,
        cancelled=cancelled,
        results=results,
        gaps=gaps,
    )


def render_unban_text(plan: UnbanPlan) -> str:
    """Render concise operator-friendly Polish summary of Fail2Ban bans and unban commands."""
    lines = ["fixplesk rescue unban"]
    lines.append(f"caller_ip={plan.caller_ip or 'nie wykryto (KVM/brak SSH_CLIENT)'} applied={plan.applied} cancelled={plan.cancelled}")
    if plan.bans:
        lines.append("--- BANNED IPS ---")
        for idx, b in enumerate(plan.bans, start=1):
            mark = " <-- TWOJE IP" if b.is_caller_ip else ""
            lines.append(f"  [{idx}] {b.ip} (jaile: {', '.join(b.jails)}){mark}")
    else:
        lines.append("--- BANNED IPS --- (brak aktywnych banów)")

    if plan.commands:
        header = "--- EXECUTED COMMANDS ---" if plan.applied else "--- DRY-RUN COMMANDS (dodaj --apply albo uruchom interaktywnie) ---"
        lines.append(header)
        for cmd in plan.commands:
            lines.append(f"  $ {' '.join(cmd)}")

    if plan.results:
        lines.append("--- RESULTS ---")
        for item in plan.results:
            rc = item.get("returncode")
            detail = item.get("stdout") or item.get("stderr") or "ok"
            lines.append(f"  exit={rc}: {' '.join(item['command'])} -> {detail}")

    if plan.gaps:
        lines.append("--- GAPS ---")
        for g in plan.gaps:
            lines.append(f"  - {g}")
    return "\n".join(lines) + "\n"
