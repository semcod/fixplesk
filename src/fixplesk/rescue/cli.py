"""CLI subcommands for zero-config inside-the-server diagnostics (`fixplesk rescue`)."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any, Callable

from .engine import ALL_SECTIONS, render_markdown, render_text, run_rescue_triage
from .unban import render_unban_text, run_fail2ban_unban

_SECTION_MAP = {
    "triage": ALL_SECTIONS,
    "ssh-doctor": ("ssh",),
    "plesk-core": ("plesk_core",),
    "firewall": ("firewall",),
    "fs-health": ("filesystem",),
    "network": ("network",),
    "vhosts": ("vhosts",),
    "system": ("system",),
    "packages": ("packages",),
}


def register(commands: Any) -> None:
    """Register the `rescue` subcommand group on the root CLI parser."""
    root = commands.add_parser(
        "rescue",
        help="Bezkonfiguracyjna diagnostyka serwera od środka (SSH, Plesk core, firewall, dysk/inody, pakiety)",
    )
    sub = root.add_subparsers(dest="rescue_action", required=True)

    specs = (
        ("triage", "Pełny przegląd ratunkowy hosta (SSH + Plesk + firewall + FS + sieć + vhosty + system + pakiety)"),
        ("ssh-doctor", "Diagnostyka sshd, gniazd ssh.socket, kluczy hosta, /run/sshd i portu"),
        ("plesk-core", "Stan rdzenia usług Plesk (sw-cp-server, sw-engine, mariadb, nginx/apache, dpkg)"),
        ("firewall", "Audyt odczytowy reguł iptables/nftables/ufw i banów Fail2Ban"),
        ("fs-health", "Kontrola partycji ro, miejsca na dysku, inodów df -i, lsof +L1 i OOM"),
        ("network", "Audyt interfejsów IP, routingu, resolv.conf, hosts.deny, Plesk Firewall i trybu Rescue"),
        ("vhosts", "Kontrola vhost_nginx.conf, nginx worker_rlimit_nofile, psa.Configurations, PHP-FPM i FS domen"),
        ("system", "Kontrola RAM/swap, load average, NTP, błędów MariaDB, procesów w stanie D i `plesk db`"),
        ("packages", "Lista zalecanych pakietów systemowych i Python do naprawy serwera"),
    )
    for name, help_text in specs:
        p = sub.add_parser(name, help=help_text)
        p.add_argument("--root", type=Path, default=Path("/"), help="Katalog główny (np. /mnt z Rescue OS)")
        p.add_argument("--ssh-port", type=int, default=22, help="Oczekiwany port TCP dla SSH (domyślnie 22)")
        if name in {"triage", "vhosts"}:
            p.add_argument("--domain", action="append", default=[], help="Domena vhost do kontroli (można powtarzać)")
        if name in {"triage", "firewall"}:
            p.add_argument("--interactive", action="store_true", help="Zapytaj interaktywnie o odbanowanie wykrytych IP Fail2Ban")
        p.add_argument("--format", choices=["json", "markdown", "text"], default="json")
        p.add_argument("--output", type=Path)

    unban_p = sub.add_parser("unban", help="Pokaż zbanowane IP w Fail2Ban i odbanuj wybrane lub bieżące IP")
    unban_p.add_argument("--ip", action="append", default=[], help="Adres IP do odbanowania (można powtarzać)")
    unban_p.add_argument("--me", action="store_true", help="Użyj wykrytego IP bieżącej sesji SSH")
    unban_p.add_argument("--jail", action="append", default=[], help="Ogranicz do wskazanego jaila Fail2Ban")
    unban_p.add_argument("--all", action="store_true", dest="unban_all", help="Odbanuj wszystkie zbanowane IP ze wszystkich jaili")
    unban_p.add_argument("--whitelist", action="store_true", help="Dodaj wybrane IP do ignoreip Fail2Ban")
    unban_p.add_argument("--apply", action="store_true", help="Wykonaj odbanowanie (domyślnie dry-run)")
    unban_p.add_argument("--dry-run", action="store_true", help="Wymuś tryb tylko podglądu bez pytania/mutacji")
    unban_p.add_argument("--interactive", action="store_true", help="Uruchom kreator wyboru IP i potwierdzenia [t/N]")
    unban_p.add_argument("--format", choices=["text", "json"], default="text")
    unban_p.add_argument("--output", type=Path)


def run(args: argparse.Namespace, emit: Callable[[Any, Path | None], None], *, runner: Any = None) -> int:
    """Execute a read-only `fixplesk rescue` action (or guarded interactive unban) and emit report."""
    action = str(getattr(args, "rescue_action", "triage"))
    if action == "unban":
        use_interactive = bool(
            getattr(args, "interactive", False)
            or (
                not getattr(args, "dry_run", False)
                and not getattr(args, "apply", False)
                and not getattr(args, "ip", [])
                and not getattr(args, "me", False)
                and not getattr(args, "unban_all", False)
                and sys.stdin.isatty()
            )
        )
        plan = run_fail2ban_unban(
            runner=runner,
            ips=tuple(getattr(args, "ip", ()) or ()),
            jails=tuple(getattr(args, "jail", ()) or ()),
            use_caller_ip=bool(getattr(args, "me", False)),
            unban_all=bool(getattr(args, "unban_all", False)),
            whitelist=bool(getattr(args, "whitelist", False)),
            apply=bool(getattr(args, "apply", False)),
            dry_run=bool(getattr(args, "dry_run", False)),
            interactive=use_interactive,
        )
        fmt = getattr(args, "format", "text")
        emit(render_unban_text(plan) if fmt == "text" else plan.model_dump(mode="json"), getattr(args, "output", None))
        if plan.applied and any(r.get("returncode", 1) != 0 for r in plan.results):
            return 3
        return 0

    sections = _SECTION_MAP[action]
    report = run_rescue_triage(
        runner=runner,
        root=args.root,
        ssh_port=int(getattr(args, "ssh_port", 22)),
        domains=tuple(getattr(args, "domain", ()) or ()),
        sections=sections,
    )
    fmt = getattr(args, "format", "json")
    if fmt == "text":
        emit(render_text(report), args.output)
    elif fmt == "markdown":
        emit(render_markdown(report), args.output)
    else:
        emit(report.model_dump(mode="json"), args.output)
    if getattr(args, "interactive", False) and any(f.id == "fw-fail2ban-active-bans" for f in report.findings):
        if sys.stdin.isatty():
            plan = run_fail2ban_unban(runner=runner, interactive=True)
            emit(render_unban_text(plan), None)
    return 0 if report.overall_status == "ok" else 3
