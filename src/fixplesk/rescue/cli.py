"""CLI subcommands for zero-config inside-the-server diagnostics (`fixplesk rescue`)."""
from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any, Callable

from .engine import ALL_SECTIONS, render_markdown, render_text, run_rescue_triage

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
        p.add_argument("--format", choices=["json", "markdown", "text"], default="json")
        p.add_argument("--output", type=Path)


def run(args: argparse.Namespace, emit: Callable[[Any, Path | None], None], *, runner: Any = None) -> int:
    """Execute a read-only `fixplesk rescue` action and emit report."""
    action = str(getattr(args, "rescue_action", "triage"))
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
    return 0 if report.overall_status == "ok" else 3
