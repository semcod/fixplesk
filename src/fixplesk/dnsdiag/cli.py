"""CLI for the read-only Plesk/Cloudflare DNS divergence analyzer."""
from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any, Callable

from ..errors import ConfigurationError
from .analyzer import analyze
from .collect import collect_live, load_evidence, load_module, load_records
from .models import DnsEvidence
from .report import render_html, render_markdown, render_text


def register(commands: argparse._SubParsersAction) -> None:
    p = commands.add_parser(
        "dns-audit",
        help="Analiza rozbieżności Plesk DNS / moduł Cloudflare / authoritative DNS; tylko odczyt",
    )
    p.add_argument("--evidence", type=Path, help="Offline JSON DnsEvidence; bez sieci")
    p.add_argument("--domain", help="Domena do live DNS; wymaga --allow-network")
    p.add_argument("--host", action="append", default=[], help="Host do sprawdzenia (można powtarzać)")
    p.add_argument("--expected-origin", action="append", default=[], dest="expected_origins",
                   help="Oczekiwany adres IP origin (można powtarzać)")
    p.add_argument("--plesk-dns", type=Path, help="JSON z GET /dns/records")
    p.add_argument("--module-state", type=Path, help="JSON z domainRecords modułu Cloudflare")
    p.add_argument("--nameserver", action="append", default=[], help="Delegowany NS (można powtarzać)")
    p.add_argument("--samples", type=int, default=12, help="Liczba powtórzonych próbek na NS (1..100)")
    p.add_argument("--allow-network", action="store_true", help="Zezwól na live zapytania DNS (dig)")
    p.add_argument("--output", type=Path)
    p.add_argument("--format", choices=["json", "markdown", "text", "html"], default="json")


def _live(args: argparse.Namespace) -> DnsEvidence:
    evidence = collect_live(
        domain=args.domain,
        hosts=args.host or None,
        expected_origins=args.expected_origins,
        nameservers=args.nameserver,
        samples=args.samples,
    )
    if args.plesk_dns:
        evidence.plesk_records = load_records(args.plesk_dns)
    if args.module_state:
        evidence.module = load_module(args.module_state)
    # Revalidate cross-field constraints (module domain, duplicate NS/hosts).
    return DnsEvidence.model_validate(evidence.model_dump(mode="json"))


def run(args: argparse.Namespace, emit: Callable[[Any, Path | None], None]) -> int:
    if args.evidence:
        if args.allow_network:
            raise ConfigurationError("--evidence jest offline; nie łącz go z --allow-network")
        if args.domain or args.host or args.expected_origins or args.plesk_dns or args.module_state or args.nameserver:
            raise ConfigurationError("--evidence zawiera pełny zestaw; nie mieszaj go z live/Plesk argumentami")
        evidence = load_evidence(args.evidence)
    else:
        if not args.domain:
            raise ConfigurationError("Podaj --evidence albo --domain z --allow-network")
        if not args.allow_network:
            raise ConfigurationError("Live DNS wymaga jawnego --allow-network")
        if args.plesk_dns is None and args.module_state is None:
            raise ConfigurationError(
                "Live audit wymaga --plesk-dns i/lub --module-state; same odpowiedzi DNS nie pozwalają "
                "odróżnić strefy Plesk od obcego obiektu"
            )
        evidence = _live(args)
    report = analyze(evidence)
    if args.format == "json":
        payload: str | dict[str, Any] = report.model_dump(mode="json")
    elif args.format == "markdown":
        payload = render_markdown(report)
    elif args.format == "html":
        payload = render_html(report)
    else:
        payload = render_text(report)
    emit(payload, args.output)
    return 0 if report.status == "ok" else 3
