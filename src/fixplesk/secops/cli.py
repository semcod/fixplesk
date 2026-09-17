"""Offline security subcommands, intentionally separate from mutation paths."""
from __future__ import annotations

import argparse
import json
import os
import stat
from pathlib import Path
from typing import Any

from .engine import advisory_plan, analyze, catalog, render, safe_summary
from .importers import ImportContext, import_scanner, summarize_postqueue
from .models import SecurityBundle


def register(commands: Any) -> None:
    top = commands.add_parser("security", help="Offline: bazy danych, security, poczta, procesy; bez wykonania napraw")
    sub = top.add_subparsers(dest="security_command", required=True)
    cat = sub.add_parser("catalog", help="Procedury, źródła i stan integracji")
    cat.add_argument("--output", type=Path)
    schema = sub.add_parser("schema", help="Schemat obserwacji albo kontekstu importu")
    schema.add_argument("--kind", choices=["bundle", "import-context"], default="bundle")
    schema.add_argument("--output", type=Path)
    demo = sub.add_parser("demo", help="Syntetyczny pakiet aktualny w chwili generowania")
    demo.add_argument("--output", type=Path)
    for name in ("triage", "plan", "safe-summary"):
        p = sub.add_parser(name)
        p.add_argument("--input", type=Path, required=True)
        p.add_argument("--output", type=Path)
        if name == "triage":
            p.add_argument("--format", choices=["json", "markdown"], default="markdown")
        if name == "plan":
            p.add_argument("--finding", action="append", required=True)
    imp = sub.add_parser("import-scanner", help="Import zapisanego JSON Grype/Trivy; bez uruchamiania skanera")
    imp.add_argument("--input", type=Path, required=True)
    imp.add_argument("--context", type=Path, required=True)
    imp.add_argument("--format", choices=["grype", "trivy"], required=True)
    imp.add_argument("--output", type=Path)
    queue = sub.add_parser("queue-summary", help="Agregacja zapisanego postqueue -j; nie diagnozuje spamu")
    queue.add_argument("--input", type=Path, required=True)
    queue.add_argument("--output", type=Path)


def _read(path: Path) -> str:
    # Bounded read remains bounded even if the file grows after stat().
    # Do not block on named pipes/devices or follow an untrusted final symlink.
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("Wymagany jest zwykły lokalny plik wejściowy")
        data = stream.read(12_000_001)
    if len(data) > 12_000_000:
        raise ValueError("Plik przekracza limit 12 MB")
    return data.decode("utf-8")


def run(args: argparse.Namespace, emit: Any) -> int:
    cmd = args.security_command
    if cmd == "catalog":
        emit(catalog(), args.output)
    elif cmd == "schema":
        model = SecurityBundle if args.kind == "bundle" else ImportContext
        emit(model.model_json_schema(), args.output)
    elif cmd == "demo":
        from .demo import demo_bundle
        emit(demo_bundle().model_dump(mode="json"), args.output)
    elif cmd == "import-scanner":
        context = ImportContext.model_validate_json(_read(args.context))
        result = import_scanner(json.loads(_read(args.input)), context, args.format)
        emit(result.model_dump(mode="json"), args.output)
    elif cmd == "queue-summary":
        emit(summarize_postqueue(_read(args.input)), args.output)
    else:
        bundle = SecurityBundle.model_validate_json(_read(args.input))
        report = analyze(bundle)
        if cmd == "triage":
            emit(render(report) if args.format == "markdown" else report, args.output)
        elif cmd == "plan":
            emit(advisory_plan(report, args.finding), args.output)
        elif cmd == "safe-summary":
            emit(safe_summary(report), args.output)
        else:
            raise ValueError("Nieznana podkomenda bezpieczeństwa")
    # Success means analysis completed, never that the host is healthy.
    return 0
