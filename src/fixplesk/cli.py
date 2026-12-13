"""Polish CLI. Offline commands work without configuration or network access."""
from __future__ import annotations

import argparse
import json
import os
import sys
from importlib.resources import files
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from . import __version__
from .backup import BackupManifest
from .collector import Collector
from .config import METHODS, Config, LLMConfig, default_path, init_config, load_config
from .diagnostics import diagnose
from .dsl import load_rules
from .errors import AuthorizationError, ConfigurationError, FixpleskError
from .executor import Executor
from .explain import explain_plan, render_explanation
from .graph import correlation_graph, to_dot
from .llm import LLMEngine, provider_info
from .models import DiagnosticReport, ExecutionReport, Plan, ReadCheck, RuleSet, Snapshot, Step
from .privacy import private_payload
from .recovery import inventory_digest
from .reports import render_report
from .security import atomic_write, redact
from .sources import KnowledgeBase, catalogue
from .store import Store
from .tools import default_registry
from .transport import HTTP, make_runner


def read_model(path: Path, model: Any) -> Any:
    if path.stat().st_size > 12_000_000:
        raise ConfigurationError("Plik JSON przekracza limit 12 MB")
    return model.model_validate_json(path.read_bytes())


def emit(value: Any, output: Path | None = None) -> None:
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, indent=2)
    if not text.endswith("\n"):
        text += "\n"
    if output:
        atomic_write(output, text)
    else:
        print(text, end="")


def demo_snapshot() -> Snapshot:
    return Snapshot.model_validate_json(files("fixplesk").joinpath("data/demo.json").read_text(encoding="utf-8"))


def _wizard(args: argparse.Namespace) -> None:
    interactive = not args.non_interactive and sys.stdin.isatty()
    domain, tenant, root, model = args.domain, args.tenant, args.root, args.model
    if interactive:
        domain = input(f"Domena [{domain}]: ").strip() or domain
        tenant = input(f"Identyfikator konta [{tenant}]: ").strip() or tenant
        root = input(f"Rzeczywisty document_root [{root}]: ").strip() or root
        model = input("Pełne ID LiteLLM openrouter/dostawca/model (Enter = bez LLM): ").strip() or model
    path = args.config or default_path()
    init_config(path, domain=domain, tenant=tenant, root=root, model=model,
                role="admin" if args.admin else "user")
    emit({"config": str(path), "mode": "0600", "mutations_enabled": False,
          "next": "Sprawdź inventory i paths. Klucze ustaw w środowisku; nie są zapisywane w konfiguracji.",
          "llm_key_env": "OPENROUTER_API_KEY", "llm_model_configured": bool(model)})


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="fixplesk", description="Diagnostyka Plesk + WordPress. Naprawy domyślnie dry-run.")
    p.add_argument("--version", action="version", version=f"fixplesk {__version__}")
    p.add_argument("--config", type=Path, help="Zaufane inventory TOML 0600; opcja PRZED podkomendą")
    commands = p.add_subparsers(dest="command", required=True)
    from .secops.cli import register as register_security
    register_security(commands)
    from .assurance.cli import register as register_guard
    register_guard(commands)
    from .hygiene.cli import register as register_hygiene
    register_hygiene(commands)
    from .dnsdiag.cli import register as register_dns
    register_dns(commands)
    from .websecurity.cli import register as register_websecurity
    register_websecurity(commands)
    from .rescue.cli import register as register_rescue
    register_rescue(commands)
    from .cotutorial_cli import register as register_cotutorial
    register_cotutorial(commands)

    def output(command: argparse.ArgumentParser, formats: bool = False) -> None:
        command.add_argument("--output", type=Path)
        if formats:
            command.add_argument("--format", choices=["json", "markdown", "html", "text"], default="json")

    init = commands.add_parser("init", help="Utwórz bezpieczną konfigurację; nie nadpisuje istniejącej")
    init.add_argument("--non-interactive", action="store_true")
    init.add_argument("--domain", default="example.com")
    init.add_argument("--tenant", default="local")
    init.add_argument("--root", default="/var/www/vhosts/example.com/httpdocs")
    init.add_argument("--model", default="")
    init.add_argument("--admin", action="store_true", help="Deklaracja operatora, nie nadanie uprawnień systemowych")
    demo = commands.add_parser("demo", help="Przykład offline bez sieci, kluczy i serwera")
    output(demo, True)
    demo.add_argument("--plan-out", type=Path)
    demo.add_argument("--snapshot-out", type=Path)
    collect = commands.add_parser("collect", help="Zbierz snapshot z jawnych metod inventory")
    collect.add_argument("--domain", required=True)
    collect.add_argument("--save", action="store_true", help="Zapisz także w prywatnej bazie SQLite")
    output(collect)
    diag = commands.add_parser("diagnose", help="Analiza offline JSON albo odczyt wybranej domeny")
    origin = diag.add_mutually_exclusive_group(required=True)
    origin.add_argument("--domain")
    origin.add_argument("--snapshot", type=Path)
    diag.add_argument("--rules", type=Path)
    diag.add_argument("--plan-out", type=Path)
    diag.add_argument("--llm", action="store_true")
    diag.add_argument("--offline", action="store_true", help="Tylko snapshot; zabrania LLM, zbierania live i pobierania źródeł")
    diag.add_argument("--allow-remote", action="store_true")
    diag.add_argument("--fetch-sources", action="store_true", help="Pobierz do 5 pierwotnych źródeł dla rozpoznań")
    diag.add_argument("--proposal-out", type=Path)
    output(diag, True)
    local = commands.add_parser("triage", help="Rozbudowane procedury, hipotezy i brakujące dowody; zawsze bez sieci/LLM")
    local.add_argument("--snapshot", type=Path, required=True)
    local.add_argument("--evidence", type=Path)
    local.add_argument("--plan-out", type=Path, help="Eksport opisowy DSL, bez narzędzi i zmian")
    local.add_argument("--format", choices=["json", "markdown", "text"], default="markdown")
    output(local)
    books = commands.add_parser("runbooks", help="Lokalny katalog rozbudowanych procedur")
    books.add_argument("action", choices=["list", "show", "validate", "search"])
    books.add_argument("value", nargs="?")
    books.add_argument("--backend", choices=["builtin", "sklearn"], default="builtin")
    output(books)
    docroot = commands.add_parser("docroot-plan", help="Propozycja i rollback parametru docroot z zapisanych dowodów; bez apply")
    docroot.add_argument("--input", type=Path, required=True)
    docroot.add_argument("--backend", choices=["builtin", "z3"], default="builtin")
    docroot.add_argument("--format", choices=["json", "markdown", "text"], default="markdown")
    output(docroot)
    caps = commands.add_parser("capability-check", help="Analiza zapisanej pomocy CLI, bez komend na serwerze")
    caps.add_argument("--input", type=Path, required=True)
    output(caps)
    protocol = commands.add_parser("protocol-simulate", help="Model przejść awaryjnych; nie wykonuje napraw")
    protocol.add_argument("--events", required=True, help="Tablica JSON zdarzeń protokołu")
    output(protocol)
    dag = commands.add_parser("workflow-order", help="Kolejność zależności przykładowego planu docroot")
    dag.add_argument("--backend", choices=["builtin", "networkx"], default="builtin")
    output(dag)
    metrics = commands.add_parser("metrics-check", help="Lokalny opis odstępstw MAD, bez diagnozy przyczyn i napraw")
    metrics.add_argument("--input", type=Path, required=True)
    output(metrics)
    scan = commands.add_parser("scan-all", help="Równoległy odczyt wyłącznie zatwierdzonych domen")
    scan.add_argument("--limit", type=int, default=100)
    scan.add_argument("--workers", type=int, default=4)
    scan.add_argument("--rules", type=Path)
    output(scan)
    discovery = commands.add_parser("discover", help="Kandydaci inventory; nigdy nie przyznaje dostępu ani nie zapisuje konfiguracji")
    discovery.add_argument("--method", choices=["plesk_rest", "plesk_xml", "plesk_cli", "wp_toolkit"], required=True)
    output(discovery)
    rules = commands.add_parser("rules", help="Lista/walidacja reguł DSL")
    rules.add_argument("action", choices=["list", "validate"])
    rules.add_argument("--file", type=Path)
    output(rules)
    tools = commands.add_parser("tools", help="Pełny rejestr wraz ze schematami argumentów")
    tools.add_argument("action", choices=["list"], nargs="?", default="list")
    output(tools)
    schema = commands.add_parser("schema", help="Eksport JSON Schema")
    schema.add_argument("kind", choices=["snapshot", "rules", "plan", "config", "report", "execution", "backup", "evidence", "docroot", "capability", "runbooks"])
    output(schema)
    make = commands.add_parser("make-plan", help="Utwórz pojedynczy plan ręczny bez wykonania")
    make.add_argument("--domain", required=True)
    make.add_argument("--tool", required=True)
    make.add_argument("--args", default="{}", help="Obiekt JSON argumentów narzędzia")
    make.add_argument("--failure-policy", choices=["stop", "rollback_verified"], default="stop")
    make.add_argument("--reason", default="")
    make.add_argument("--preconditions", default="[]", help="JSON listy ReadCheck")
    make.add_argument("--postconditions", default="[]", help="JSON listy ReadCheck")
    make.add_argument("--manual-recovery", default="")
    output(make)
    digest = commands.add_parser("plan-digest", help="Oblicz SHA-256 treści planu do zatwierdzenia")
    digest.add_argument("plan", type=Path)
    apply = commands.add_parser("apply", help="Domyślnie dry-run. Wykonanie tylko z --execute i dokładnym SHA-256")
    apply.add_argument("--plan", type=Path, required=True)
    mode = apply.add_mutually_exclusive_group()
    mode.add_argument("--execute", action="store_true")
    mode.add_argument("--dry-run", action="store_true")
    apply.add_argument("--approve")
    apply.add_argument("--backup-manifest", "--backup-ref", dest="backup_ref", help="Manifest JSON lokalnego artefaktu kopii")
    apply.add_argument("--allow-server-wide", action="store_true")
    apply.add_argument("--approve-llm", action="store_true")
    apply.add_argument("--accept-manual-recovery", action="store_true")
    apply.add_argument("--approve-destructive", action="store_true")
    apply.add_argument("--format", choices=["json", "text", "markdown"], default="json")
    output(apply)
    explain = commands.add_parser("explain", help="Krok po kroku: dowody, walidacja, ryzyka, rollback; bez procesów")
    explain.add_argument("--plan", type=Path, required=True)
    explain.add_argument("--format", choices=["text", "markdown", "json"], default="text")
    output(explain)
    preflight = commands.add_parser("preflight", help="Jawne kontrole live bez planowanych zmian (WP bootstrap może mieć efekty)")
    preflight.add_argument("--plan", type=Path, required=True)
    output(preflight)
    bind = commands.add_parser("bind-plan", help="Powiąż plan ze sprawdzonym inventory; zmienia SHA-256, nie uruchamia zmian")
    bind.add_argument("--plan", type=Path, required=True)
    output(bind)
    preview = commands.add_parser("llm-preview", help="Pokaż zminimalizowany payload i raport prywatności; bez sieci")
    preview.add_argument("--snapshot", type=Path, required=True)
    output(preview)
    info = commands.add_parser("llm-info", help="Dostawca, endpoint i polityka LLM; bez sieci i odczytu klucza")
    output(info)
    recovery = commands.add_parser("recovery", help="Stan przerwanego planu i jawne uzgodnienie przez operatora; bez automatycznego resume")
    recovery.add_argument("action", choices=["status", "reconcile"])
    recovery.add_argument("--digest", required=True)
    recovery.add_argument("--approve", default="")
    recovery.add_argument("--note", default="")
    recovery.add_argument("--snapshot", type=Path)
    recovery.add_argument("--confirm-quiescent", action="store_true")
    output(recovery)
    twin = commands.add_parser("twin-export", help="Obserwacja site/docroot w formacie URI-twin; nie źródło uprawnień")
    twin.add_argument("--snapshot", type=Path, required=True)
    twin.add_argument("--instance-id", required=True)
    output(twin)
    twincheck = commands.add_parser("twin-validate", help="Sprawdź zakres, świeżość i hash faktu; bez nadawania uprawnień")
    twincheck.add_argument("--fact", type=Path, required=True)
    twincheck.add_argument("--instance-id", required=True)
    output(twincheck)
    source = commands.add_parser("sources", help="Katalog, jawne pobieranie i lokalne wyszukiwanie")
    source.add_argument("action", choices=["list", "fetch", "search"])
    source.add_argument("value", nargs="?")
    source.add_argument("--include-secondary", action="store_true")
    source.add_argument("--refresh", action="store_true")
    output(source)
    audit = commands.add_parser("audit", help="Odczyt audytu lub weryfikacja lokalnego łańcucha skrótów")
    audit.add_argument("action", choices=["show", "verify"])
    audit.add_argument("--limit", type=int, default=100)
    output(audit)
    doctor = commands.add_parser("doctor", help="Sprawdź konfigurację, ścieżki i obecność kluczy; bez sieci i procesów")
    output(doctor)
    graph = commands.add_parser("graph", help="Graf relacji Domain/WpInstance/Config/Error/Tool")
    graph.add_argument("--snapshot", type=Path, required=True)
    graph.add_argument("--rules", type=Path)
    graph.add_argument("--format", choices=["json", "dot"], default="json")
    output(graph)
    export = commands.add_parser("export-plesk", help="Eksport bez surowych logów dla czytnika raportów w Plesk")
    export.add_argument("--report", type=Path, required=True)
    export.add_argument("--output-dir", type=Path, required=True)
    proposals = commands.add_parser("proposals", help="Wygeneruj propozycje planfile.ticket-proposal.v1 bez tworzenia ticketów")
    proposals.add_argument("--report", type=Path, required=True)
    proposals.add_argument("--evidence-id", default="")
    output(proposals)
    return p


def _run(args: argparse.Namespace) -> int:
    if args.command == "guard":
        from .assurance.cli import run as run_guard
        return run_guard(args, emit)
    if args.command == "security":
        from .secops.cli import run as run_security
        return run_security(args, emit)
    if args.command == "hygiene":
        from .hygiene.cli import run as run_hygiene
        return run_hygiene(args, emit)
    if args.command == "dns-audit":
        from .dnsdiag.cli import run as run_dns
        return run_dns(args, emit)
    if args.command in {"domain-registry", "site-security", "security-backends", "security-sensor", "security-uribus"}:
        from .websecurity.cli import run as run_websecurity
        return run_websecurity(args, emit)
    if args.command == "rescue":
        from .rescue.cli import run as run_rescue
        return run_rescue(args, emit)
    if args.command == "cotutorial":
        from .cotutorial_cli import run as run_cotutorial
        return run_cotutorial(args, emit)
    cmd = args.command
    registry = default_registry()
    if cmd == "init":
        _wizard(args)
    elif cmd == "triage":
        from .offline import EvidenceBundle, advisory_plan, render_triage, triage
        snapshot = read_model(args.snapshot, Snapshot)
        evidence = read_model(args.evidence, EvidenceBundle) if args.evidence else None
        data = triage(snapshot, evidence)
        emit(data if args.format == "json" else render_triage(data), args.output)
        if args.plan_out:
            emit(advisory_plan(snapshot, data).model_dump_json(indent=2), args.plan_out)
    elif cmd == "runbooks":
        from .offline import load_runbooks
        cat = load_runbooks()
        if args.action == "list":
            emit([{"id": b.id, "title": b.title, "patterns": b.patterns} for b in cat.runbooks], args.output)
        elif args.action == "validate":
            known = {s["id"] for s in catalogue()}
            if {ref for b in cat.runbooks for ref in b.docs_refs} - known:
                raise ConfigurationError("Nieznane referencje w katalogu offline")
            emit({"valid": True, "runbooks": len(cat.runbooks), "checks": len(cat.checks),
                  "hypotheses": sum(len(b.hypotheses) for b in cat.runbooks)}, args.output)
        elif args.action == "search":
            from .local_analysis import search_runbooks
            emit(search_runbooks(args.value or "", backend=args.backend), args.output)
        else:
            book = next((b for b in cat.runbooks if b.id == args.value), None)
            if book is None:
                raise ConfigurationError("Nieznana procedura; użyj runbooks list")
            emit(book.model_dump(mode="json"), args.output)
    elif cmd == "docroot-plan":
        from .docroot import DocrootInvestigation, propose_docroot, render_docroot
        data = propose_docroot(read_model(args.input, DocrootInvestigation), backend=args.backend)
        emit(data if args.format == "json" else render_docroot(data), args.output)
        return 3 if data["status"] == "blocked" else 0
    elif cmd == "capability-check":
        from .docroot import CapabilityCapture, parse_capabilities
        data = parse_capabilities(read_model(args.input, CapabilityCapture))
        emit(data, args.output)
        return 0 if data["docroot_recipe_supported"] else 3
    elif cmd == "protocol-simulate":
        from .workflow import simulate_protocol
        events = json.loads(args.events)
        if not isinstance(events, list) or any(not isinstance(e, str) for e in events):
            raise ConfigurationError("Zdarzenia muszą być listą stringów")
        emit(simulate_protocol(events), args.output)
    elif cmd == "workflow-order":
        from .workflow import docroot_order
        emit({"backend": args.backend, "order": docroot_order(args.backend), "executed": False}, args.output)
    elif cmd == "metrics-check":
        from .local_analysis import robust_metric_check
        if args.input.stat().st_size > 4_000_000:
            raise ConfigurationError("Plik metryk przekracza 4 MB")
        data = json.loads(args.input.read_text())
        if not isinstance(data, dict) or set(data) - {"baseline", "observations", "threshold"}:
            raise ConfigurationError("Metryki wymagają baseline, observations i opcjonalnie threshold")
        if not isinstance(data.get("baseline"), list) or not isinstance(data.get("observations"), list):
            raise ConfigurationError("baseline i observations muszą być listami")
        emit(robust_metric_check(data["baseline"], data["observations"], threshold=data.get("threshold", 3.5)), args.output)
    elif cmd == "demo":
        snapshot = demo_snapshot()
        report = diagnose(snapshot)
        emit(render_report(report, args.format), args.output)
        if args.plan_out:
            emit(report.plan.model_dump_json(indent=2), args.plan_out)
        if args.snapshot_out:
            emit(report.snapshot.model_dump_json(indent=2), args.snapshot_out)
    elif cmd == "rules":
        rule_set = load_rules(args.file, validate_tool=registry.validate)
        emit({"valid": True, "count": len(rule_set.rules)} if args.action == "validate" else rule_set.model_dump(mode="json"), args.output)
    elif cmd == "tools":
        emit(registry.list(), args.output)
    elif cmd == "schema":
        from .docroot import CapabilityCapture, DocrootInvestigation
        from .offline import EvidenceBundle, RunbookCatalogue
        models = {"snapshot": Snapshot, "rules": RuleSet, "plan": Plan, "config": Config, "report": DiagnosticReport, "execution": ExecutionReport, "backup": BackupManifest, "evidence": EvidenceBundle, "docroot": DocrootInvestigation,
                  "capability": CapabilityCapture, "runbooks": RunbookCatalogue}
        emit(models[args.kind].model_json_schema(), args.output)
    elif cmd == "plan-digest":
        emit(read_model(args.plan, Plan).digest)
    elif cmd == "graph":
        report = diagnose(read_model(args.snapshot, Snapshot), rules_path=args.rules)
        graph = correlation_graph(report)
        emit(to_dot(graph) if args.format == "dot" else graph, args.output)
    elif cmd == "llm-info":
        emit(provider_info(load_config(args.config).llm), args.output)
    elif cmd == "llm-preview":
        snapshot = read_model(args.snapshot, Snapshot)
        cfg = load_config(args.config) if args.config else None
        if cfg:
            t = cfg.target(snapshot.domain)
            if (snapshot.tenant_id, snapshot.subscription_id) != (t.tenant_id, t.subscription_id):
                raise AuthorizationError("Snapshot nie odpowiada zakresowi konfiguracji")
        report = diagnose(snapshot)
        llm_cfg = cfg.llm if cfg else LLMConfig()
        payload, boundary = private_payload(report.snapshot, report.findings, [], llm_cfg)
        emit({"payload": payload, "privacy": boundary.report(llm_cfg.privacy_mode), "provider_policy": provider_info(llm_cfg), "sent": False}, args.output)
    elif cmd == "twin-export":
        from .twin import snapshot_fact
        emit(snapshot_fact(read_model(args.snapshot, Snapshot), args.instance_id), args.output)
    elif cmd == "twin-validate":
        from .twin import validate_fact
        if args.fact.stat().st_size > 1_000_000:
            raise ConfigurationError("Fakt twin przekracza limit 1 MB")
        emit(validate_fact(json.loads(args.fact.read_text()), instance_id=args.instance_id), args.output)
    elif cmd == "proposals":
        from .planfile_proposals import proposals_from_report, serialize_proposals
        report = read_model(args.report, DiagnosticReport)
        emit(serialize_proposals(proposals_from_report(report, evidence_id=args.evidence_id)), args.output)
    elif cmd == "diagnose":
        if args.offline and (args.domain or args.llm or args.fetch_sources or args.allow_remote):
            raise ConfigurationError("--offline wymaga --snapshot i wyklucza --domain, --llm, --allow-remote oraz --fetch-sources")
        config = load_config(args.config) if args.domain or args.llm or args.fetch_sources else None
        if args.proposal_out and not args.llm:
            raise ConfigurationError("--proposal-out wymaga --llm")
        snapshot = Collector(config).collect(args.domain) if args.domain else read_model(args.snapshot, Snapshot)
        if config:
            target = config.target(snapshot.domain)
            if snapshot.tenant_id != target.tenant_id or snapshot.subscription_id != target.subscription_id:
                raise AuthorizationError("Snapshot nie pasuje do zakresu konfiguracji")
        report = diagnose(snapshot, rules_path=args.rules)
        if config:
            report.plan.inventory_digest = inventory_digest(config, config.target(snapshot.domain))
        kb = KnowledgeBase(Store(config.state_dir)) if config and (args.fetch_sources or args.llm) else None
        if args.fetch_sources:
            for source in [s for s in report.sources if s["primary"]][:5]:
                try:
                    kb.fetch(source["id"])
                except FixpleskError as exc:
                    report.snapshot.warnings.append(f"sources/{source['id']}: {redact(str(exc))}")
        if args.llm:
            query = " ".join(event.pattern for event in report.snapshot.events)
            knowledge = kb.search(query, limit=5) if query else []
            try:
                report.llm = LLMEngine(config.llm, registry).analyze(report.snapshot, report.findings,
                                                                  allow_remote=args.allow_remote, knowledge=knowledge)
            except AuthorizationError:
                raise  # Missing remote consent is not an implicit authorization.
            except FixpleskError as exc:
                # Never discard deterministic diagnosis or echo an unsafe provider error.
                report.llm = {"status": "unavailable", "advice": {}, "error_type": type(exc).__name__,
                              "notice": "Analiza LLM niedostępna lub zablokowana przez ochronę danych. Diagnoza lokalna zachowana; brak nowej propozycji LLM."}
                report.snapshot.warnings.append(report.llm["notice"])
            if args.proposal_out and report.llm.get("advice", {}).get("rules") is not None:
                emit(report.llm["advice"]["rules"], args.proposal_out)
        emit(render_report(report, args.format), args.output)
        if args.plan_out:
            emit(report.plan.model_dump_json(indent=2), args.plan_out)
        if (args.domain and not snapshot.observations.get("successful_sources")) or (report.llm and report.llm.get("status") == "unavailable"):
            return 3
    elif cmd == "sources" and args.action == "list":
        emit(catalogue(), args.output)
    else:
        config = load_config(args.config)
        if cmd == "collect":
            snapshot = Collector(config).collect(args.domain)
            if args.save:
                Store(config.state_dir).save_snapshot(snapshot)
            emit(snapshot.model_dump_json(indent=2), args.output)
            if not snapshot.observations.get("successful_sources"):
                return 3
        elif cmd == "scan-all":
            snapshots, errors = Collector(config).scan_all(limit=args.limit, workers=args.workers)
            rules = load_rules(args.rules, validate_tool=registry.validate)
            reports = [diagnose(s, rules) for s in snapshots]
            partial = bool(errors) or any(not s.observations.get("successful_sources") or s.warnings for s in snapshots)
            emit({"partial": partial, "count": len(reports), "errors": errors,
                  "reports": [r.model_dump(mode="json") for r in reports]}, args.output)
            return 3 if partial else 0
        elif cmd == "discover":
            from .providers.plesk import PleskCLI, PleskREST, PleskXML, WPToolkit
            with HTTP(ca_bundle=config.plesk.ca_bundle) as http:
                if args.method == "plesk_rest":
                    found = PleskREST(config, http).discover()
                elif args.method == "plesk_xml":
                    found = PleskXML(config, http).discover()
                elif args.method == "plesk_cli":
                    found = PleskCLI(config, make_runner(config)).discover()
                else:
                    found = WPToolkit(config, make_runner(config)).discover()
            if config.principal.role != "admin":
                allowed = {t.domain for t in config.visible_targets()}
                found = [row for row in found if row.get("name") in allowed]
            emit({"method": args.method, "candidates": redact(found),
                  "notice": "Wynik nie zmienia inventory ani uprawnień."}, args.output)
        elif cmd == "make-plan":
            target = config.target(args.domain)
            values = json.loads(args.args)
            if not isinstance(values, dict):
                raise ConfigurationError("--args musi być obiektem JSON")
            registry.prepare(config, target, args.tool, values)
            plan = Plan(domain=target.domain, tenant_id=target.tenant_id,
                        subscription_id=target.subscription_id, origin="manual",
                        inventory_digest=inventory_digest(config, target), failure_policy=args.failure_policy,
                        steps=[Step(call_tool=args.tool, args=values, rationale=args.reason,
                                    preconditions=[ReadCheck.model_validate(c) for c in json.loads(args.preconditions)],
                                    postconditions=[ReadCheck.model_validate(c) for c in json.loads(args.postconditions)],
                                    manual_recovery=args.manual_recovery)])
            emit(plan.model_dump_json(indent=2), args.output)
        elif cmd == "bind-plan":
            plan = read_model(args.plan, Plan)
            target = config.target(plan.domain)
            if (plan.tenant_id, plan.subscription_id) != (target.tenant_id, target.subscription_id):
                raise AuthorizationError("Plan nie odpowiada zakresowi inventory")
            plan.inventory_digest = inventory_digest(config, target)
            emit(plan.model_dump_json(indent=2), args.output)
        elif cmd == "explain":
            explanation = explain_plan(config, read_model(args.plan, Plan))
            emit(render_explanation(explanation, args.format), args.output)
            return 0 if explanation.get("static_valid") else 3
        elif cmd == "preflight":
            result = Executor(config).preflight(read_model(args.plan, Plan))
            emit(result, args.output)
            return 0 if result["passed"] else 3
        elif cmd == "recovery":
            from .operations import reconcile, recovery_status
            if args.action == "status":
                result = recovery_status(config, args.digest)
            else:
                if args.snapshot is None:
                    raise ConfigurationError("reconcile wymaga --snapshot z nowymi obserwacjami")
                result = reconcile(config, args.digest, read_model(args.snapshot, Snapshot),
                                   approve=args.approve, note=args.note, confirm_quiescent=args.confirm_quiescent)
            emit(result, args.output)
        elif cmd == "apply":
            result = Executor(config).run(read_model(args.plan, Plan), execute=args.execute,
                approve=args.approve, backup_ref=args.backup_ref,
                allow_server_wide=args.allow_server_wide, approve_llm=args.approve_llm,
                accept_manual_recovery=args.accept_manual_recovery,
                approve_destructive=args.approve_destructive)
            if result.dry_run and args.format != "json":
                emit(render_explanation(result.explanation, args.format), args.output)
            else:
                emit(result.model_dump_json(indent=2), args.output)
            if result.dry_run and not result.explanation.get("static_valid", False):
                return 3
            if result.status == "interrupted":
                return 130
            return 4 if result.status not in {"succeeded", "dry_run"} else 0
        elif cmd == "sources":
            if not args.value:
                raise ConfigurationError("Podaj ID źródła lub zapytanie")
            kb = KnowledgeBase(Store(config.state_dir))
            value = kb.fetch(args.value, include_secondary=args.include_secondary, refresh=args.refresh) if args.action == "fetch" else kb.search(args.value)
            emit(value, args.output)
        elif cmd == "audit":
            store = Store(config.state_dir)
            if args.action == "verify":
                # A global chain spans all tenants. Do not expose another tenant's payload.
                value = store.verify_audit()
            else:
                value = store.audit_events(None if config.principal.role == "admin" else config.principal.tenant_id, limit=args.limit)
            emit(value, args.output)
            if args.action == "verify" and not value["valid"]:
                return 4
        elif cmd == "doctor":
            command_paths = {key: getattr(config.commands, key) for key in ("plesk", "wp", "systemctl", "journalctl", "ssh", "runuser", "sudo")}
            env_names = {config.plesk.api_key_env, config.plesk.xml_login_env, config.plesk.xml_password_env, config.llm.api_key_env}
            for target in config.visible_targets():
                env_names.update([target.agent_user_env, target.agent_password_env])
            emit({"version": __version__, "python": sys.version.split()[0], "platform": sys.platform,
                  "role": config.principal.role, "domains": [t.domain for t in config.visible_targets()],
                  "methods": config.methods, "supported_methods": list(METHODS),
                  "transport": "ssh" if config.ssh else "local",
                  "executables": {key: {"path": path, "local_executable": os.access(path, os.X_OK)} for key, path in command_paths.items()},
                  "environment_present": {key: bool(os.getenv(key)) for key in sorted(env_names)},
                  "llm_profile_configured": bool(config.llm.profiles.get(config.llm.profile)),
                  "llm": provider_info(config.llm),
                  "notice": "Nie wykonano połączeń ani komend. Obecność pliku/klucza nie potwierdza zgodności serwera."}, args.output)
        elif cmd == "export-plesk":
            report = read_model(args.report, DiagnosticReport)
            target = config.target(report.snapshot.domain)
            config.authorize(target, admin=True)
            if report.snapshot.tenant_id != target.tenant_id or report.snapshot.subscription_id != target.subscription_id:
                raise AuthorizationError("Raport nie pasuje do inventory")
            if target.domain_id is None or target.plesk_client_id is None:
                raise ConfigurationError("Eksport wymaga domain_id i plesk_client_id z Plesk")
            # Viewer receives no raw logs, credentials, paths or untrusted LLM prose.
            data = {"schema_version": 1, "domain_id": target.domain_id, "owner_id": target.plesk_client_id,
                    "domain": target.domain, "collected_at": report.snapshot.collected_at.isoformat(),
                    "findings": [{"id": f.rule_id, "title": f.title, "severity": f.severity,
                                  "description": f.description} for f in report.findings],
                    "notice": "Raport okresowy. Brak rozpoznań nie oznacza zdrowej witryny. Pełne dane ma operator."}
            path = args.output_dir / f"{target.domain_id}.json"
            atomic_write(path, json.dumps(redact(data), ensure_ascii=False, indent=2), mode=0o640)
            emit({"exported": str(path), "mode": "0640", "note": "Operator musi nadać grupie procesu rozszerzenia prawo odczytu, bez prawa zapisu."})
    return 0


def main(argv: list[str] | None = None) -> int:
    try:
        from .autoupdate import check_for_updates
        check_for_updates("fixplesk")
    except Exception:
        try:
            from fixplesk.autoupdate import check_for_updates
            check_for_updates("fixplesk")
        except Exception:
            pass
    args = parser().parse_args(argv)
    try:
        return _run(args)
    except KeyboardInterrupt:
        print("Przerwano. Przed ponowieniem zmiany sprawdź stan serwera i audyt.", file=sys.stderr)
        return 130
    except ValidationError as exc:
        fields = [".".join(map(str, e["loc"])) for e in exc.errors(include_input=False)[:8]]
        print("fixplesk: niezgodność schematu: " + ", ".join(fields), file=sys.stderr)
        return 2
    except (FixpleskError, OSError, ValueError) as exc:
        print("fixplesk: " + redact(str(exc)), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
