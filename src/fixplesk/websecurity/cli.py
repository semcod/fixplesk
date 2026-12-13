"""CLI for the optional web-security backend and private domain registry."""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from ..errors import AuthorizationError, ConfigurationError
from .backend import backend_status, run_pentests
from .models import DomainRegistry
from .registry import (
    build_pentest_manifest,
    build_registry,
    load_module_domains,
    load_registry,
    load_repo_map,
    save_registry,
)
from .sensor import create_planfile_tickets, normalize_security_report, write_sensor_bundle
from .uribus_runtime import (
    DEFAULT_URIBUS_STATE_DIR,
    URI_SECURITY_PROBE,
    URI_SECURITY_REMEDIATE,
    URI_SECURITY_STATUS,
    SecurityBusConfig,
    arm_security_trigger,
    dispatch_security_call,
    open_security_bus,
    render_systemd_units,
)

DEFAULT_REGISTRY = Path(".subactor/recovery/domains/registry.json")


def register(commands: argparse._SubParsersAction) -> None:
    registry = commands.add_parser("domain-registry", help="Prywatny rejestr domen ekosystemu; bez sieci")
    actions = registry.add_subparsers(dest="registry_action", required=True)
    build = actions.add_parser("build", help="Zbuduj rejestr z Plesk module JSON i/lub fixture'ów projektów")
    build.add_argument("--fixtures", action="append", type=Path, default=[], help="Katalog z *.plesk-project.yaml (można powtarzać)")
    build.add_argument("--plesk-module-json", type=Path, help="JSON listy domen z modułu Cloudflare")
    build.add_argument("--targets-json", action="append", type=Path, default=[], help="Manifest targets pentests (można powtarzać)")
    build.add_argument("--repo-map", type=Path, help="JSON host/domain -> lokalna ścieżka repo")
    build.add_argument("--output", type=Path, default=DEFAULT_REGISTRY)
    build.add_argument("--no-www", action="store_true", help="Nie dodawaj www dla domen tylko z modułu")
    build.add_argument("--format", choices=["json", "text"], default="text")
    show = actions.add_parser("list", help="Pokaż rejestr lub jego podsumowanie")
    show.add_argument("--registry", type=Path, default=DEFAULT_REGISTRY)
    show.add_argument("--format", choices=["json", "text"], default="text")
    show.add_argument("--output", type=Path)
    validate = actions.add_parser("validate", help="Waliduj schemat rejestru")
    validate.add_argument("--registry", type=Path, default=DEFAULT_REGISTRY)
    validate.add_argument("--output", type=Path)

    security = commands.add_parser("site-security", help="Pasywny audyt bezpieczeństwa stron przez opcjonalny pentests")
    security.add_argument("--registry", type=Path, default=DEFAULT_REGISTRY)
    security.add_argument("--out-dir", type=Path)
    security.add_argument("--allow-network", action="store_true", help="Zezwól na pasywne HTTP/HTTPS do stron")
    security.add_argument("--all-hosts", action="store_true", help="Audytuj wszystkie hosty, nie tylko apex")
    security.add_argument("--only", default="", help="Comma-separated target ids/hosts")
    security.add_argument("--docker", action="store_true", help="Uruchom także izolowane drill'e Docker (wymaga Docker)")
    security.add_argument("--create-tickets", action="store_true", help="Wygeneruj suche (dry-run) ticketty Planfile z findings")
    security.add_argument("--apply-tickets", action="store_true", help="Zapisz ticketty do .planfile (wymaga --create-tickets)")
    security.add_argument("--format", choices=["json", "text"], default="text")
    security.add_argument("--output", type=Path)

    backends = commands.add_parser("security-backends", help="Pokaż opcjonalne projekty bezpieczeństwa i ich dostępność")
    backends.add_argument("--format", choices=["json", "text"], default="text")
    backends.add_argument("--output", type=Path)

    sensor = commands.add_parser("security-sensor", help="Uruchom probe, zapisz eventy/hash-chain i przygotuj ticketty")
    sensor.add_argument("--registry", type=Path, default=DEFAULT_REGISTRY)
    sensor.add_argument("--out-dir", type=Path)
    sensor.add_argument("--allow-network", action="store_true")
    sensor.add_argument("--all-hosts", action="store_true")
    sensor.add_argument("--only", default="")
    sensor.add_argument("--docker", action="store_true")
    sensor.add_argument("--tickets", choices=["none", "dry-run", "apply"], default="none")
    sensor.add_argument("--uribus", action="store_true", help="Zapisz SENSOR/PLAN records jako uribus.jsonl")
    sensor.add_argument("--uribus-call", action="store_true", help="Wykonaj probe przez żywy UriBus.call (PLAN->LOG, SENSOR, triggery)")
    sensor.add_argument("--uribus-state", type=Path, default=None, help="Katalog stanu UrtLogStore dla --uribus-call")
    sensor.add_argument("--arm-trigger", action="store_true", help="Idempotentnie uzbrój trigger remediacji podczas --uribus-call")
    sensor.add_argument("--min-priority", choices=["critical", "high", "normal", "low"], default="high")
    sensor.add_argument("--limit", type=int, default=20)
    sensor.add_argument("--format", choices=["json", "text"], default="text")
    sensor.add_argument("--output", type=Path)

    uribus_cmd = commands.add_parser("security-uribus", help="Żywe operacje proc://fixplesk/security/* przez UriBus i triggery")
    uribus_actions = uribus_cmd.add_subparsers(dest="uribus_action", required=True)

    u_status = uribus_actions.add_parser("status", help="Wywołaj proc://fixplesk/security/status")
    u_status.add_argument("--state-dir", type=Path)
    u_status.add_argument("--bus-url")
    u_status.add_argument("--registry", type=Path, default=DEFAULT_REGISTRY)
    u_status.add_argument("--out-dir", type=Path)
    u_status.add_argument("--actor", default="fixplesk-cli")
    u_status.add_argument("--roles", default="reader")
    u_status.add_argument("--tenant", default="default")
    u_status.add_argument("--format", choices=["json", "text"], default="text")
    u_status.add_argument("--output", type=Path)

    u_arm = uribus_actions.add_parser("arm-trigger", help="Idempotentnie opublikuj TEMPLATE i uzbrój TRIGGER")
    u_arm.add_argument("--state-dir", type=Path)
    u_arm.add_argument("--on-statuses", default="critical,failed")
    u_arm.add_argument("--min-priority", choices=["critical", "high", "normal", "low"], default="high")
    u_arm.add_argument("--actor", default="fixplesk-security-sensor")
    u_arm.add_argument("--tenant", default="default")
    u_arm.add_argument("--format", choices=["json", "text"], default="text")
    u_arm.add_argument("--output", type=Path)

    u_probe = uribus_actions.add_parser("probe", help="Wywołaj proc://fixplesk/security/probe")
    u_probe.add_argument("--registry", type=Path, default=DEFAULT_REGISTRY)
    u_probe.add_argument("--out-dir", type=Path)
    u_probe.add_argument("--state-dir", type=Path)
    u_probe.add_argument("--bus-url")
    u_probe.add_argument("--allow-network", action="store_true")
    u_probe.add_argument("--report", type=Path, help="Zapisany plik audit-report.json do trybu offline")
    u_probe.add_argument("--all-hosts", action="store_true")
    u_probe.add_argument("--only", default="")
    u_probe.add_argument("--docker", action="store_true")
    u_probe.add_argument("--arm-trigger", action="store_true")
    u_probe.add_argument("--on-statuses", default="critical,failed")
    u_probe.add_argument("--no-jsonl", action="store_true")
    u_probe.add_argument("--no-sensor-event", action="store_true")
    u_probe.add_argument("--actor", default="fixplesk-cli")
    u_probe.add_argument("--roles", default="ops")
    u_probe.add_argument("--tenant", default="default")
    u_probe.add_argument("--idempotency-key")
    u_probe.add_argument("--plan-only", action="store_true")
    u_probe.add_argument("--format", choices=["json", "text"], default="text")
    u_probe.add_argument("--output", type=Path)

    u_rem = uribus_actions.add_parser("remediate", help="Wywołaj proc://fixplesk/security/remediate")
    u_rem.add_argument("--tickets-path", type=Path, required=True)
    u_rem.add_argument("--state-dir", type=Path)
    u_rem.add_argument("--bus-url")
    u_rem.add_argument("--min-priority", choices=["critical", "high", "normal", "low"], default="high")
    u_rem.add_argument("--limit", type=int, default=20)
    u_rem.add_argument("--apply", action="store_true")
    u_rem.add_argument("--actor", default="fixplesk-cli")
    u_rem.add_argument("--roles", default="ops")
    u_rem.add_argument("--tenant", default="default")
    u_rem.add_argument("--idempotency-key")
    u_rem.add_argument("--plan-only", action="store_true")
    u_rem.add_argument("--format", choices=["json", "text"], default="text")
    u_rem.add_argument("--output", type=Path)

    u_call = uribus_actions.add_parser("call", help="Wywołaj dowolne URI proc://fixplesk/security/*")
    u_call.add_argument("uri")
    u_call.add_argument("--args", default="{}")
    u_call.add_argument("--state-dir", type=Path)
    u_call.add_argument("--bus-url")
    u_call.add_argument("--allow-apply", action="store_true")
    u_call.add_argument("--arm-trigger", action="store_true")
    u_call.add_argument("--actor", default="fixplesk-cli")
    u_call.add_argument("--roles", default="ops")
    u_call.add_argument("--tenant", default="default")
    u_call.add_argument("--idempotency-key")
    u_call.add_argument("--plan-only", action="store_true")
    u_call.add_argument("--format", choices=["json", "text"], default="text")
    u_call.add_argument("--output", type=Path)

    u_sys = uribus_actions.add_parser("render-systemd", help="Wygeneruj opcjonalny unit i timer systemd --user")
    u_sys.add_argument("--exec-start", default="fixplesk security-uribus probe --all-hosts --arm-trigger")
    u_sys.add_argument("--on-calendar", default="*-*-* 03:30:00")
    u_sys.add_argument("--registry", default="%h/.local/state/fixplesk/domains/registry.json")
    u_sys.add_argument("--state-dir", default="%h/.local/state/fixplesk/uribus")
    u_sys.add_argument("--write-dir", type=Path, help="Opcjonalny katalog zapisu unitów (np. ~/.config/systemd/user)")
    u_sys.add_argument("--format", choices=["json", "text"], default="text")
    u_sys.add_argument("--output", type=Path)


def _registry_build(args: argparse.Namespace) -> tuple[DomainRegistry, Path]:
    if not args.fixtures and not args.plesk_module_json and not args.targets_json:
        raise ConfigurationError("Podaj --fixtures, --plesk-module-json i/lub --targets-json")
    module_domains = load_module_domains(args.plesk_module_json) if args.plesk_module_json else []
    registry = build_registry(
        module_domains=module_domains,
        fixture_dirs=args.fixtures,
        target_manifests=args.targets_json,
        repo_map=load_repo_map(args.repo_map) if args.repo_map else None,
        include_www=not args.no_www,
    )
    save_registry(registry, args.output)
    return registry, args.output


def _registry_summary(registry: DomainRegistry) -> dict[str, Any]:
    return {
        "schema": registry.registry_schema,
        "generated_at": registry.generated_at.isoformat(),
        "sources": registry.sources,
        "domains": len(registry.domains),
        "hosts": sum(len(entry.hosts) for entry in registry.domains),
        "projects": sum(1 for entry in registry.domains if entry.project),
    }


def _run_registry(args: argparse.Namespace, emit: Callable[[Any, Path | None], None]) -> int:
    if args.registry_action == "build":
        registry, path = _registry_build(args)
        summary = _registry_summary(registry)
        summary["output"] = str(path)
        emit(summary if args.format == "json" else f"registry: {summary['domains']} domains, {summary['hosts']} hosts -> {path}", None)
        return 0
    registry = load_registry(args.registry)
    if args.registry_action == "validate":
        emit({**_registry_summary(registry), "valid": True}, args.output)
        return 0
    if args.format == "json":
        emit(registry.model_dump(mode="json"), args.output)
    else:
        summary = _registry_summary(registry)
        emit(
            f"registry: {summary['domains']} domains, {summary['hosts']} hosts, "
            f"{summary['projects']} projects; sources={', '.join(summary['sources']) or '(none)'}",
            args.output,
        )
    return 0


def _run_security(args: argparse.Namespace, emit: Callable[[Any, Path | None], None]) -> int:
    if not args.allow_network:
        raise ConfigurationError("site-security wykonuje pasywne HTTP/HTTPS; wymaga --allow-network")
    if args.apply_tickets and not args.create_tickets:
        raise ConfigurationError("--apply-tickets wymaga --create-tickets")
    registry = load_registry(args.registry)
    only = {x.strip() for x in args.only.split(",") if x.strip()} if args.only else None
    manifest = build_pentest_manifest(registry, all_hosts=args.all_hosts, only=only)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_dir = args.out_dir or Path(".subactor/recovery/pentest") / stamp
    selected_ids = {t["id"] for t in manifest["targets"]} if only else None
    result = run_pentests(
        manifest,
        out_dir=out_dir,
        only_ids=selected_ids,
        enable_docker=args.docker,
        create_tickets=args.create_tickets,
        apply_tickets=args.apply_tickets,
    )
    report = result["report"]
    summary = report.get("summary", {})
    payload = {
        "summary": summary,
        "paths": result.get("paths", {}),
        "targets": [
            {"id": t.get("id"), "base_url": t.get("base_url"), "status": t.get("status")}
            for t in report.get("targets", [])
        ],
        "read_only": not args.apply_tickets,
        "tickets": len(result.get("tickets", [])),
    }
    if args.format == "json":
        emit(payload, args.output)
    else:
        emit(
            f"pentests: targets={summary.get('targets_total', 0)} pass={summary.get('pass', 0)} "
            f"warn={summary.get('warn', 0)} fail={summary.get('fail', 0)} out={out_dir}",
            args.output,
        )
    return 3 if int(summary.get("fail", 0)) > 0 else 0


def _parse_csv(raw: str) -> tuple[str, ...]:
    return tuple(item.strip() for item in raw.split(",") if item.strip())


def _translate_bus_call(fn: Callable[[], dict[str, Any]]) -> dict[str, Any]:
    try:
        return fn()
    except Exception as exc:
        name = type(exc).__name__
        code = getattr(exc, "code", None)
        if name.startswith("UriBusAuth") or code in {"FORBIDDEN", "MESH_UNTRUSTED"}:
            raise AuthorizationError(f"{code or 'FORBIDDEN'}: {exc}") from exc
        if name.startswith("UriBus") or code is not None:
            raise ConfigurationError(f"{code or name}: {exc}") from exc
        raise


def _run_sensor_uribus(args: argparse.Namespace, emit: Callable[[Any, Path | None], None]) -> int:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_dir = args.out_dir or Path(".subactor/recovery/sensor") / stamp
    state_dir = args.uribus_state or DEFAULT_URIBUS_STATE_DIR
    config = SecurityBusConfig(allow_apply=(args.tickets == "apply"))
    with open_security_bus(state_dir, config=config, arm_trigger=args.arm_trigger) as bus:
        probe_receipt = _translate_bus_call(
            lambda: bus.call(
                URI_SECURITY_PROBE,
                {
                    "allow_network": True,
                    "registry": str(args.registry),
                    "out_dir": str(out_dir),
                    "all_hosts": args.all_hosts,
                    "only": args.only,
                    "docker": args.docker,
                    "write_uribus_jsonl": True,
                    "emit_sensor_event": True,
                    "evaluate_triggers": True,
                },
                actor="fixplesk-security-sensor",
                roles=("ops",),
            )
        )
        if not probe_receipt.get("ok"):
            err = probe_receipt.get("error") or {}
            raise ConfigurationError(str(err.get("message") or "UriBus probe failed"))
        probe_res = probe_receipt.get("result") or {}
        ticket_results: list[dict[str, Any]] = []
        remediate_receipt: dict[str, Any] | None = None
        if args.tickets != "none":
            remediate_receipt = _translate_bus_call(
                lambda: bus.call(
                    URI_SECURITY_REMEDIATE,
                    {
                        "tickets_path": probe_res["chain"]["tickets"],
                        "apply": args.tickets == "apply",
                        "min_priority": args.min_priority,
                        "limit": args.limit,
                    },
                    actor="fixplesk-security-sensor",
                    roles=("ops",),
                    causation_id=probe_receipt.get("log_event_id"),
                )
            )
            if not remediate_receipt.get("ok"):
                err = remediate_receipt.get("error") or {}
                raise ConfigurationError(str(err.get("message") or "UriBus remediate failed"))
            ticket_results = list((remediate_receipt.get("result") or {}).get("results") or [])

    summary = probe_res.get("summary") or {}
    payload = {
        "summary": summary,
        "events": probe_res.get("events", 0),
        "tickets": probe_res.get("tickets", 0),
        "chain": probe_res.get("chain", {}),
        "ticket_results": ticket_results,
        "out_dir": probe_res.get("out_dir", str(out_dir)),
        "read_only": args.tickets != "apply",
        "uribus_runtime": {
            "state_dir": str(state_dir),
            "events_jsonl": str(state_dir / "events.jsonl"),
            "probe_receipt": probe_receipt,
            "remediate_receipt": remediate_receipt,
        },
    }
    if args.format == "json":
        emit(payload, args.output)
    else:
        emit(
            f"sensor(uribus): targets={summary.get('targets_total', 0)} pass={summary.get('pass', 0)} "
            f"warn={summary.get('warn', 0)} fail={summary.get('fail', 0)} "
            f"events={payload['events']} tickets={payload['tickets']} out={payload['out_dir']} "
            f"log={probe_receipt.get('log_event_id')}",
            args.output,
        )
    return 3 if int(summary.get("fail", 0)) > 0 else 0


def _run_sensor(args: argparse.Namespace, emit: Callable[[Any, Path | None], None]) -> int:
    if not args.allow_network:
        raise ConfigurationError("security-sensor wykonuje pasywne HTTP/HTTPS; wymaga --allow-network")
    if args.uribus_call:
        return _run_sensor_uribus(args, emit)
    registry = load_registry(args.registry)
    only = {x.strip() for x in args.only.split(",") if x.strip()} if args.only else None
    manifest = build_pentest_manifest(registry, all_hosts=args.all_hosts, only=only)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_dir = args.out_dir or Path(".subactor/recovery/sensor") / stamp
    result = run_pentests(manifest, out_dir=out_dir, only_ids={t["id"] for t in manifest["targets"]} if only else None, enable_docker=args.docker)
    events, tickets = normalize_security_report(result["report"])
    paths = write_sensor_bundle(out_dir, events, tickets)
    if args.uribus:
        from .uribus_bridge import to_uribus_records, write_uribus_jsonl
        records = to_uribus_records(events, tickets, run_id=f"fixplesk-security-sensor-{stamp}")
        paths["uribus"] = str(write_uribus_jsonl(out_dir / "uribus.jsonl", records))
    ticket_results = []
    if args.tickets != "none":
        ticket_results = create_planfile_tickets(tickets, apply=args.tickets == "apply", min_priority=args.min_priority, limit=args.limit)
    payload = {
        "summary": result["report"].get("summary", {}),
        "events": len(events),
        "tickets": len(tickets),
        "chain": paths,
        "ticket_results": ticket_results,
        "out_dir": str(out_dir),
        "read_only": args.tickets != "apply",
    }
    if args.format == "json":
        emit(payload, args.output)
    else:
        s = payload["summary"]
        emit(
            f"sensor: targets={s.get('targets_total', 0)} pass={s.get('pass', 0)} warn={s.get('warn', 0)} "
            f"fail={s.get('fail', 0)} events={len(events)} tickets={len(tickets)} out={out_dir}",
            args.output,
        )
    return 3 if int(payload["summary"].get("fail", 0)) > 0 else 0


def _run_backends(args: argparse.Namespace, emit: Callable[[Any, Path | None], None]) -> int:
    rows = backend_status()
    if args.format == "json":
        emit(rows, args.output)
    else:
        lines = []
        for row in rows:
            state = f"available {row['version']}" if row["available"] else f"missing (extra: {row['extra']})"
            lines.append(f"{row['name']}: {state} — {row['purpose']}")
        emit("\n".join(lines), args.output)
    return 0


def _run_uribus(args: argparse.Namespace, emit: Callable[[Any, Path | None], None]) -> int:
    action = args.uribus_action
    if action == "render-systemd":
        units = render_systemd_units(
            exec_start=args.exec_start,
            on_calendar=args.on_calendar,
            registry_path=args.registry,
            state_dir=args.state_dir,
        )
        written: list[str] = []
        if args.write_dir is not None:
            out_dir = Path(args.write_dir)
            out_dir.mkdir(parents=True, exist_ok=True)
            for name, body in units.items():
                dest = out_dir / name
                dest.write_text(body, encoding="utf-8")
                written.append(str(dest))
        if args.format == "json":
            emit({"units": units, "written": written}, args.output)
        else:
            sections = [f"# --- {name} ---\n{body}" for name, body in units.items()]
            if written:
                sections.append("Zapisano: " + ", ".join(written))
            emit("\n".join(sections), args.output)
        return 0
    if action == "arm-trigger":
        state_dir = args.state_dir or DEFAULT_URIBUS_STATE_DIR
        on_statuses = _parse_csv(args.on_statuses)
        with open_security_bus(state_dir, tenant=args.tenant) as bus:
            res = arm_security_trigger(
                bus,
                on_statuses=on_statuses,
                min_priority=args.min_priority,
                actor=args.actor,
                tenant=args.tenant,
            )
        if args.format == "json":
            emit(res, args.output)
        else:
            emit(
                f"uribus trigger: template={res['template_event_id']} ({'reused' if res['template_reused'] else 'created'}) "
                f"trigger={res['trigger_event_id']} ({'reused' if res['trigger_reused'] else 'created'}) "
                f"statuses={','.join(res['on_statuses'])}",
                args.output,
            )
        return 0

    roles = _parse_csv(args.roles)
    if action == "status":
        uri = URI_SECURITY_STATUS
        arguments: dict[str, Any] = {"registry": str(args.registry)}
        if args.out_dir:
            arguments["out_dir"] = str(args.out_dir)
        config = SecurityBusConfig()
        arm_trigger = False
        on_statuses: tuple[str, ...] = ("critical", "failed")
        idempotency_key = None
        plan_only = False
    elif action == "probe":
        uri = URI_SECURITY_PROBE
        arguments = {
            "allow_network": args.allow_network,
            "registry": str(args.registry),
            "all_hosts": args.all_hosts,
            "only": args.only,
            "docker": args.docker,
            "write_uribus_jsonl": not args.no_jsonl,
            "emit_sensor_event": not args.no_sensor_event,
            "evaluate_triggers": True,
        }
        if args.out_dir:
            arguments["out_dir"] = str(args.out_dir)
        if args.report:
            arguments["report_path"] = str(args.report)
        config = SecurityBusConfig()
        arm_trigger = args.arm_trigger
        on_statuses = _parse_csv(args.on_statuses)
        idempotency_key = args.idempotency_key
        plan_only = args.plan_only
    elif action == "remediate":
        uri = URI_SECURITY_REMEDIATE
        arguments = {
            "tickets_path": str(args.tickets_path),
            "min_priority": args.min_priority,
            "limit": args.limit,
            "apply": args.apply,
        }
        config = SecurityBusConfig(allow_apply=bool(args.apply))
        arm_trigger = False
        on_statuses = ("critical", "failed")
        idempotency_key = args.idempotency_key
        plan_only = args.plan_only
    elif action == "call":
        uri = args.uri
        try:
            parsed_args = json.loads(args.args)
        except json.JSONDecodeError as exc:
            raise ConfigurationError(f"Nieprawidłowy JSON w --args: {exc}") from exc
        if not isinstance(parsed_args, dict):
            raise ConfigurationError("--args musi być obiektem JSON")
        arguments = parsed_args
        config = SecurityBusConfig(allow_apply=bool(args.allow_apply))
        arm_trigger = args.arm_trigger
        on_statuses = ("critical", "failed")
        idempotency_key = args.idempotency_key
        plan_only = args.plan_only
    else:
        raise ConfigurationError(f"Nieznana akcja security-uribus: {action}")

    receipt = _translate_bus_call(
        lambda: dispatch_security_call(
            uri,
            arguments,
            state_dir=args.state_dir,
            bus_url=args.bus_url,
            config=config,
            actor=args.actor,
            roles=roles,
            tenant=args.tenant,
            idempotency_key=idempotency_key,
            plan_only=plan_only,
            arm_trigger=arm_trigger,
            trigger_statuses=on_statuses,
        )
    )

    if not receipt.get("ok"):
        if args.format == "json":
            emit(receipt, args.output)
        else:
            err = receipt.get("error") or {}
            print(f"fixplesk: {err.get('code', 'ERROR')}: {err.get('message', 'UriBus call failed')}", file=sys.stderr)
        return 2

    if args.format == "json":
        emit(receipt, args.output)
    else:
        result = receipt.get("result") or {}
        if receipt.get("status") == "planned":
            emit(f"uribus planned: uri={receipt.get('uri')} plan={receipt.get('plan_event_id')}", args.output)
        elif action == "status":
            reg = result.get("registry") or {}
            emit(
                f"uribus status: ops={len(result.get('operations', []))} "
                f"registry_domains={reg.get('domains', 0)} uribus={result.get('uribus_available')}",
                args.output,
            )
        elif action == "probe" or uri == URI_SECURITY_PROBE:
            pub = result.get("sensor_publish") or {}
            emit(
                f"uribus probe: status={result.get('sensor_status')} fail={result.get('fail_count', 0)} "
                f"warn={result.get('warn_count', 0)} events={result.get('events', 0)} "
                f"triggers={len(pub.get('fired_triggers', []))} plans={len(pub.get('materialized_plans', []))} "
                f"log={receipt.get('log_event_id')}",
                args.output,
            )
        elif action == "remediate" or uri == URI_SECURITY_REMEDIATE:
            emit(
                f"uribus remediate: read_only={result.get('read_only')} "
                f"processed={result.get('processed', 0)}/{result.get('candidates_total', 0)} "
                f"log={receipt.get('log_event_id')}",
                args.output,
            )
        else:
            emit(json.dumps(receipt, ensure_ascii=False, indent=2), args.output)

    result = receipt.get("result") or {}
    if receipt.get("status") != "planned" and (action == "probe" or uri == URI_SECURITY_PROBE):
        return 3 if int(result.get("fail_count", 0)) > 0 else 0
    return 0


def run(args: argparse.Namespace, emit: Callable[[Any, Path | None], None]) -> int:
    if args.command == "domain-registry":
        return _run_registry(args, emit)
    if args.command == "site-security":
        return _run_security(args, emit)
    if args.command == "security-backends":
        return _run_backends(args, emit)
    if args.command == "security-sensor":
        return _run_sensor(args, emit)
    if args.command == "security-uribus":
        return _run_uribus(args, emit)
    raise ConfigurationError("Nieznana komenda websecurity")
