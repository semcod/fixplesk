"""Live UriBus runtime handlers and reactive triggers for fixplesk websecurity."""
from __future__ import annotations

import hashlib
import importlib.metadata
import importlib.util
import json
import sys
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator

from pydantic import ValidationError

from ..errors import CapabilityError, ConfigurationError
from ..security import private_dir
from .backend import backend_status, run_pentests
from .registry import build_pentest_manifest, load_registry
from .sensor import (
    SEVERITY_ORDER,
    TicketCandidate,
    create_planfile_tickets,
    normalize_security_report,
    verify_event_chain,
    write_sensor_bundle,
)
from .uribus_bridge import _uribus, to_uribus_records, write_uribus_jsonl

URI_SECURITY_STATUS = "proc://fixplesk/security/status"
URI_SECURITY_PROBE = "proc://fixplesk/security/probe"
URI_SECURITY_REMEDIATE = "proc://fixplesk/security/remediate"
URI_SECURITY_TRIGGER = "proc://fixplesk/security/trigger"
SECURITY_OPERATION_URIS = (
    URI_SECURITY_STATUS,
    URI_SECURITY_PROBE,
    URI_SECURITY_REMEDIATE,
)

DEFAULT_URIBUS_STATE_DIR = Path(".subactor/recovery/uribus/fixplesk-security")
DEFAULT_TEMPLATE_EVENT_ID = "fixplesk-tpl-security-remediate-v1"
DEFAULT_TRIGGER_EVENT_ID = "fixplesk-trg-security-probe-v1"
MAX_REPORT_BYTES = 12_000_000


@dataclass(frozen=True)
class SecurityBusConfig:
    """Configuration and dependency injection for proc://fixplesk/security/* handlers."""

    default_registry: Path = Path(".subactor/recovery/domains/registry.json")
    default_out_dir: Path = Path(".subactor/recovery/sensor")
    allow_apply: bool = False
    probe_roles: tuple[str, ...] = ("ops", "security", "assistant")
    remediate_roles: tuple[str, ...] = ("ops", "security")
    status_roles: tuple[str, ...] = ("reader", "assistant", "ops", "security")
    pentest_runner: Callable[..., dict[str, Any]] | None = None
    ticket_runner: Callable[..., list[dict[str, Any]]] | None = None


def _uribus_available() -> bool:
    return "uribus" in sys.modules or importlib.util.find_spec("uribus") is not None


def _uribus_version() -> str | None:
    for dist_name in ("uribus", "uritime-uribus"):
        try:
            return importlib.metadata.version(dist_name)
        except importlib.metadata.PackageNotFoundError:
            continue
    mod = sys.modules.get("uribus")
    ver = getattr(mod, "__version__", None) if mod is not None else None
    return str(ver) if ver else None


def _read_bounded_json(path: Path, *, label: str) -> Any:
    if not path.is_file():
        raise ConfigurationError(f"Brak pliku {label}: {path}")
    if path.stat().st_size > MAX_REPORT_BYTES:
        raise ConfigurationError(f"Plik {label} przekracza limit {MAX_REPORT_BYTES} B")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ConfigurationError(f"Nieprawidłowy JSON w {label}: {exc}") from exc


def _parse_only_filter(raw: Any) -> set[str] | None:
    if raw is None or raw == "":
        return None
    if isinstance(raw, str):
        items = {part.strip() for part in raw.split(",") if part.strip()}
        return items or None
    if isinstance(raw, (list, tuple, set)):
        items = {str(part).strip() for part in raw if str(part).strip()}
        return items or None
    raise ConfigurationError("Parametr 'only' musi być tekstem lub listą hostów")


def _status_handler(bus: Any, cfg: SecurityBusConfig) -> Callable[[dict[str, Any], Any], dict[str, Any]]:
    def handle(args: dict[str, Any], _env: Any) -> dict[str, Any]:
        reg_path = Path(str(args.get("registry") or cfg.default_registry))
        out_dir = Path(str(args.get("out_dir") or cfg.default_out_dir))
        summary_path = Path(str(args["summary_path"])) if args.get("summary_path") else (out_dir / "sensor-summary.json")

        registry_info: dict[str, Any]
        if not reg_path.exists():
            registry_info = {"exists": False, "path": str(reg_path)}
        else:
            try:
                reg = load_registry(reg_path)
                registry_info = {
                    "exists": True,
                    "valid": True,
                    "path": str(reg_path),
                    "domains": len(reg.domains),
                    "hosts": sum(len(entry.hosts) for entry in reg.domains),
                    "projects": sum(1 for entry in reg.domains if entry.project),
                    "sources": list(reg.sources),
                }
            except (ConfigurationError, OSError, ValidationError, ValueError) as exc:
                registry_info = {
                    "exists": True,
                    "valid": False,
                    "path": str(reg_path),
                    "error": str(exc),
                }

        latest_summary: dict[str, Any] | None = None
        if summary_path.is_file():
            try:
                parsed = _read_bounded_json(summary_path, label="sensor-summary")
                if isinstance(parsed, dict):
                    latest_summary = parsed
            except ConfigurationError as exc:
                latest_summary = {"valid": False, "path": str(summary_path), "error": str(exc)}

        registered = (
            list(bus.handler_patterns())
            if hasattr(bus, "handler_patterns")
            else list(SECURITY_OPERATION_URIS)
        )
        return {
            "schema": "fixplesk.uribus/status/v1",
            "operations": list(SECURITY_OPERATION_URIS),
            "registered_handlers": registered,
            "allow_apply": cfg.allow_apply,
            "backends": backend_status(),
            "uribus_available": _uribus_available(),
            "uribus_version": _uribus_version(),
            "registry": registry_info,
            "latest_summary": latest_summary,
        }

    return handle


def _probe_handler(bus: Any, cfg: SecurityBusConfig) -> Callable[[dict[str, Any], Any], dict[str, Any]]:
    def handle(args: dict[str, Any], env: Any) -> dict[str, Any]:
        inline_report = args.get("report")
        raw_report_path = args.get("report_path")
        allow_network = bool(args.get("allow_network", False))
        if inline_report is None and not raw_report_path and not allow_network:
            raise ConfigurationError(
                "proc://fixplesk/security/probe wymaga allow_network=true lub offline report/report_path"
            )

        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        out_dir = Path(str(args["out_dir"])) if args.get("out_dir") else (cfg.default_out_dir / stamp)

        store_state_dir = getattr(getattr(bus, "store", None), "state_dir", None)
        if store_state_dir is not None and out_dir.resolve() == Path(store_state_dir).resolve():
            raise ConfigurationError("out_dir nie może być tym samym katalogiem co state_dir UrtLogStore")

        if raw_report_path:
            parsed = _read_bounded_json(Path(str(raw_report_path)), label="report_path")
            if not isinstance(parsed, dict):
                raise ConfigurationError("report_path musi zawierać obiekt JSON raportu")
            report_data = parsed
        elif inline_report is not None:
            if not isinstance(inline_report, dict):
                raise ConfigurationError("report musi być obiektem JSON raportu")
            report_data = inline_report
        else:
            reg_path = Path(str(args.get("registry") or cfg.default_registry))
            registry = load_registry(reg_path)
            only = _parse_only_filter(args.get("only"))
            manifest = build_pentest_manifest(
                registry,
                all_hosts=bool(args.get("all_hosts", False)),
                only=only,
            )
            only_ids = {t["id"] for t in manifest["targets"]} if only else None
            runner = cfg.pentest_runner or run_pentests
            pentest_res = runner(
                manifest,
                out_dir=out_dir,
                only_ids=only_ids,
                enable_docker=bool(args.get("docker", False)),
            )
            report_data = pentest_res["report"]

        events, tickets = normalize_security_report(report_data)
        chain_ok, chain_head = verify_event_chain(events)
        paths = write_sensor_bundle(out_dir, events, tickets)

        fail_count = sum(1 for event in events if event.status == "FAIL")
        warn_count = sum(1 for event in events if event.status == "WARN")
        raw_summary = report_data.get("summary")
        if isinstance(raw_summary, dict):
            summary = dict(raw_summary)
        else:
            summary = {
                "targets_total": len(report_data.get("targets", [])) if isinstance(report_data.get("targets"), list) else 0,
                "pass": 0,
                "warn": warn_count,
                "fail": fail_count,
            }

        sensor_status = "critical" if fail_count > 0 else ("warning" if warn_count > 0 else "ok")
        run_id = f"fixplesk-security-sensor-{stamp}"

        uribus_records_count = 0
        if bool(args.get("write_uribus_jsonl", True)) and _uribus_available():
            records = to_uribus_records(events, tickets, run_id=run_id)
            uribus_path = write_uribus_jsonl(out_dir / "uribus.jsonl", records)
            paths["uribus"] = str(uribus_path)
            uribus_records_count = len(records)

        sensor_publish_summary: dict[str, Any] | None = None
        if bool(args.get("emit_sensor_event", True)) and hasattr(bus, "publish_sensor"):
            env_tenant = getattr(env, "tenant", None) or getattr(bus, "tenant", None)
            causation_id = getattr(env, "causation_id", None)
            actor = getattr(env, "actor", None) or "fixplesk-security-sensor"
            hosts_affected = sorted({event.host for event in events})[:50]
            readings = {
                "fail_count": fail_count,
                "warn_count": warn_count,
                "events_count": len(events),
                "tickets_count": len(tickets),
                "chain_valid": chain_ok,
                "chain_head": chain_head,
                "hosts_affected": hosts_affected,
                "tickets_path": paths["tickets"],
                "out_dir": str(out_dir),
            }
            inputs = (f"urn:uribus:{env_tenant or 'default'}:plan:{causation_id}",) if causation_id else ()
            pub_res = bus.publish_sensor(
                URI_SECURITY_PROBE,
                status=sensor_status,
                readings=readings,
                summary=f"fixplesk probe: fail={fail_count} warn={warn_count} events={len(events)} tickets={len(tickets)}",
                actor=str(actor),
                tenant=env_tenant,
                sensitivity="internal",
                placement_mode="local-only",
                inputs=inputs,
                outputs=(f"urn:fixplesk:sensor-run:{run_id}",),
                metadata={
                    "run_id": run_id,
                    "out_dir": str(out_dir),
                    "tickets_path": paths["tickets"],
                    "events_path": paths["events"],
                    "uribus_jsonl": paths.get("uribus"),
                },
                evaluate_triggers=bool(args.get("evaluate_triggers", True)),
            )
            sensor_obj = pub_res.get("sensor") if isinstance(pub_res, dict) else {}
            sensor_publish_summary = {
                "sensor_event_id": sensor_obj.get("event_id") if isinstance(sensor_obj, dict) else None,
                "status": sensor_status,
                "subject": pub_res.get("subject") if isinstance(pub_res, dict) else None,
                "fired_triggers": list(pub_res.get("fired_triggers") or []) if isinstance(pub_res, dict) else [],
                "materialized_plans": list(pub_res.get("materialized_plans") or []) if isinstance(pub_res, dict) else [],
            }

        return {
            "schema": "fixplesk.uribus/probe/v1",
            "run_id": run_id,
            "sensor_status": sensor_status,
            "summary": summary,
            "events": len(events),
            "tickets": len(tickets),
            "fail_count": fail_count,
            "warn_count": warn_count,
            "chain_valid": chain_ok,
            "chain_head": chain_head,
            "chain": paths,
            "out_dir": str(out_dir),
            "uribus_records": uribus_records_count,
            "sensor_publish": sensor_publish_summary,
            "read_only": True,
        }

    return handle


def _remediate_handler(cfg: SecurityBusConfig) -> Callable[[dict[str, Any], Any], dict[str, Any]]:
    def handle(args: dict[str, Any], _env: Any) -> dict[str, Any]:
        min_priority = str(args.get("min_priority") or "high")
        if min_priority not in SEVERITY_ORDER:
            raise ConfigurationError(f"Nieprawidłowy min_priority: {min_priority}")

        raw_limit = args.get("limit", 20)
        if isinstance(raw_limit, bool) or not isinstance(raw_limit, int) or not (1 <= raw_limit <= 100):
            raise ConfigurationError("Parametr limit musi być liczbą całkowitą z zakresu 1..100")
        limit = raw_limit

        requested_apply = bool(args.get("apply", False))
        if requested_apply and not cfg.allow_apply:
            raise ConfigurationError(
                "proc://fixplesk/security/remediate działa w trybie dry-run; apply wymaga jawnej konfiguracji allow_apply=True"
            )

        raw_tickets_path = args.get("tickets_path")
        inline_tickets = args.get("tickets")
        if raw_tickets_path:
            raw_list = _read_bounded_json(Path(str(raw_tickets_path)), label="tickets_path")
        elif inline_tickets is not None:
            raw_list = inline_tickets
        else:
            raise ConfigurationError("Podaj tickets_path lub tickets")

        if not isinstance(raw_list, list):
            raise ConfigurationError("Lista ticketów musi być tablicą JSON")

        candidates = [TicketCandidate.model_validate(item) for item in raw_list]
        runner = cfg.ticket_runner or create_planfile_tickets
        results = runner(candidates, apply=requested_apply, min_priority=min_priority, limit=limit)
        return {
            "schema": "fixplesk.uribus/remediate/v1",
            "read_only": not requested_apply,
            "apply": requested_apply,
            "min_priority": min_priority,
            "limit": limit,
            "candidates_total": len(candidates),
            "processed": len(results),
            "results": results,
        }

    return handle


def register_security_handlers(
    bus: Any,
    config: SecurityBusConfig | None = None,
) -> tuple[str, ...]:
    """Register proc://fixplesk/security/{status,probe,remediate} handlers onto a UriBus."""
    cfg = config or SecurityBusConfig()
    bus.register_handler(
        URI_SECURITY_STATUS,
        _status_handler(bus, cfg),
        allowed_roles=cfg.status_roles,
        sensitivity="internal",
        placement_mode="local-only",
        revision="v1",
    )
    bus.register_handler(
        URI_SECURITY_PROBE,
        _probe_handler(bus, cfg),
        allowed_roles=cfg.probe_roles,
        sensitivity="internal",
        placement_mode="local-only",
        revision="v1",
    )
    bus.register_handler(
        URI_SECURITY_REMEDIATE,
        _remediate_handler(cfg),
        allowed_roles=cfg.remediate_roles,
        sensitivity="internal",
        placement_mode="local-only",
        revision="v1",
    )
    return SECURITY_OPERATION_URIS


def arm_security_trigger(
    bus: Any,
    *,
    on_statuses: Iterable[str] = ("critical", "failed"),
    min_priority: str = "high",
    actor: str = "fixplesk-security-sensor",
    tenant: str | None = None,
    template_event_id: str | None = None,
    trigger_event_id: str | None = None,
) -> dict[str, Any]:
    """Idempotently publish the remediation TEMPLATE and arm a reactive TRIGGER for probes."""
    if min_priority not in SEVERITY_ORDER:
        raise ConfigurationError(f"Nieprawidłowy min_priority: {min_priority}")
    norm_statuses = tuple(str(status).strip().lower() for status in on_statuses if str(status).strip())
    if not norm_statuses:
        raise ConfigurationError("Trigger wymaga co najmniej jednego statusu w on_statuses")

    tpl_id = template_event_id or (
        DEFAULT_TEMPLATE_EVENT_ID if min_priority == "high" else f"{DEFAULT_TEMPLATE_EVENT_ID}-{min_priority}"
    )
    if trigger_event_id:
        trg_id = trigger_event_id
    elif norm_statuses == ("critical", "failed") and min_priority == "high":
        trg_id = DEFAULT_TRIGGER_EVENT_ID
    else:
        sig = hashlib.sha256(f"{','.join(norm_statuses)}|{min_priority}".encode("utf-8")).hexdigest()[:8]
        trg_id = f"{DEFAULT_TRIGGER_EVENT_ID}-{sig}"

    store = getattr(bus, "store", None)
    get_record = getattr(store, "get_record", None)

    template_reused = callable(get_record) and get_record(tpl_id) is not None
    if not template_reused:
        bus.publish_template(
            URI_SECURITY_REMEDIATE,
            steps=[{"uri": URI_SECURITY_REMEDIATE, "mode": "dry-run", "min_priority": min_priority}],
            parameters={"min_priority": min_priority, "apply": False},
            summary=f"fixplesk security remediation plan template (min_priority={min_priority}, dry-run)",
            actor=actor,
            tenant=tenant,
            sensitivity="internal",
            placement_mode="local-only",
            event_id=tpl_id,
        )

    trigger_reused = callable(get_record) and get_record(trg_id) is not None
    if not trigger_reused:
        bus.register_trigger(
            URI_SECURITY_TRIGGER,
            on_uri_pattern=URI_SECURITY_PROBE,
            on_kind="sensor",
            on_statuses=norm_statuses,
            target_template_id=tpl_id,
            target_uri=URI_SECURITY_REMEDIATE,
            summary=f"Arm remediation plan when {URI_SECURITY_PROBE} emits {', '.join(norm_statuses)}",
            actor=actor,
            tenant=tenant,
            sensitivity="internal",
            placement_mode="local-only",
            event_id=trg_id,
        )

    return {
        "schema": "fixplesk.uribus/trigger-arm/v1",
        "template_event_id": tpl_id,
        "trigger_event_id": trg_id,
        "template_reused": template_reused,
        "trigger_reused": trigger_reused,
        "on_uri_pattern": URI_SECURITY_PROBE,
        "on_statuses": list(norm_statuses),
        "target_uri": URI_SECURITY_REMEDIATE,
        "min_priority": min_priority,
    }


@contextmanager
def open_security_bus(
    state_dir: Path | str = DEFAULT_URIBUS_STATE_DIR,
    *,
    config: SecurityBusConfig | None = None,
    node_id: str = "fixplesk",
    tenant: str = "default",
    arm_trigger: bool = False,
    trigger_statuses: Iterable[str] = ("critical", "failed"),
    min_priority: str = "high",
    register_builtins: bool = False,
) -> Iterator[Any]:
    """Open a UrtLogStore + UriBus with fixplesk security handlers registered."""
    uribus = _uribus()
    resolved_dir = Path(state_dir)
    private_dir(resolved_dir)
    store = uribus.UrtLogStore(resolved_dir)
    bus = uribus.UriBus(
        store,
        node_id=node_id,
        site="local",
        tenant=tenant,
        register_builtins=register_builtins,
    )
    try:
        register_security_handlers(bus, config=config)
        if arm_trigger:
            arm_security_trigger(
                bus,
                on_statuses=trigger_statuses,
                min_priority=min_priority,
                tenant=tenant,
            )
        yield bus
    finally:
        try:
            bus.close()
        finally:
            store.close()


def dispatch_security_call(
    uri: str,
    arguments: dict[str, Any] | None = None,
    *,
    state_dir: Path | str | None = None,
    bus_url: str | None = None,
    config: SecurityBusConfig | None = None,
    actor: str = "fixplesk-cli",
    roles: Iterable[str] = ("ops",),
    tenant: str = "default",
    idempotency_key: str | None = None,
    plan_only: bool = False,
    arm_trigger: bool = False,
    trigger_statuses: Iterable[str] = ("critical", "failed"),
    min_priority: str = "high",
) -> dict[str, Any]:
    """Dispatch a single proc://fixplesk/security/* call locally or via loopback UriBus HTTP."""
    if bus_url:
        uribus = _uribus()
        client = uribus.HttpLoopbackUriTransport(bus_url, principal=actor, roles=tuple(roles))
        return client.call(
            uri,
            arguments or {},
            tenant=tenant,
            idempotency_key=idempotency_key,
            plan_only=plan_only,
        )
    resolved_dir = state_dir or DEFAULT_URIBUS_STATE_DIR
    with open_security_bus(
        resolved_dir,
        config=config,
        tenant=tenant,
        arm_trigger=arm_trigger,
        trigger_statuses=trigger_statuses,
        min_priority=min_priority,
    ) as bus:
        return bus.call(
            uri,
            arguments or {},
            actor=actor,
            roles=tuple(roles),
            tenant=tenant,
            idempotency_key=idempotency_key,
            plan_only=plan_only,
        )


def render_systemd_units(
    *,
    exec_start: str = "fixplesk security-uribus probe --all-hosts --arm-trigger",
    on_calendar: str = "*-*-* 03:30:00",
    registry_path: str = "%h/.local/state/fixplesk/domains/registry.json",
    state_dir: str = "%h/.local/state/fixplesk/uribus",
) -> dict[str, str]:
    """Render optional systemd user service and timer for passive security-uribus scans."""
    clean_exec = str(exec_start or "").strip()
    if not clean_exec or "\n" in clean_exec or "\r" in clean_exec:
        raise ConfigurationError("exec_start musi być niepustą pojedynczą linią")
    clean_cal = str(on_calendar or "").strip()
    if not clean_cal or "\n" in clean_cal or "\r" in clean_cal:
        raise ConfigurationError("on_calendar musi być niepustą pojedynczą linią")
    service = "\n".join([
        "[Unit]",
        "Description=fixplesk passive security-uribus probe (dry-run / trigger only)",
        "After=network-online.target",
        "",
        "[Service]",
        "Type=oneshot",
        f"ExecStart={clean_exec} --registry {registry_path} --state-dir {state_dir} --format json",
        "NoNewPrivileges=yes",
        "PrivateTmp=yes",
        "",
    ])
    timer = "\n".join([
        "[Unit]",
        "Description=Scheduled fixplesk security-uribus passive fleet scan",
        "",
        "[Timer]",
        f"OnCalendar={clean_cal}",
        "RandomizedDelaySec=120",
        "Persistent=true",
        "",
        "[Install]",
        "WantedBy=timers.target",
        "",
    ])
    return {
        "fixplesk-security-sensor.service": service,
        "fixplesk-security-sensor.timer": timer,
    }


__all__ = [
    "CapabilityError",
    "DEFAULT_TEMPLATE_EVENT_ID",
    "DEFAULT_TRIGGER_EVENT_ID",
    "DEFAULT_URIBUS_STATE_DIR",
    "MAX_REPORT_BYTES",
    "SECURITY_OPERATION_URIS",
    "SecurityBusConfig",
    "URI_SECURITY_PROBE",
    "URI_SECURITY_REMEDIATE",
    "URI_SECURITY_STATUS",
    "URI_SECURITY_TRIGGER",
    "arm_security_trigger",
    "dispatch_security_call",
    "open_security_bus",
    "register_security_handlers",
    "render_systemd_units",
]
