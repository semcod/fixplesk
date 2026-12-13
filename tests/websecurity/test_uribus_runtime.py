from __future__ import annotations

import importlib
import json
import sys
import types
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest
import yaml

from fixplesk.cli import main
from fixplesk.errors import CapabilityError, ConfigurationError
from fixplesk.websecurity import (
    URI_SECURITY_PROBE,
    URI_SECURITY_REMEDIATE,
    URI_SECURITY_STATUS,
    URI_SECURITY_TRIGGER,
    SecurityBusConfig,
    arm_security_trigger,
    open_security_bus,
    register_security_handlers,
)


class _FakeStore:
    def __init__(self, state_dir: Path | None = None) -> None:
        self.state_dir = state_dir
        self.records: dict[str, dict[str, Any]] = {}

    def get_record(self, event_id: str) -> dict[str, Any] | None:
        return self.records.get(event_id)


class _FakeBus:
    def __init__(self, state_dir: Path | None = None) -> None:
        self.store = _FakeStore(state_dir)
        self.tenant = "default"
        self.handlers: dict[str, dict[str, Any]] = {}
        self.published_sensors: list[dict[str, Any]] = []
        self.templates: list[dict[str, Any]] = []
        self.triggers: list[dict[str, Any]] = []
        self.calls: list[dict[str, Any]] = []

    def register_handler(self, uri_pattern: str, fn: Any, **kwargs: Any) -> None:
        assert "*" not in (kwargs.get("allowed_roles") or ())
        self.handlers[uri_pattern] = {"fn": fn, **kwargs}

    def handler_patterns(self) -> tuple[str, ...]:
        return tuple(sorted(self.handlers))

    def publish_template(self, uri: str, **kwargs: Any) -> dict[str, Any]:
        event_id = kwargs["event_id"]
        rec = {"event_id": event_id, "kind": "template", "uri": uri, **kwargs}
        self.store.records[event_id] = rec
        self.templates.append(rec)
        return rec

    def register_trigger(self, uri: str, **kwargs: Any) -> dict[str, Any]:
        event_id = kwargs["event_id"]
        rec = {"event_id": event_id, "kind": "trigger", "uri": uri, **kwargs}
        self.store.records[event_id] = rec
        self.triggers.append(rec)
        return rec

    def publish_sensor(self, uri: str, **kwargs: Any) -> dict[str, Any]:
        event_id = f"fake-sns-{len(self.published_sensors) + 1}"
        entry = {"uri": uri, "event_id": event_id, **kwargs}
        self.published_sensors.append(entry)
        return {
            "schema": "uritime.uribus.sensor-publish/v1",
            "sensor": {"event_id": event_id},
            "subject": "urt.default.sensor.fixplesk",
            "fired_triggers": ["trg-1"] if kwargs.get("status") in {"critical", "failed"} else [],
            "materialized_plans": ["plan-1"] if kwargs.get("status") in {"critical", "failed"} else [],
        }

    def call(self, uri: str, arguments: dict[str, Any] | None = None, **kwargs: Any) -> dict[str, Any]:
        self.calls.append({"uri": uri, "arguments": arguments or {}, **kwargs})
        entry = self.handlers[uri]
        roles = set(kwargs.get("roles") or ())
        if entry["allowed_roles"] is not None and not (roles & set(entry["allowed_roles"])):
            raise PermissionError(f"forbidden roles {roles} for {uri}")
        env = types.SimpleNamespace(
            actor=kwargs.get("actor", "system"),
            tenant=kwargs.get("tenant", self.tenant),
            causation_id=kwargs.get("causation_id") or "plan-fake-1",
        )
        result = entry["fn"](arguments or {}, env)
        return {
            "ok": True,
            "status": "succeeded",
            "uri": uri,
            "plan_event_id": "plan-fake-1",
            "log_event_id": f"log-fake-{len(self.calls)}",
            "result": result,
        }


def _sample_report(*, include_fail: bool = True, include_warn: bool = True) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    if include_warn:
        findings.append({"control": "PT-001", "check": "/ HSTS", "status": "WARN", "detail": "missing"})
    if include_fail:
        findings.append({"control": "PT-001", "check": "/ status", "status": "FAIL", "detail": "HTTP 0"})
    if not findings:
        findings.append({"control": "PT-002", "check": "/ CSP", "status": "PASS", "detail": "ok"})
    return {
        "summary": {
            "targets_total": 1,
            "pass": 1 if (not include_fail and not include_warn) else 0,
            "warn": 1 if include_warn else 0,
            "fail": 1 if include_fail else 0,
            "skip": 0,
        },
        "targets": [
            {
                "id": "example-com",
                "base_url": "https://example.com",
                "repo_path": "/nonexistent-repo-for-test",
                "findings": findings,
            }
        ],
    }


def _write_registry(tmp_path: Path) -> Path:
    fixture = tmp_path / "demo.plesk-project.yaml"
    fixture.write_text(yaml.safe_dump({"project": "demo", "subscription": {"domain": "example.com"}, "domains": [{"host": "example.com"}]}))
    module = tmp_path / "module.json"
    module.write_text(json.dumps([{"name": "example.com"}]))
    registry = tmp_path / "registry.json"
    assert main(["domain-registry", "build", "--fixtures", str(tmp_path), "--plesk-module-json", str(module), "--output", str(registry)]) == 0
    return registry


def test_register_security_handlers_metadata_and_roles():
    bus = _FakeBus()
    registered = register_security_handlers(bus)
    assert registered == (URI_SECURITY_STATUS, URI_SECURITY_PROBE, URI_SECURITY_REMEDIATE)
    for uri in registered:
        meta = bus.handlers[uri]
        assert meta["placement_mode"] == "local-only"
        assert meta["revision"] == "v1"
        assert meta["sensitivity"] == "internal"
        assert "*" not in meta["allowed_roles"]
        assert len(meta["allowed_roles"]) >= 1


def test_status_handler_reports_missing_and_existing_registry(tmp_path):
    bus = _FakeBus()
    register_security_handlers(bus)

    missing_reg = tmp_path / "missing-reg.json"
    res1 = bus.call(URI_SECURITY_STATUS, {"registry": str(missing_reg)}, roles=("reader",))["result"]
    assert res1["schema"] == "fixplesk.uribus/status/v1"
    assert res1["registry"]["exists"] is False
    assert res1["allow_apply"] is False
    assert {b["name"] for b in res1["backends"]} == {"pentests", "fixop", "pyqual"}

    reg_path = _write_registry(tmp_path)
    out_dir = tmp_path / "sensor"
    out_dir.mkdir()
    (out_dir / "sensor-summary.json").write_text(json.dumps({"events": 2, "chain": True}))
    res2 = bus.call(URI_SECURITY_STATUS, {"registry": str(reg_path), "out_dir": str(out_dir)}, roles=("reader",))["result"]
    assert res2["registry"]["exists"] is True
    assert res2["registry"]["valid"] is True
    assert res2["registry"]["domains"] == 1
    assert res2["latest_summary"] == {"events": 2, "chain": True}


def test_probe_handler_guards_and_sensor_status_levels(tmp_path):
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    bus = _FakeBus(state_dir=state_dir)
    register_security_handlers(bus)

    with pytest.raises(ConfigurationError, match="allow_network"):
        bus.call(URI_SECURITY_PROBE, {"out_dir": str(tmp_path / "out-0")}, roles=("ops",))

    with pytest.raises(ConfigurationError, match="state_dir"):
        bus.call(URI_SECURITY_PROBE, {"report": _sample_report(), "out_dir": str(state_dir)}, roles=("ops",))

    report_path = tmp_path / "audit-report.json"
    report_path.write_text(json.dumps(_sample_report(include_fail=True, include_warn=True)))
    out_crit = tmp_path / "out-crit"
    res_crit = bus.call(URI_SECURITY_PROBE, {"report_path": str(report_path), "out_dir": str(out_crit)}, roles=("ops",))["result"]
    assert res_crit["sensor_status"] == "critical"
    assert res_crit["fail_count"] == 1 and res_crit["warn_count"] == 1
    assert res_crit["chain_valid"] is True
    assert Path(res_crit["chain"]["events"]).is_file()
    assert Path(res_crit["chain"]["tickets"]).is_file()
    assert bus.published_sensors[-1]["status"] == "critical"

    out_warn = tmp_path / "out-warn"
    res_warn = bus.call(
        URI_SECURITY_PROBE,
        {"report": _sample_report(include_fail=False, include_warn=True), "out_dir": str(out_warn)},
        roles=("ops",),
    )["result"]
    assert res_warn["sensor_status"] == "warning"
    assert bus.published_sensors[-1]["status"] == "warning"

    out_ok = tmp_path / "out-ok"
    res_ok = bus.call(
        URI_SECURITY_PROBE,
        {"report": _sample_report(include_fail=False, include_warn=False), "out_dir": str(out_ok)},
        roles=("ops",),
    )["result"]
    assert res_ok["sensor_status"] == "ok"
    assert bus.published_sensors[-1]["status"] == "ok"


def test_remediate_handler_guards_and_apply_opt_in(tmp_path):
    calls: list[dict[str, Any]] = []

    def fake_tickets(tickets, *, apply=False, min_priority="high", limit=20):
        calls.append({"count": len(tickets), "apply": apply, "min_priority": min_priority, "limit": limit})
        return [{"ticket": t.title, "dry_run": not apply} for t in tickets[:limit]]

    bus = _FakeBus()
    register_security_handlers(bus, SecurityBusConfig(allow_apply=False, ticket_runner=fake_tickets))

    tickets_path = tmp_path / "tickets.json"
    tickets_path.write_text(json.dumps([{
        "dedupe_key": "fixplesk-security:abc",
        "target": "example.com",
        "host": "example.com",
        "title": "example.com: PT-001:/ status",
        "description": "HTTP 0",
        "priority": "critical",
        "category": "security",
        "fingerprint": "abc",
    }]))

    res_dry = bus.call(URI_SECURITY_REMEDIATE, {"tickets_path": str(tickets_path)}, roles=("ops",))["result"]
    assert res_dry["read_only"] is True
    assert res_dry["apply"] is False
    assert calls[-1]["apply"] is False

    with pytest.raises(ConfigurationError, match="allow_apply"):
        bus.call(URI_SECURITY_REMEDIATE, {"tickets_path": str(tickets_path), "apply": True}, roles=("ops",))

    with pytest.raises(ConfigurationError, match="min_priority"):
        bus.call(URI_SECURITY_REMEDIATE, {"tickets_path": str(tickets_path), "min_priority": "bogus"}, roles=("ops",))

    with pytest.raises(ConfigurationError, match="limit"):
        bus.call(URI_SECURITY_REMEDIATE, {"tickets_path": str(tickets_path), "limit": 0}, roles=("ops",))

    bus2 = _FakeBus()
    register_security_handlers(bus2, SecurityBusConfig(allow_apply=True, ticket_runner=fake_tickets))
    res_apply = bus2.call(URI_SECURITY_REMEDIATE, {"tickets_path": str(tickets_path), "apply": True}, roles=("ops",))["result"]
    assert res_apply["read_only"] is False
    assert res_apply["apply"] is True
    assert calls[-1]["apply"] is True


def test_arm_security_trigger_is_idempotent():
    bus = _FakeBus()
    first = arm_security_trigger(bus)
    assert first["template_reused"] is False
    assert first["trigger_reused"] is False
    assert len(bus.templates) == 1
    assert len(bus.triggers) == 1
    assert bus.triggers[0]["uri"] == URI_SECURITY_TRIGGER
    assert bus.triggers[0]["on_uri_pattern"] == URI_SECURITY_PROBE

    second = arm_security_trigger(bus)
    assert second["template_reused"] is True
    assert second["trigger_reused"] is True
    assert len(bus.templates) == 1
    assert len(bus.triggers) == 1


def test_open_security_bus_raises_capability_error_when_uribus_missing(tmp_path, monkeypatch):
    monkeypatch.delitem(sys.modules, "uribus", raising=False)
    real_import_module = importlib.import_module

    def fake_import_module(name, package=None):
        if name == "uribus":
            raise ImportError("missing uribus")
        return real_import_module(name, package=package)

    monkeypatch.setattr(importlib, "import_module", fake_import_module)
    with pytest.raises(CapabilityError, match=r"fixplesk\[uribus\]"):
        with open_security_bus(tmp_path / "uribus-state"):
            pass


def test_cli_security_uribus_and_sensor_uribus_call_with_fake_bus(tmp_path, monkeypatch):
    from fixplesk.websecurity import cli as websecurity_cli

    bus = _FakeBus(state_dir=tmp_path / "uribus-store")

    @contextmanager
    def fake_open(state_dir, *, config=None, arm_trigger=False, trigger_statuses=("critical", "failed"), min_priority="high", **_kw):
        bus.handlers.clear()
        register_security_handlers(bus, config=config)
        if arm_trigger:
            arm_security_trigger(bus, on_statuses=trigger_statuses, min_priority=min_priority)
        yield bus

    def fake_dispatch(uri, arguments=None, *, state_dir=None, bus_url=None, config=None, actor="fixplesk-cli", roles=("ops",), tenant="default", idempotency_key=None, plan_only=False, arm_trigger=False, trigger_statuses=("critical", "failed"), min_priority="high"):
        with fake_open(state_dir or tmp_path / "uribus-store", config=config, arm_trigger=arm_trigger, trigger_statuses=trigger_statuses, min_priority=min_priority) as active_bus:
            if plan_only:
                return {"ok": True, "status": "planned", "uri": uri, "plan_event_id": "plan-only-1"}
            return active_bus.call(uri, arguments or {}, actor=actor, roles=roles, tenant=tenant, idempotency_key=idempotency_key)

    monkeypatch.setattr(websecurity_cli, "open_security_bus", fake_open)
    monkeypatch.setattr(websecurity_cli, "dispatch_security_call", fake_dispatch)

    status_out = tmp_path / "status.json"
    assert main(["security-uribus", "status", "--format", "json", "--output", str(status_out)]) == 0
    assert json.loads(status_out.read_text())["result"]["schema"] == "fixplesk.uribus/status/v1"

    arm_out = tmp_path / "arm.json"
    assert main(["security-uribus", "arm-trigger", "--format", "json", "--output", str(arm_out)]) == 0
    assert json.loads(arm_out.read_text())["schema"] == "fixplesk.uribus/trigger-arm/v1"

    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(_sample_report(include_fail=True, include_warn=True)))
    probe_out = tmp_path / "probe.json"
    rc_probe = main([
        "security-uribus", "probe",
        "--report", str(report_path),
        "--out-dir", str(tmp_path / "sensor-out"),
        "--arm-trigger",
        "--format", "json",
        "--output", str(probe_out),
    ])
    assert rc_probe == 3
    probe_payload = json.loads(probe_out.read_text())
    assert probe_payload["result"]["sensor_status"] == "critical"

    rem_out = tmp_path / "rem.json"
    assert main([
        "security-uribus", "remediate",
        "--tickets-path", probe_payload["result"]["chain"]["tickets"],
        "--format", "json",
        "--output", str(rem_out),
    ]) == 0
    assert json.loads(rem_out.read_text())["result"]["read_only"] is True

    call_out = tmp_path / "call.json"
    assert main([
        "security-uribus", "call", URI_SECURITY_STATUS,
        "--roles", "reader", "--format", "json", "--output", str(call_out),
    ]) == 0
    assert json.loads(call_out.read_text())["uri"] == URI_SECURITY_STATUS

    registry = _write_registry(tmp_path)
    monkeypatch.setattr(
        "fixplesk.websecurity.uribus_runtime.run_pentests",
        lambda manifest, *, out_dir, **kw: {"report": _sample_report(include_fail=False, include_warn=True)},
    )
    sensor_out = tmp_path / "sensor-uribus-call.json"
    assert main([
        "security-sensor",
        "--registry", str(registry),
        "--allow-network",
        "--uribus-call",
        "--arm-trigger",
        "--uribus-state", str(tmp_path / "uribus-store"),
        "--out-dir", str(tmp_path / "sensor-call-out"),
        "--tickets", "dry-run",
        "--format", "json",
        "--output", str(sensor_out),
    ]) == 0
    sensor_data = json.loads(sensor_out.read_text())
    assert sensor_data["events"] == 1
    assert sensor_data["uribus_runtime"]["probe_receipt"]["ok"] is True
    assert sensor_data["uribus_runtime"]["remediate_receipt"]["ok"] is True


def test_real_uribus_runtime_handlers_triggers_and_query(tmp_path):
    uribus = pytest.importorskip("uribus")
    from uribus.query import query_paths

    state_dir = tmp_path / "real-uribus-store"
    sensor_out = tmp_path / "real-sensor-out"
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(_sample_report(include_fail=True, include_warn=True)))
    reg_path = _write_registry(tmp_path)

    with open_security_bus(state_dir, config=SecurityBusConfig(default_registry=reg_path), arm_trigger=True) as bus:
        status_receipt = bus.call(URI_SECURITY_STATUS, {"registry": str(reg_path)}, actor="reader-user", roles=("reader",))
        assert status_receipt["ok"] is True
        assert status_receipt["plan_event_id"] and status_receipt["log_event_id"]

        with pytest.raises(uribus.UriBusAuthError):
            bus.call(URI_SECURITY_REMEDIATE, {"tickets": []}, actor="reader-user", roles=("reader",))

        probe_receipt = bus.call(
            URI_SECURITY_PROBE,
            {"report_path": str(report_path), "out_dir": str(sensor_out)},
            actor="ops-user",
            roles=("ops",),
            idempotency_key="real-run-1",
        )
        assert probe_receipt["ok"] is True
        probe_res = probe_receipt["result"]
        assert probe_res["sensor_status"] == "critical"
        assert probe_res["chain_valid"] is True
        assert len(probe_res["sensor_publish"]["fired_triggers"]) == 1
        assert len(probe_res["sensor_publish"]["materialized_plans"]) == 1

        replay = bus.call(
            URI_SECURITY_PROBE,
            {"report_path": str(report_path), "out_dir": str(sensor_out)},
            actor="ops-user",
            roles=("ops",),
            idempotency_key="real-run-1",
        )
        assert replay["replayed"] is True

        rem_receipt = bus.call(
            URI_SECURITY_REMEDIATE,
            {"tickets_path": probe_res["chain"]["tickets"], "min_priority": "high"},
            actor="ops-user",
            roles=("ops",),
            causation_id=probe_receipt["log_event_id"],
        )
        assert rem_receipt["ok"] is True
        assert rem_receipt["result"]["read_only"] is True

    rows = query_paths(
        [state_dir / "events.jsonl"],
        "select kind, status, count(*) as n from records group by kind, status",
    ).rows
    pairs = {(row["kind"], row["status"]) for row in rows}
    assert ("template", "active") in pairs
    assert ("trigger", "armed") in pairs
    assert ("trigger", "fired") in pairs
    assert ("sensor", "critical") in pairs
    assert ("intent", "planned") in pairs
    assert ("log", "succeeded") in pairs


def test_real_uribus_cli_probe_end_to_end(tmp_path):
    pytest.importorskip("uribus")
    from uribus.query import query_paths

    state_dir = tmp_path / "cli-uribus-store"
    out_dir = tmp_path / "cli-sensor-out"
    report_path = tmp_path / "audit-report.json"
    report_path.write_text(json.dumps(_sample_report(include_fail=True, include_warn=True)))
    receipt_out = tmp_path / "cli-receipt.json"

    rc = main([
        "security-uribus", "probe",
        "--report", str(report_path),
        "--out-dir", str(out_dir),
        "--state-dir", str(state_dir),
        "--arm-trigger",
        "--idempotency-key", "cli-run-1",
        "--format", "json",
        "--output", str(receipt_out),
    ])
    assert rc == 3
    receipt = json.loads(receipt_out.read_text())
    assert receipt["ok"] is True
    assert receipt["result"]["sensor_publish"]["fired_triggers"]
    assert (state_dir / "events.jsonl").is_file()
    rows = query_paths([state_dir / "events.jsonl"], "select count(*) as n from records").rows
    assert rows[0]["n"] >= 6


def test_uribus_version_prefers_uribus_distribution(monkeypatch):
    from fixplesk.websecurity import uribus_runtime

    calls: list[str] = []

    def fake_version(name: str) -> str:
        calls.append(name)
        if name == "uribus":
            return "0.1.0"
        raise importlib.metadata.PackageNotFoundError(name)

    monkeypatch.setattr(uribus_runtime.importlib.metadata, "version", fake_version)
    assert uribus_runtime._uribus_version() == "0.1.0"
    assert calls == ["uribus"]

    calls.clear()

    def fake_fallback(name: str) -> str:
        calls.append(name)
        if name == "uritime-uribus":
            return "0.1.0-legacy"
        raise importlib.metadata.PackageNotFoundError(name)

    monkeypatch.setattr(uribus_runtime.importlib.metadata, "version", fake_fallback)
    assert uribus_runtime._uribus_version() == "0.1.0-legacy"
    assert calls == ["uribus", "uritime-uribus"]


def test_render_systemd_units_matches_repo_units_and_cli_writes(tmp_path: Path) -> None:
    from fixplesk.cli import main as cli_main
    from fixplesk.websecurity import uribus_runtime

    units = uribus_runtime.render_systemd_units()
    repo_root = Path(__file__).resolve().parents[2]
    for name, body in units.items():
        assert (repo_root / "systemd" / name).read_text(encoding="utf-8") == body

    out_dir = tmp_path / "systemd-user"
    rc = cli_main([
        "security-uribus",
        "render-systemd",
        "--write-dir",
        str(out_dir),
        "--format",
        "json",
    ])
    assert rc == 0
    assert (out_dir / "fixplesk-security-sensor.service").is_file()
    assert (out_dir / "fixplesk-security-sensor.timer").is_file()
    assert "NoNewPrivileges=yes" in (out_dir / "fixplesk-security-sensor.service").read_text(encoding="utf-8")
    assert "WantedBy=timers.target" in (out_dir / "fixplesk-security-sensor.timer").read_text(encoding="utf-8")
