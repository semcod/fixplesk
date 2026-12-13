from __future__ import annotations

import json
import sys
import types

from fixplesk.websecurity.sensor import normalize_security_report
from fixplesk.websecurity.uribus_bridge import to_uribus_records, write_uribus_jsonl


def report():
    return {"targets": [{
        "id": "example-com", "base_url": "https://example.com", "repo_path": "/tmp/example",
        "findings": [
            {"control": "PT-001", "check": "/ HSTS", "status": "WARN", "detail": "missing"},
            {"control": "PT-001", "check": "/ status", "status": "FAIL", "detail": "HTTP 0"},
        ],
    }]}


def fake_uribus():
    def build_record(**kwargs):
        return {"schema": "uritime.uribus.record/v1", **kwargs}

    def write_jsonl(path, records, *, append=False):
        path.write_text("".join(json.dumps(record) + "\n" for record in records))
        return len(records)

    module = types.ModuleType("uribus")
    module.record_builder = types.SimpleNamespace(build_record=build_record)
    module.records = types.SimpleNamespace(write_jsonl=write_jsonl)
    return module


def test_sensor_events_and_tickets_become_uribus_records(tmp_path, monkeypatch):
    events, tickets = normalize_security_report(report())
    monkeypatch.setitem(sys.modules, "uribus", fake_uribus())
    records = to_uribus_records(events, tickets, run_id="run-1")
    assert len(records) == 4
    assert {r["kind"] for r in records} == {"sensor", "intent"}
    assert any(r["status"] == "failed" for r in records)
    path = tmp_path / "uribus.jsonl"
    write_uribus_jsonl(path, records)
    assert len(path.read_text().splitlines()) == 4
