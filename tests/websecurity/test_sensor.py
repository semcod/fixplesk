from __future__ import annotations

import json
import re
from pathlib import Path

from fixplesk.websecurity.sensor import (
    create_planfile_tickets,
    normalize_security_report,
    plan_ticket_command,
    verify_event_chain,
    write_sensor_bundle,
)


def report():
    return {
        "targets": [
            {
                "id": "example-com",
                "base_url": "https://example.com",
                "repo_path": "/tmp/does-not-exist",
                "findings": [
                    {"control": "PT-001", "check": "/ HSTS", "status": "WARN", "detail": "missing"},
                    {"control": "PT-001", "check": "/ status", "status": "FAIL", "detail": "HTTP 0"},
                    {"control": "PT-002", "check": "/ CSP", "status": "PASS", "detail": "ok"},
                ],
            }
        ]
    }


def test_normalize_and_chain():
    events, tickets = normalize_security_report(report())
    assert len(events) == 2
    assert len(tickets) == 2
    assert verify_event_chain(events)[0] is True
    assert {e.severity for e in events} == {"critical", "normal"}
    assert tickets[0].dedupe_key.startswith("fixplesk-security:")
    assert all(t.repo_path == "/tmp/does-not-exist" for t in tickets)
    assert events[0].prev_sha256 == ""
    assert events[1].prev_sha256 == events[0].event_sha256


def test_chain_detects_tamper():
    events, _ = normalize_security_report(report())
    events[0] = events[0].model_copy(update={"detail": "tampered"})
    assert verify_event_chain(events)[0] is False


def test_write_bundle(tmp_path):
    events, tickets = normalize_security_report(report())
    paths = write_sensor_bundle(tmp_path / "sensor", events, tickets)
    assert Path(paths["events"]).exists()
    assert Path(paths["tickets"]).exists()
    assert Path(paths["summary"]).exists()
    summary = json.loads(Path(paths["summary"]).read_text())
    assert summary["events"] == 2 and summary["chain"] is True


def test_ticket_command_is_dry_run_and_no_sync():
    _, tickets = normalize_security_report(report())
    cmd = plan_ticket_command(tickets[0], dry_run=True)
    assert "--dry-run" in cmd and "--no-sync" in cmd
    assert "--dedupe-key" in cmd


def test_ticket_creation_skips_missing_repo():
    _, tickets = normalize_security_report(report())
    results = create_planfile_tickets(tickets, apply=False, min_priority="high")
    assert results and results[0].get("skipped") == "no repo_path"


def test_ticket_description_escapes_html_tag_placeholders():
    html_report = {
        "targets": [
            {
                "id": "example-com",
                "base_url": "https://example.com",
                "findings": [
                    {
                        "control": "PT-003",
                        "check": "/ form containment",
                        "status": "WARN",
                        "detail": "Found 1 <form> and <script> element",
                    }
                ],
            }
        ]
    }
    events, tickets = normalize_security_report(html_report)
    assert events[0].detail == "Found 1 <form> and <script> element"
    assert verify_event_chain(events)[0] is True
    assert "&lt;form&gt;" in tickets[0].description
    assert "&lt;script&gt;" in tickets[0].description
    assert not re.search(r"<[a-z][a-z0-9_+-]*(?:\s+[a-z0-9_+-]+)*>", tickets[0].title)
    assert not re.search(r"<[a-z][a-z0-9_+-]*(?:\s+[a-z0-9_+-]+)*>", tickets[0].description)
