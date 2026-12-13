"""Export sensor findings and ticket candidates as URI Bus/URTLog JSONL records."""
from __future__ import annotations

import importlib
from datetime import timezone
from pathlib import Path
from typing import Any

from ..errors import CapabilityError
from .sensor import ProbeEvent, TicketCandidate


def _uribus():
    try:
        return importlib.import_module("uribus")
    except ImportError as exc:
        raise CapabilityError(
            "Brak uribus. Zainstaluj z repozytorium: "
            "python -m pip install 'git+https://github.com/uritime/uribus.git@e79b75e33cfc3b686c92037cc3f03e7bdefa540a' "
            "albo dodaj /home/tom/github/uritime/uribus/src oraz urtlog/src do PYTHONPATH."
        ) from exc


def to_uribus_records(events: list[ProbeEvent], tickets: list[TicketCandidate], *, run_id: str) -> list[dict[str, Any]]:
    """Build 5-mode records: SENSOR observations and PLAN intents for tickets."""
    uribus = _uribus()
    build = getattr(uribus, "record_builder", None)
    if build is None:
        from uribus.record_builder import build_record as build  # type: ignore[no-redef]
    else:
        build = build.build_record
    records: list[dict[str, Any]] = []
    for event in events:
        at_us = int(event.observed_at.astimezone(timezone.utc).timestamp() * 1_000_000)
        status = "failed" if event.status == "FAIL" else "warning"
        records.append(build(
            kind="sensor",
            uri="proc://fixplesk/security/probe",
            status=status,
            summary=f"{event.host} {event.code}: {event.check}",
            source="fixplesk-security-sensor",
            run_id=run_id,
            at_us=at_us,
            event_id=event.event_id,
            metadata={
                "host": event.host,
                "code": event.code,
                "check": event.check,
                "severity": event.severity,
                "fingerprint": event.fingerprint,
                "evidence_sha256": event.evidence_digest,
            },
        ))
    for ticket in tickets:
        records.append(build(
            kind="intent",
            uri="proc://fixplesk/security/remediate",
            status="planned",
            summary=ticket.title,
            source="fixplesk-security-sensor",
            run_id=run_id,
            inputs=[f"urn:fixplesk:finding:{ticket.fingerprint}"],
            outputs=[f"urn:planfile:ticket:{ticket.dedupe_key}"],
            metadata={
                "ticket": ticket.dedupe_key,
                "repo": ticket.repo_path or "",
                "priority": ticket.priority,
                "category": ticket.category,
                "host": ticket.host,
            },
        ))
    return records


def write_uribus_jsonl(path: Path, records: list[dict[str, Any]]) -> Path:
    uribus = _uribus()
    records_module = getattr(uribus, "records", None)
    if records_module is None:
        from uribus.records import write_jsonl as writer  # type: ignore[no-redef]
    else:
        writer = records_module.write_jsonl
    writer(path, records, append=False)
    return path
