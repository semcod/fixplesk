"""Normalize security reports into auditable probe events and Planfile ticket candidates."""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Any

from pydantic import ConfigDict, Field, field_validator

from ..models import Model, utcnow
from ..security import atomic_write

SEVERITY_ORDER = {"critical": 4, "high": 3, "normal": 2, "low": 1}
_PLANFILE_PLACEHOLDER_RE = re.compile(r"<([a-z][a-z0-9_+-]*(?:\s+[a-z0-9_+-]+)*)>")


def _sanitize_planfile_text(text: str) -> str:
    """Escape HTML-tag-like tokens so Planfile does not mistake them for unfilled placeholders."""
    return _PLANFILE_PLACEHOLDER_RE.sub(r"&lt;\1&gt;", text)


class ProbeEvent(Model):
    model_config = ConfigDict(extra="forbid", validate_assignment=True, populate_by_name=True)

    schema_id: str = Field(default="fixplesk.sensor/probe/v1", alias="schema", serialization_alias="schema")
    event_id: str
    observed_at: datetime = Field(default_factory=utcnow)
    probe: str = "site-security"
    target: str
    host: str
    status: str
    code: str
    check: str
    detail: str = ""
    severity: str
    fingerprint: str
    evidence_digest: str
    repo_path: str | None = None
    prev_sha256: str = ""
    event_sha256: str = ""

    @field_validator("observed_at")
    @classmethod
    def aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("observed_at wymaga strefy czasowej")
        return value


class TicketCandidate(Model):
    model_config = ConfigDict(extra="forbid", validate_assignment=True, populate_by_name=True)

    schema_id: str = Field(default="fixplesk.sensor/ticket-candidate/v1", alias="schema", serialization_alias="schema")
    dedupe_key: str
    target: str
    host: str
    title: str
    description: str
    priority: str
    category: str
    fingerprint: str
    repo_path: str | None = None


def _digest(value: Any) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _priority(status: str, check: str) -> str:
    if status == "FAIL":
        return "critical"
    text = check.lower()
    if "form containment" in text:
        return "low"
    if "x-powered-by" in text:
        return "low"
    return "normal"


def _category(check: str) -> str:
    text = check.lower()
    for name in ("csp", "hsts", "x-content-type", "x-frame", "form", "x-powered-by"):
        if name in text:
            return name
    return "security"


def normalize_security_report(report: dict[str, Any], *, observed_at: datetime | None = None) -> tuple[list[ProbeEvent], list[TicketCandidate]]:
    """Convert a pentests report into a hash-chainable event list and ticket candidates."""
    stamp = observed_at or utcnow()
    raw_events = []
    refused_hosts: list[str] = []
    waf_hosts: list[str] = []
    for target in report.get("targets", []):
        host = str(target.get("base_url", "")).split("//", 1)[-1].split("/", 1)[0]
        repo_path = str(target.get("repo_path") or "") or None
        for finding in target.get("findings", []):
            if finding.get("status") not in {"FAIL", "WARN"}:
                continue
            check = str(finding.get("check") or "")
            detail = str(finding.get("detail") or "")
            low_detail = detail.lower()
            if "connection refused" in low_detail or "errno 111" in low_detail:
                if host and host not in refused_hosts:
                    refused_hosts.append(host)
            if "http 403" in low_detail or "http 429" in low_detail or "circuit breaker" in check.lower():
                if host and host not in waf_hosts:
                    waf_hosts.append(host)
            code = f"{finding.get('control', 'unknown')}:{check.split(' - ')[0]}"
            fingerprint = _digest({"host": host, "code": code, "check": check})
            event_id = _digest({"fingerprint": fingerprint, "observed_at": stamp.isoformat()})
            raw_events.append({
                "event_id": event_id,
                "observed_at": stamp,
                "probe": "site-security",
                "target": host,
                "host": host,
                "status": str(finding.get("status")),
                "code": code,
                "check": check,
                "detail": detail,
                "severity": _priority(str(finding.get("status")), check),
                "fingerprint": fingerprint,
                "evidence_digest": _digest({"finding": finding, "target": host}),
                "repo_path": repo_path,
            })
    if len(refused_hosts) >= 2 or (refused_hosts and waf_hosts):
        sb_code = "PT-WAF-001:fail2ban-self-ban-suspected"
        sb_check = "Fail2Ban / WAF self-ban pattern"
        sb_fp = _digest({"host": "origin-fleet", "code": sb_code, "check": sb_check})
        raw_events.append({
            "event_id": _digest({"fingerprint": sb_fp, "observed_at": stamp.isoformat()}),
            "observed_at": stamp,
            "probe": "site-security",
            "target": "origin-fleet",
            "host": "origin-fleet",
            "status": "FAIL",
            "code": sb_code,
            "check": sb_check,
            "detail": (
                f"Detected {len(refused_hosts)} Connection refused target(s) ({', '.join(refused_hosts[:6])}) "
                f"and {len(waf_hosts)} WAF/403 target(s); halt scans and inspect "
                "fixplesk cotutorial doctor / fixplesk rescue unban."
            ),
            "severity": "critical",
            "fingerprint": sb_fp,
            "evidence_digest": _digest({"refused_hosts": refused_hosts, "waf_hosts": waf_hosts}),
            "repo_path": None,
        })
    raw_events.sort(key=lambda e: (e["host"], e["code"], e["detail"]))
    events = []
    previous = ""
    for raw in raw_events:
        event = ProbeEvent.model_validate({**raw, "prev_sha256": previous, "event_sha256": ""})
        digest = _digest(event.model_dump(mode="json", exclude={"event_sha256"}))
        event = ProbeEvent.model_validate({**event.model_dump(mode="json"), "event_sha256": digest})
        events.append(event)
        previous = digest
    tickets = []
    for event in events:
        priority = event.severity
        title = _sanitize_planfile_text(f"{event.host}: {event.code}")
        description = _sanitize_planfile_text(
            f"Wykryto przez {event.probe}: {event.check}\n"
            f"Status: {event.status}\n{event.detail}\n"
            f"Fingerprint: {event.fingerprint}\nEvidence: sha256:{event.evidence_digest}"
        )
        tickets.append(TicketCandidate(
            dedupe_key="fixplesk-security:" + event.fingerprint,
            target=event.target,
            host=event.host,
            title=title[:220],
            description=description[:8000],
            priority=priority,
            category=_category(event.check),
            fingerprint=event.fingerprint,
            repo_path=event.repo_path,
        ))
    return events, tickets


def verify_event_chain(events: list[ProbeEvent]) -> tuple[bool, str]:
    previous = ""
    for event in events:
        if event.prev_sha256 != previous:
            return False, event.event_id
        expected = _digest(event.model_dump(mode="json", exclude={"event_sha256"}))
        if event.event_sha256 != expected:
            return False, event.event_id
        previous = event.event_sha256
    return True, previous


def write_sensor_bundle(out_dir: Path, events: list[ProbeEvent], tickets: list[TicketCandidate]) -> dict[str, str]:
    out_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    os.chmod(out_dir, 0o700)
    events_path = out_dir / "events.jsonl"
    events_path.write_text("".join(event.model_dump_json(by_alias=True) + "\n" for event in events))
    tickets_path = out_dir / "tickets.json"
    atomic_write(tickets_path, json.dumps([ticket.model_dump(mode="json", by_alias=True) for ticket in tickets], indent=2) + "\n", mode=0o600)
    summary = {
        "events": len(events),
        "tickets": len(tickets),
        "by_severity": {name: sum(1 for e in events if e.severity == name) for name in SEVERITY_ORDER},
        "chain": verify_event_chain(events)[0],
    }
    summary_path = out_dir / "sensor-summary.json"
    atomic_write(summary_path, json.dumps(summary, indent=2) + "\n", mode=0o600)
    os.chmod(events_path, 0o600)
    return {"events": str(events_path), "tickets": str(tickets_path), "summary": str(summary_path)}


def plan_ticket_command(ticket: TicketCandidate, *, dry_run: bool) -> list[str]:
    cmd = [
        "planfile", "ticket", "create", ticket.title,
        "--priority", ticket.priority,
        "--source", "fixplesk-security-sensor",
        "--dedupe-key", ticket.dedupe_key,
        "--description", ticket.description,
        "--no-sync",
    ]
    if dry_run:
        cmd.append("--dry-run")
    return cmd


def create_planfile_tickets(
    tickets: list[TicketCandidate],
    *,
    apply: bool = False,
    min_priority: str = "high",
    limit: int = 20,
) -> list[dict[str, Any]]:
    results = []
    threshold = SEVERITY_ORDER.get(min_priority, 3)
    for ticket in tickets:
        if SEVERITY_ORDER.get(ticket.priority, 0) < threshold:
            continue
        if not ticket.repo_path or not Path(ticket.repo_path).is_dir():
            results.append({"ticket": ticket.title, "skipped": "no repo_path"})
            continue
        proc = subprocess.run(
            plan_ticket_command(ticket, dry_run=not apply),
            cwd=ticket.repo_path,
            capture_output=True,
            text=True,
            timeout=120,
            env={**os.environ, "NO_COLOR": "1"},
        )
        results.append({
            "ticket": ticket.title,
            "repo_path": ticket.repo_path,
            "exit": proc.returncode,
            "dry_run": not apply,
            "stdout": proc.stdout.strip()[:300],
            "stderr": proc.stderr.strip()[:300],
        })
        if len(results) >= limit:
            break
    return results
