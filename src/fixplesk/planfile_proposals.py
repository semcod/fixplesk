"""Strict planfile.ticket-proposal.v1 generator without implicit issue creation (FIX-012)."""
from __future__ import annotations

import hashlib
import json
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from . import __version__
from .models import DiagnosticReport
from .security import redact

TICKET_PROPOSAL_SCHEMA_ID = "planfile.ticket-proposal.v1"


class TicketProposalSourceV1(BaseModel):
    """Strict provenance matching planfile.contracts.TicketProposalSourceV1."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    tool: str = Field(min_length=1, pattern=r"^[a-z][a-z0-9_.-]*$")
    tool_version: str | None = None
    finding_id: str = Field(min_length=1)
    artifact_digest: str | None = Field(default=None, pattern=r"^(?:sha256:)?[a-fA-F0-9]{64}$")

    @field_validator("tool", "tool_version", "finding_id")
    @classmethod
    def _strip(cls, value: str | None) -> str | None:
        return value.strip() if value is not None else None


class TicketProposalV1(BaseModel):
    """Side-effect-free proposal matching planfile.contracts.TicketProposalV1 (no queue/sprint/executor)."""

    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True, strict=True)

    schema_id: Literal["planfile.ticket-proposal.v1"] = Field(default=TICKET_PROPOSAL_SCHEMA_ID, alias="schema")
    proposal_id: str = Field(min_length=1, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_./:-]*$")
    dedupe_key: str = Field(min_length=1)
    name: str = Field(min_length=1)
    description: str = ""
    priority: Literal["critical", "high", "normal", "low"] = "normal"
    source: TicketProposalSourceV1
    labels: tuple[str, ...] = ()
    files: tuple[str, ...] = ()
    acceptance_criteria: tuple[str, ...] = ()
    evidence_refs: tuple[str, ...] = ()

    @field_validator("proposal_id", "dedupe_key", "name", "description")
    @classmethod
    def _strip_scalar(cls, value: str) -> str:
        return value.strip()

    @field_validator("labels", "files", "evidence_refs", mode="before")
    @classmethod
    def _sort_unique(cls, value: object) -> tuple[str, ...]:
        if value is None:
            return ()
        if not isinstance(value, (list, tuple)):
            raise TypeError("expected list or tuple")
        return tuple(sorted({str(x).strip() for x in value if str(x).strip()}))

    @field_validator("acceptance_criteria", mode="before")
    @classmethod
    def _ordered_unique(cls, value: object) -> tuple[str, ...]:
        if value is None:
            return ()
        if not isinstance(value, (list, tuple)):
            raise TypeError("expected list or tuple")
        out: list[str] = []
        for item in value:
            s = str(item).strip()
            if s and s not in out:
                out.append(s)
        return tuple(out)

    def canonical_json(self) -> str:
        return json.dumps(
            self.model_dump(mode="json", by_alias=True, exclude_none=True),
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        )

    @property
    def proposal_hash(self) -> str:
        return hashlib.sha256(self.canonical_json().encode("utf-8")).hexdigest()


def _severity_to_priority(sev: str) -> Literal["critical", "high", "normal", "low"]:
    return {"critical": "critical", "high": "high", "error": "high", "warning": "normal", "info": "low"}.get(sev, "normal")


def proposals_from_report(report: DiagnosticReport, *, evidence_id: str = "") -> list[TicketProposalV1]:
    """Generate deduplicated, side-effect-free `TicketProposalV1` objects from a DiagnosticReport."""
    domain = report.snapshot.domain
    proposals: list[TicketProposalV1] = []
    seen_dedupe: set[str] = set()

    for finding in report.findings:
        dedupe_key = f"fixplesk:{domain}:{finding.rule_id}"
        if dedupe_key in seen_dedupe:
            continue
        seen_dedupe.add(dedupe_key)

        safe_title = redact(finding.title)
        safe_desc = redact(finding.description or finding.title)
        ev_refs = sorted({
            *(f"event:{eid}" for eid in finding.event_ids),
            *([evidence_id] if evidence_id else []),
        })
        source = TicketProposalSourceV1(
            tool="fixplesk",
            tool_version=__version__,
            finding_id=f"{domain}:{finding.rule_id}",
            artifact_digest=evidence_id if evidence_id else None,
        )
        proposals.append(TicketProposalV1(
            schema=TICKET_PROPOSAL_SCHEMA_ID,
            proposal_id=f"fixplesk:{domain}:{finding.rule_id}",
            dedupe_key=dedupe_key,
            name=f"[{domain}] {safe_title}",
            description=safe_desc,
            priority=_severity_to_priority(finding.severity),
            source=source,
            labels=("fixplesk", f"domain:{domain}", f"rule:{finding.rule_id}"),
            files=(),
            acceptance_criteria=(
                f"Dry-run diagnosis confirms rule '{finding.rule_id}' no longer triggers for {domain}",
                "Rollback path verified before any repair execution",
            ),
            evidence_refs=tuple(ev_refs),
        ))

    return proposals


def serialize_proposals(proposals: list[TicketProposalV1]) -> list[dict[str, Any]]:
    """Serialize proposals containing ONLY TicketProposalV1 fields."""
    return [p.model_dump(mode="json", by_alias=True, exclude_none=True) for p in proposals]
