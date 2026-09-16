"""Versioned, serializable public contracts used by collectors, DSL and reports."""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

Severity = Literal["info", "warning", "error", "critical"]


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def domain_name(value: str) -> str:
    """Canonical DNS name; no URL, wildcard, path, IP address or CLI option."""
    try:
        name = value.rstrip(".").encode("idna").decode("ascii").lower()
    except (UnicodeError, AttributeError) as exc:
        raise ValueError("Nieprawidłowa nazwa domeny") from exc
    labels = name.split(".")
    if len(name) > 253 or len(labels) < 2 or not all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x) for x in labels
    ) or all(x.isdigit() for x in labels):
        raise ValueError("Podaj nazwę DNS bez protokołu, ścieżki i symboli wieloznacznych")
    return name


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)


class Event(Model):
    id: str
    pattern: str
    source: str
    severity: Severity = "warning"
    code: str | None = None
    message: str
    count: int = Field(default=1, ge=1)
    rule_id: str | None = None
    plugin: str | None = None
    timestamp: str | None = None


class Snapshot(Model):
    schema_version: Literal[1] = 1
    domain: str
    tenant_id: str = Field(min_length=1, max_length=128)
    subscription_id: str | None = None
    collected_at: datetime = Field(default_factory=utcnow)
    plesk: dict[str, Any] = Field(default_factory=dict)
    wordpress: dict[str, Any] = Field(default_factory=dict)
    logs: dict[str, list[str]] = Field(default_factory=dict)
    observations: dict[str, Any] = Field(default_factory=dict)
    events: list[Event] = Field(default_factory=list)
    provenance: dict[str, str] = Field(default_factory=dict)
    warnings: list[str] = Field(default_factory=list)

    _domain = field_validator("domain")(domain_name)

    @field_validator("collected_at")
    @classmethod
    def aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("collected_at wymaga strefy czasowej")
        return value

    @field_validator("logs")
    @classmethod
    def bounded_logs(cls, value: dict[str, list[str]]) -> dict[str, list[str]]:
        if len(value) > 32 or sum(len(v) for v in value.values()) > 50_000:
            raise ValueError("Za dużo źródeł lub wierszy logów")
        if sum(len(s) for v in value.values() for s in v) > 8_000_000:
            raise ValueError("Logi w snapshot przekraczają 8 MB")
        return value


class Suggestion(Model):
    text: str = Field(min_length=1, max_length=8000)
    docs: list[str] = Field(default_factory=list)


class Verification(Model):
    check: Literal["socket_exists", "path_exists", "service_active", "http_status"]
    path: str | None = None
    expected: int | None = None


class ReadCheck(Model):
    """Read-only registry operation with a measurable expected result."""
    call_tool: str
    args: dict[str, Any] = Field(default_factory=dict)
    expected_returncode: int = Field(default=0, ge=0, le=254)
    stdout_equals: str | None = Field(default=None, max_length=2000)
    json_contains: dict[str, Any] | None = None



class Step(Model):
    call_tool: str | None = None
    args: dict[str, Any] = Field(default_factory=dict)
    verify: Verification | None = None
    suggest: Suggestion | None = None
    rationale: str = Field(default="", max_length=8000)
    preconditions: list[ReadCheck] = Field(default_factory=list, max_length=20)
    postconditions: list[ReadCheck] = Field(default_factory=list, max_length=20)
    manual_recovery: str = Field(default="", max_length=8000)

    @model_validator(mode="after")
    def one_operation(self) -> Step:
        if sum(x is not None for x in (self.call_tool, self.verify, self.suggest)) != 1:
            raise ValueError("Krok wymaga dokładnie jednego z: call_tool, verify, suggest")
        if self.args and self.call_tool is None:
            raise ValueError("args jest dostępne wyłącznie z call_tool")
        return self


class Then(Model):
    steps: list[Step] = Field(min_length=1, max_length=50)


class Rule(Model):
    id: str = Field(pattern=r"^[a-z][a-z0-9_.-]{0,95}$")
    title: str = Field(default="Reguła diagnostyczna", min_length=1, max_length=300)
    description: str = Field(default="", max_length=8000)
    severity: Severity = "warning"
    when: dict[str, Any]
    then: Then
    docs_refs: list[str] = Field(default_factory=list)
    enabled: bool = True


class RuleSet(Model):
    schema_version: Literal[1] = 1
    rules: list[Rule] = Field(max_length=200)

    @model_validator(mode="after")
    def unique(self) -> RuleSet:
        if len({r.id for r in self.rules}) != len(self.rules):
            raise ValueError("Powtórzone identyfikatory reguł")
        return self


class Finding(Model):
    rule_id: str
    title: str
    severity: Severity
    description: str = ""
    event_ids: list[str] = Field(default_factory=list)
    docs_refs: list[str] = Field(default_factory=list)
    steps: list[Step] = Field(default_factory=list)


class Plan(Model):
    schema_version: Literal[1] = 1
    domain: str
    tenant_id: str
    subscription_id: str | None = None
    created_at: datetime = Field(default_factory=utcnow)
    origin: Literal["rules", "manual", "llm"] = "rules"
    inventory_digest: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    failure_policy: Literal["stop", "rollback_verified"] = "stop"

    findings: list[Finding] = Field(default_factory=list)
    steps: list[Step] = Field(default_factory=list, max_length=200)
    warnings: list[str] = Field(default_factory=list)

    _domain = field_validator("domain")(domain_name)
    _aware = field_validator("created_at")(Snapshot.aware.__func__)

    @property
    def digest(self) -> str:
        # No digest field in the serialized payload: recompute instead of trusting a file.
        raw = json.dumps(self.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(raw.encode()).hexdigest()


class ActionResult(Model):
    index: int
    tool: str
    status: Literal["dry_run", "succeeded", "failed", "skipped", "unknown", "compensated"]
    detail: str = ""
    command: list[str] | None = None
    returncode: int | None = None


class ExecutionReport(Model):
    plan_digest: str
    domain: str
    dry_run: bool
    status: Literal["dry_run", "succeeded", "failed", "compensated", "needs_recovery", "rollback_failed", "interrupted"]
    explanation: dict[str, Any] = Field(default_factory=dict)
    validations: list[dict[str, Any]] = Field(default_factory=list)
    rollback_actions: list[dict[str, Any]] = Field(default_factory=list)
    stop_reason: str = ""
    recovery_hint: str = ""
    rollback_scope: str = "Tylko zaobserwowane flagi aktywacji wtyczki/maintenance; nie pliki, baza ani efekty hooków."
    actions: list[ActionResult] = Field(default_factory=list)


class DiagnosticReport(Model):
    snapshot: Snapshot
    findings: list[Finding]
    plan: Plan
    sources: list[dict[str, Any]] = Field(default_factory=list)
    llm: dict[str, Any] | None = None
    offline: dict[str, Any] | None = None
