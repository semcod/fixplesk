"""Bounded data contracts. Supplied observations are assertions, not attestation."""
from __future__ import annotations

from datetime import datetime
from typing import Annotated, Literal

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StringConstraints,
    field_validator,
    model_validator,
)

Ref = Annotated[str, StringConstraints(strict=True, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}$")]
Text = Annotated[str, StringConstraints(strict=True, min_length=1, max_length=512)]
Area = Literal["database", "mail", "process", "wordpress", "host", "vulnerability"]

FACTS = frozenset({
    "db.connection_failed", "db.lock_waits", "db.connections_exhausted", "db.storage_errors",
    "db.innodb_corruption", "db.myisam_corruption", "db.unapproved_privilege_change",
    "db.unapproved_persistence", "mail.auth_failures", "mail.auth_success_unrecognized",
    "mail.outbound_anomaly", "mail.smtp_authenticated_origin", "mail.script_origin",
    "mail.forwarding_unapproved", "mail.delivery_backlog", "mail.sender_spoofing_only",
    "process.web_spawned_shell", "process.unapproved_outbound", "process.persistence_unapproved",
    "process.cpu_anomaly", "process.unexpected_listener", "wp.integrity_mismatch",
    "wp.unapproved_admin", "wp.malware_signature", "host.trust_lost", "host.log_gap",
    "security.waf_blocked",
})


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True, allow_inf_nan=False)


class Asset(Contract):
    id: Ref
    kind: Literal["website", "mailbox", "database", "process", "host"]
    host_ref: Ref
    tenant_ref: Ref
    observed_at: AwareDatetime
    identity_verified: StrictBool = False
    # Optional identities are not used to construct executable commands.
    runtime_family: Text | None = None
    runtime_version: Text | None = None


class Component(Contract):
    id: Ref
    asset_ref: Ref
    name: Text
    version: Text
    ecosystem: Text
    vendor: Text | None = None
    os_release: Text | None = None
    architecture: Text | None = None
    observed_at: AwareDatetime
    identity_verified: StrictBool = False


class Observation(Contract):
    id: Ref
    asset_ref: Ref
    fact: Text
    outcome: Literal["present", "absent", "unknown", "error"]
    observed_at: AwareDatetime
    source_ref: Ref
    # Correlation ID MUST be established upstream, not guessed from temporal overlap.
    correlation_ref: Ref | None = None

    @field_validator("fact")
    @classmethod
    def known_fact(cls, value: str) -> str:
        if value not in FACTS:
            raise ValueError("Nieznany rodzaj dowodu; nie podawaj surowych logów")
        return value


class Vulnerability(Contract):
    id: Ref
    component_ref: Ref
    advisory_id: Text
    assessed_version: Text
    assessment: Literal["affected", "not_affected", "fixed", "under_investigation"]
    source_ref: Ref
    authority: Literal["scanner", "vendor", "operator"]
    observed_at: AwareDatetime
    feed_updated_at: AwareDatetime | None = None
    fixed_versions: Annotated[list[Text], Field(max_length=100)] = Field(default_factory=list)
    severity: Literal["unknown", "low", "medium", "high", "critical"] = "unknown"
    kev: StrictBool | None = None
    epss: Annotated[float, Field(strict=True, ge=0, le=1)] | None = None
    epss_at: AwareDatetime | None = None

    @model_validator(mode="after")
    def dated_score(self) -> "Vulnerability":
        if (self.epss is None) != (self.epss_at is None):
            raise ValueError("EPSS wymaga wartości i daty")
        return self


class Coverage(Contract):
    area: Area
    status: Literal["complete", "partial", "unavailable", "not_requested"]
    observed_at: AwareDatetime


class SecurityBundle(Contract):
    schema_version: Literal[1] = 1
    case_ref: Ref
    host_ref: Ref
    tenant_ref: Ref
    synthetic: StrictBool = False
    assets: Annotated[list[Asset], Field(min_length=1, max_length=1000)]
    components: Annotated[list[Component], Field(max_length=20000)] = Field(default_factory=list)
    observations: Annotated[list[Observation], Field(max_length=20000)] = Field(default_factory=list)
    vulnerabilities: Annotated[list[Vulnerability], Field(max_length=20000)] = Field(default_factory=list)
    coverage: Annotated[list[Coverage], Field(max_length=6)] = Field(default_factory=list)

    @model_validator(mode="after")
    def references_and_scope(self) -> "SecurityBundle":
        for seq in (self.assets, self.components, self.observations, self.vulnerabilities):
            ids = [x.id for x in seq]
            if len(ids) != len(set(ids)):
                raise ValueError("Powtórzony identyfikator")
        assets = {x.id for x in self.assets}
        components = {x.id for x in self.components}
        for asset in self.assets:
            if (asset.host_ref, asset.tenant_ref) != (self.host_ref, self.tenant_ref):
                raise ValueError("Nie wolno łączyć tenantów lub hostów w jednym pakiecie")
        if any(x.asset_ref not in assets for x in [*self.components, *self.observations]):
            raise ValueError("Brak wskazanego zasobu")
        if any(x.component_ref not in components for x in self.vulnerabilities):
            raise ValueError("Brak wskazanego komponentu")
        if len({x.area for x in self.coverage}) != len(self.coverage):
            raise ValueError("Powtórzony obszar pokrycia")
        return self


class Policy(Contract):
    observation_ttl_seconds: Annotated[StrictInt, Field(ge=60, le=86400)] = 3600
    inventory_ttl_seconds: Annotated[StrictInt, Field(ge=60, le=604800)] = 86400
    feed_ttl_seconds: Annotated[StrictInt, Field(ge=60, le=2592000)] = 86400


class Runbook(Contract):
    id: Ref
    area: Area
    title: Text
    asset_kinds: list[Literal["website", "mailbox", "database", "process", "host"]]
    required: Annotated[list[str], Field(min_length=1, max_length=10)]
    same_correlation: StrictBool = False
    severity: Literal["low", "medium", "high", "critical"]
    interpretation: Text
    checks: Annotated[list[Text], Field(min_length=1)]
    steps: Annotated[list[Text], Field(min_length=1)]
    validation: Annotated[list[Text], Field(min_length=1)]
    rollback: Annotated[list[Text], Field(min_length=1)]
    stop_conditions: Annotated[list[Text], Field(min_length=1)]
    tools: list[Ref]
    source_ids: list[Ref]

    @field_validator("required")
    @classmethod
    def valid_facts(cls, values: list[str]) -> list[str]:
        if len(set(values)) != len(values) or any(x not in FACTS for x in values):
            raise ValueError("Niepoprawne warunki procedury")
        return values


def freshness(value: datetime | None, now: datetime, ttl: int) -> str:
    if value is None:
        return "unknown"
    delta = (now - value).total_seconds()
    if delta < 0:
        return "future"
    return "fresh" if delta <= ttl else "stale"
