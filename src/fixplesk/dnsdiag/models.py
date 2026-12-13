"""Strict, serializable evidence and report contracts for DNS divergence analysis."""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime
from typing import Literal

from pydantic import AliasChoices, ConfigDict, Field, field_validator, model_validator

from ..models import Model, Severity, domain_name, utcnow

FindingStatus = Literal["ok", "warning", "error", "critical"]
Requires = Literal["none", "plesk-dns", "plesk-module", "direct-provider", "old-server", "manual-review"]


class DnsRecord(Model):
    """A Plesk DNS record, module mapping or one authoritative answer."""

    model_config = ConfigDict(extra="ignore", validate_assignment=True, populate_by_name=True)

    id: str | int | None = None
    host: str
    type: str
    value: str
    ttl: int | None = None
    cf_identifier: str | None = Field(
        default=None,
        validation_alias=AliasChoices("cf_identifier", "CFIdentifier"),
    )

    @field_validator("host")
    @classmethod
    def valid_host(cls, value: str) -> str:
        try:
            return domain_name(value)
        except ValueError:
            # DNS owner names for SRV/DKIM/TLSA may contain underscores.
            name = value.rstrip(".").lower()
            labels = name.split(".")
            if len(name) > 253 or not labels or not all(
                re.fullmatch(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?", label)
                for label in labels
            ):
                raise
            return name

    @field_validator("type")
    @classmethod
    def valid_type(cls, value: str) -> str:
        value = value.strip().upper()
        if not value or len(value) > 16 or not value.replace("-", "").isalnum():
            raise ValueError("Nieprawidłowy typ rekordu DNS")
        return value

    @field_validator("ttl", mode="before")
    @classmethod
    def valid_ttl(cls, value: object) -> int | None:
        if value in (None, ""):
            return None
        try:
            ttl = int(value)
        except (TypeError, ValueError) as exc:
            raise ValueError("TTL musi być liczbą całkowitą") from exc
        if ttl < 0 or ttl > 2_147_483_647:
            raise ValueError("TTL poza zakresem")
        return ttl

    @model_validator(mode="after")
    def canonical_value(self) -> DnsRecord:
        raw = self.value.strip()
        if self.type in {"A", "AAAA"}:
            try:
                canonical = str(ipaddress.ip_address(raw))
            except ValueError as exc:
                raise ValueError(f"Nieprawidłowy adres {self.type}") from exc
        elif self.type == "CNAME":
            canonical = domain_name(raw)
        else:
            canonical = raw
        object.__setattr__(self, "value", canonical)
        return self


class ModuleState(Model):
    """Minimal read-only view of the Plesk Cloudflare module for one domain."""

    model_config = ConfigDict(extra="ignore", validate_assignment=True, populate_by_name=True)

    domain: str = Field(validation_alias=AliasChoices("domain", "name"))
    uuid: str | None = None
    is_sync_enabled: bool | None = Field(
        default=None,
        validation_alias=AliasChoices("is_sync_enabled", "isSyncEnabled"),
    )
    is_imported: bool | None = Field(
        default=None,
        validation_alias=AliasChoices("is_imported", "isImported"),
    )
    last_operation_name: str | None = Field(
        default=None,
        validation_alias=AliasChoices("last_operation_name", "lastOperationName"),
    )
    last_operation_status: int | str | None = Field(
        default=None,
        validation_alias=AliasChoices("last_operation_status", "lastOperationStatus"),
    )
    records: list[DnsRecord] = Field(
        default_factory=list,
        validation_alias=AliasChoices("records", "domainRecords"),
    )

    @field_validator("domain")
    @classmethod
    def valid_domain(cls, value: str) -> str:
        return domain_name(value)


class NameserverEvidence(Model):
    model_config = ConfigDict(extra="ignore", validate_assignment=True, populate_by_name=True)

    name: str
    samples: list[list[DnsRecord]] = Field(default_factory=list)

    @field_validator("name")
    @classmethod
    def valid_name(cls, value: str) -> str:
        return domain_name(value)

    @model_validator(mode="after")
    def bounded(self) -> NameserverEvidence:
        if len(self.samples) > 200:
            raise ValueError("Zbyt wiele próbek DNS")
        for sample in self.samples:
            if len(sample) > 200:
                raise ValueError("Zbyt wiele odpowiedzi w próbce")
        return self


class DnsEvidence(Model):
    """Everything the analyzer needs; collecting it is read-only."""

    model_config = ConfigDict(extra="ignore", validate_assignment=True, populate_by_name=True)

    schema_version: Literal[1] = 1
    domain: str
    hosts: list[str] = Field(default_factory=list, max_length=64)
    expected_origins: list[str] = Field(default_factory=list, max_length=16)
    plesk_records: list[DnsRecord] = Field(
        default_factory=list,
        max_length=2000,
        validation_alias=AliasChoices("plesk_records", "plesk_dns"),
    )
    module: ModuleState | None = None
    nameservers: list[NameserverEvidence] = Field(default_factory=list, max_length=16)
    observed_at: datetime = Field(default_factory=utcnow)
    notes: list[str] = Field(default_factory=list, max_length=64)

    @field_validator("domain")
    @classmethod
    def valid_domain(cls, value: str) -> str:
        return domain_name(value)

    @field_validator("hosts")
    @classmethod
    def valid_hosts(cls, values: list[str]) -> list[str]:
        return [domain_name(v) for v in values]

    @field_validator("expected_origins")
    @classmethod
    def valid_origins(cls, values: list[str]) -> list[str]:
        result = []
        for value in values:
            try:
                result.append(str(ipaddress.ip_address(value.strip())))
            except ValueError as exc:
                raise ValueError("expected_origins może zawierać tylko adresy IP") from exc
        return result

    @field_validator("observed_at")
    @classmethod
    def aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("observed_at wymaga strefy czasowej")
        return value

    @model_validator(mode="after")
    def complete(self) -> DnsEvidence:
        if not self.hosts:
            object.__setattr__(self, "hosts", [self.domain])
        if len(set(self.hosts)) != len(self.hosts):
            raise ValueError("Powtórzone hosty w evidence")
        names = [ns.name for ns in self.nameservers]
        if len(set(names)) != len(names):
            raise ValueError("Powtórzone serwery nazw w evidence")
        if self.module and self.module.domain != self.domain:
            raise ValueError("Moduł dotyczy innej domeny niż evidence")
        return self


class DnsFinding(Model):
    code: str = Field(pattern=r"^[a-z][a-z0-9_.-]{0,95}$")
    severity: Severity = "warning"
    title: str = Field(min_length=1, max_length=300)
    detail: str = Field(default="", max_length=8000)
    host: str | None = None
    evidence: list[str] = Field(default_factory=list, max_length=64)
    remediation: list[str] = Field(default_factory=list, max_length=32)
    requires: Requires = "manual-review"
    docs_refs: list[str] = Field(default_factory=list, max_length=32)


class HostMatrix(Model):
    host: str
    plesk_a: list[str] = Field(default_factory=list)
    plesk_cname: list[str] = Field(default_factory=list)
    module_a: list[str] = Field(default_factory=list)
    module_cname: list[str] = Field(default_factory=list)
    authoritative_a: dict[str, list[str]] = Field(default_factory=dict)
    authoritative_cname: dict[str, list[str]] = Field(default_factory=dict)
    verdict: FindingStatus = "ok"


class DnsReport(Model):
    schema_version: Literal[1] = 1
    domain: str
    status: FindingStatus
    summary: str
    expected_origins: list[str] = Field(default_factory=list)
    hosts: list[HostMatrix] = Field(default_factory=list)
    findings: list[DnsFinding] = Field(default_factory=list)
    evidence: DnsEvidence
    checked_at: datetime = Field(default_factory=utcnow)
    read_only: Literal[True] = True

    @field_validator("domain")
    @classmethod
    def valid_domain(cls, value: str) -> str:
        return domain_name(value)
