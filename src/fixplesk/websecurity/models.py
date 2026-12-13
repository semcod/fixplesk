"""Strict domain registry and pentests target contracts."""
from __future__ import annotations

from datetime import datetime
from typing import Literal
from urllib.parse import urlsplit

from pydantic import ConfigDict, Field, field_validator, model_validator

from ..models import Model, domain_name, utcnow
from ..security import https_url


class HostTarget(Model):
    routes: list[str] = Field(default_factory=lambda: ["/"], max_length=32)
    strict_headers: bool = False
    strict_forms: bool = False
    repo_path: str | None = None
    project: str | None = None

    @field_validator("routes")
    @classmethod
    def valid_routes(cls, values: list[str]) -> list[str]:
        result = []
        for value in values:
            if not value.startswith("/") or ".." in value or "\x00" in value or len(value) > 512:
                raise ValueError("Trasa musi zaczynać się od '/' i nie zawierać '..'")
            result.append(value)
        return result or ["/"]


class DomainEntry(Model):
    domain: str
    hosts: list[str] = Field(default_factory=list, max_length=64)
    project: str | None = None
    repo_path: str | None = None
    base_url: str | None = None
    routes: list[str] = Field(default_factory=lambda: ["/"], max_length=32)
    strict_headers: bool = False
    strict_forms: bool = False
    sources: list[str] = Field(default_factory=list, max_length=16)
    host_targets: dict[str, HostTarget] = Field(default_factory=dict, max_length=64)

    @field_validator("domain")
    @classmethod
    def valid_domain(cls, value: str) -> str:
        return domain_name(value)

    @field_validator("hosts")
    @classmethod
    def valid_hosts(cls, values: list[str]) -> list[str]:
        return [domain_name(v) for v in values]

    @field_validator("base_url")
    @classmethod
    def valid_base_url(cls, value: str | None) -> str | None:
        return https_url(value, allow_path=False) if value else None

    @field_validator("routes")
    @classmethod
    def valid_routes(cls, values: list[str]) -> list[str]:
        result = []
        for value in values:
            if not value.startswith("/") or ".." in value or "\x00" in value or len(value) > 512:
                raise ValueError("Trasa musi zaczynać się od '/' i nie zawierać '..'")
            result.append(value)
        return result or ["/"]

    @model_validator(mode="after")
    def complete(self) -> DomainEntry:
        if not self.hosts:
            object.__setattr__(self, "hosts", [self.domain])
        if self.domain not in self.hosts:
            self.hosts = [self.domain, *self.hosts]
        if len(set(self.hosts)) != len(self.hosts):
            raise ValueError("Powtórzone hosty w wpisie rejestru")
        normalized = {}
        for host, target in self.host_targets.items():
            host = domain_name(host)
            if host not in self.hosts:
                self.hosts.append(host)
            normalized[host] = target
        if normalized != self.host_targets:
            object.__setattr__(self, "host_targets", normalized)
        if self.base_url is None:
            object.__setattr__(self, "base_url", f"https://{self.domain}")
        elif (urlsplit(self.base_url).hostname or "") not in self.hosts:
            raise ValueError("base_url musi wskazywać jeden z hostów wpisu")
        return self


class DomainRegistry(Model):
    model_config = ConfigDict(extra="forbid", validate_assignment=True, populate_by_name=True)

    registry_schema: Literal["fixplesk.domain-registry/v1"] = Field(
        default="fixplesk.domain-registry/v1", alias="schema", serialization_alias="schema"
    )
    generated_at: datetime = Field(default_factory=utcnow)
    sources: list[str] = Field(default_factory=list, max_length=16)
    domains: list[DomainEntry] = Field(default_factory=list, max_length=5000)

    @field_validator("generated_at")
    @classmethod
    def aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("generated_at wymaga strefy czasowej")
        return value

    @model_validator(mode="after")
    def unique(self) -> DomainRegistry:
        names = [entry.domain for entry in self.domains]
        if len(names) != len(set(names)):
            raise ValueError("Powtórzone domeny w rejestrze")
        return self
