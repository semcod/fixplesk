"""Typed Pydantic contracts for read-only host rescue diagnostics."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import Field

from ..models import Model, Severity, utcnow

RescueArea = Literal["ssh", "plesk_core", "firewall", "filesystem", "network", "vhosts", "system", "packages"]
PackageCategory = Literal[
    "ssh_net",
    "firewall",
    "filesystem",
    "session_recovery",
    "python_extra",
]


class RescueFinding(Model):
    """Single evidence-backed finding from inside-the-host rescue inspection."""

    id: str
    area: RescueArea
    severity: Severity
    title: str
    detail: str
    evidence: dict[str, Any] = Field(default_factory=dict)
    suggested_commands: list[str] = Field(default_factory=list)


class ServiceProbe(Model):
    """Status snapshot and recent error tail for a systemd unit."""

    unit: str
    active_state: str
    sub_state: str = ""
    exists: bool = True
    recent_errors: list[str] = Field(default_factory=list)


class PortBinding(Model):
    """Observed local TCP/UDP listening socket."""

    proto: str
    local_addr: str
    port: int
    process: str = ""


class PackageSuggestion(Model):
    """Recommended system or Python diagnostic/recovery package."""

    package: str
    category: PackageCategory
    installed: bool
    purpose: str
    install_hint: str = ""


class RescueReport(Model):
    """Top-level zero-config rescue triage output."""

    schema_version: Literal["fixplesk.rescue-report/v1"] = "fixplesk.rescue-report/v1"
    generated_at: datetime = Field(default_factory=utcnow)
    mode: Literal["live", "chroot_root"]
    root_path: str
    overall_status: Literal["ok", "degraded", "critical"]
    checks_run: list[str] = Field(default_factory=list)
    gaps: list[str] = Field(default_factory=list)
    listening_ports: list[PortBinding] = Field(default_factory=list)
    services: list[ServiceProbe] = Field(default_factory=list)
    findings: list[RescueFinding] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    packages: list[PackageSuggestion] = Field(default_factory=list)
