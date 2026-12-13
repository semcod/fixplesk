"""Deterministic, redacted, and bounded offline evidence bundle (FIX-002)."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import Any, Literal

from pydantic import ConfigDict, Field, field_validator

from .models import Model, Snapshot, utcnow
from .security import redact


class ReproducibleEvidenceBundle(Model):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal[1] = 1
    dry_run: Literal[True] = True
    collected_at: datetime = Field(default_factory=utcnow)
    domain: str
    tenant_id: str
    domains: list[str] = Field(default_factory=list)
    php_handlers: list[str] = Field(default_factory=list)
    webserver: dict[str, Any] = Field(default_factory=dict)
    mail: dict[str, Any] = Field(default_factory=dict)
    dns: dict[str, Any] = Field(default_factory=dict)
    wordpress: dict[str, Any] = Field(default_factory=dict)
    databases: dict[str, Any] = Field(default_factory=dict)
    health: dict[str, Any] = Field(default_factory=dict)
    max_bytes: int = 2_000_000
    truncated: bool = False
    evidence_id: str = ""

    _aware = field_validator("collected_at")(Snapshot.aware.__func__)


def build_evidence_bundle(
    snapshot: Snapshot,
    *,
    extra_sections: dict[str, Any] | None = None,
    max_bytes: int = 2_000_000,
) -> ReproducibleEvidenceBundle:
    """Construct a deterministic, redacted, and size-bounded offline evidence bundle."""
    extra = extra_sections or {}
    plesk = redact(dict(snapshot.plesk))
    wp = redact(dict(snapshot.wordpress))
    obs = redact(dict(snapshot.observations))

    domains = sorted({snapshot.domain, *[str(d) for d in extra.get("domains", [])]})
    php_handlers = sorted({
        str(x)
        for x in ([plesk.get("php_handler_id")] + list(extra.get("php_handlers", [])))
        if x
    })
    webserver = redact(extra.get("webserver") or {"engine": plesk.get("webserver", "unknown"), "ssl": bool(plesk.get("ssl"))})
    mail = redact(extra.get("mail") or obs.get("mail") or {})
    dns = redact(extra.get("dns") or obs.get("dns") or {})
    databases = redact(extra.get("databases") or obs.get("databases") or {})
    health = redact(extra.get("health") or {"events_count": len(snapshot.events), "warnings": list(snapshot.warnings)})

    truncated = False
    payload_sections = {
        "domains": domains,
        "php_handlers": php_handlers,
        "webserver": webserver,
        "mail": mail,
        "dns": dns,
        "wordpress": wp,
        "databases": databases,
        "health": health,
    }
    encoded = json.dumps(payload_sections, sort_keys=True, ensure_ascii=False).encode("utf-8")
    if len(encoded) > max_bytes:
        truncated = True
        health = {"events_count": len(snapshot.events), "truncated_note": f"exceeded {max_bytes} bytes"}
        payload_sections["health"] = health
        payload_sections["wordpress"] = {"summary": "truncated"}
        payload_sections["databases"] = {"summary": "truncated"}
        encoded = json.dumps(payload_sections, sort_keys=True, ensure_ascii=False).encode("utf-8")

    ev_id = "sha256:" + hashlib.sha256(encoded).hexdigest()
    return ReproducibleEvidenceBundle(
        collected_at=snapshot.collected_at,
        domain=snapshot.domain,
        tenant_id=snapshot.tenant_id,
        domains=domains,
        php_handlers=php_handlers,
        webserver=webserver,
        mail=mail,
        dns=dns,
        wordpress=payload_sections["wordpress"],
        databases=payload_sections["databases"],
        health=health,
        max_bytes=max_bytes,
        truncated=truncated,
        evidence_id=ev_id,
    )
