"""Read-only URI-twin interoperability; observations NEVER grant execution rights.

Envelope and the three query URIs follow uri-twin/uri-twin-plesk and
@uri-twin/core v0.2.3. This is an independent Python adapter, not an implementation
of the upstream signed baseline resolver or the urirun controlling platform.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime
from typing import Any

from .errors import AuthorizationError, RuleError
from .models import Snapshot, utcnow

ROUTES = {"plesk://host/subscription/query/snapshot": "plesk.subscription",
          "plesk://host/site/query/docroot": "plesk.site.docroot",
          "plesk://host/dns/query/authority": "plesk.dns.authority"}
_SECRET = re.compile(r"password|secret|token|api[_-]?key|authorization|cookie|salt", re.I)


def _no_secrets(obj: Any) -> None:
    if isinstance(obj, dict):
        for key, value in obj.items():
            if _SECRET.search(str(key)):
                raise RuleError("Sekrety nie są dozwolone w fakcie digital twin")
            _no_secrets(value)
    elif isinstance(obj, list):
        for value in obj:
            _no_secrets(value)


def payload_hash(payload: Any) -> str:
    return "sha256:" + hashlib.sha256(json.dumps(payload, sort_keys=True, ensure_ascii=False,
                                                separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def build_fact(uri: str, instance_id: str, payload: dict, *, observed_at: str | None = None) -> dict:
    if uri not in ROUTES:
        raise AuthorizationError("Dozwolone są tylko trzy odczytowe URI Plesk; command URI nie nadaje uprawnień")
    _no_secrets(payload)
    return {"schema": "subactor.twin-fact/v1", "twin_type": ROUTES[uri], "instance_id": instance_id,
            "uri": uri, "observed_at": observed_at or utcnow().isoformat(), "freshness_ms": 0,
            "snapshot_hash": payload_hash(payload), "feature_flags": {}, "payload": payload,
            "redacted": []}


def validate_fact(fact: dict, *, instance_id: str, max_age_seconds: int = 300) -> dict:
    if fact.get("schema") != "subactor.twin-fact/v1" or fact.get("instance_id") != instance_id:
        raise AuthorizationError("Nieprawidłowy schemat lub tożsamość instancji twin")
    uri = fact.get("uri")
    if uri not in ROUTES or fact.get("twin_type") != ROUTES[uri]:
        raise AuthorizationError("Nieznana trasa/type twin; nie dodano uprawnień")
    _no_secrets(fact.get("payload"))
    if payload_hash(fact.get("payload")) != fact.get("snapshot_hash"):
        raise RuleError("Niezgodność skrótu danych digital twin")
    try:
        observed = datetime.fromisoformat(fact["observed_at"].replace("Z", "+00:00"))
        age = (utcnow() - observed).total_seconds()
    except (KeyError, ValueError, TypeError) as exc:
        raise RuleError("Nieprawidłowy czas obserwacji twin") from exc
    if not -60 <= age <= max_age_seconds:
        raise RuleError("Obserwacja twin jest przeterminowana lub z przyszłości")
    return {"valid": True, "authority_change": "none", "route": uri,
            "signature_verified": False, "observation_only": True}


def snapshot_fact(snapshot: Snapshot, instance_id: str) -> dict:
    # Missing docroot stays null; never infer an execution target from a hostname.
    root = snapshot.plesk.get("document_root") or snapshot.observations.get("document_root")
    return build_fact("plesk://host/site/query/docroot", instance_id,
                      {"domain": snapshot.domain, "docroot": str(root) if root is not None else None,
                       "www_root": None, "source": "fixplesk.snapshot"},
                      observed_at=snapshot.collected_at.isoformat())
