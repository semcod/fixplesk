"""Projection of saved native scanner JSON; never launches external tools.

Unknown/malformed essential structures fail closed. Unselected data (SQL, file
contents, environment variables, scanner descriptions) are not copied. Native
scan files must be retained privately if needed for match-detail review.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from typing import Any, Literal

from pydantic import AwareDatetime

from .models import Asset, Component, Contract, Coverage, Ref, SecurityBundle, Vulnerability


class ImportContext(Contract):
    case_ref: Ref
    host_ref: Ref
    tenant_ref: Ref
    asset_ref: Ref
    asset_kind: Literal["website", "host"]
    scanned_at: AwareDatetime
    feed_updated_at: AwareDatetime | None = None


def _obj(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"Oczekiwano obiektu: {label}")
    return value


def _list(value: Any, label: str) -> list[Any]:
    if not isinstance(value, list) or len(value) > 20000:
        raise ValueError(f"Oczekiwano ograniczonej listy: {label}")
    return value


def _text(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 512 or any(ord(c) < 32 for c in value):
        # Never repeat a potentially secret offending value.
        raise ValueError(f"Niepoprawne pole tekstowe: {label}")
    return value


def _id(prefix: str, value: Any) -> str:
    digest = hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()[:24]
    return f"{prefix}-{digest}"


def import_scanner(raw: Any, context: ImportContext, format: Literal["trivy", "grype"]) -> SecurityBundle:
    root = _obj(raw, "scan")
    rows = []
    os_release = None
    if format == "trivy":
        if type(root.get("SchemaVersion")) is not int or root["SchemaVersion"] != 2:
            raise ValueError("Obsługiwany jest wyłącznie Trivy SchemaVersion 2")
        meta = _obj(root.get("Metadata", {}), "Metadata")
        os_data = meta.get("OS")
        if os_data is not None:
            os_data = _obj(os_data, "Metadata.OS")
            if os_data.get("Family") and os_data.get("Name"):
                os_release = _text(os_data['Family'], 'OS.Family') + ':' + _text(os_data['Name'], 'OS.Name')
        for result in _list(root.get("Results"), "Results"):
            result = _obj(result, "Result")
            vulns = result.get("Vulnerabilities")
            if vulns is None:
                continue
            for value in _list(vulns, "Vulnerabilities"):
                v = _obj(value, "Vulnerability")
                src = _obj(v.get("DataSource") or {}, "DataSource")
                fixed = v.get("FixedVersion", "")
                if not isinstance(fixed, str):
                    raise ValueError("Niepoprawne FixedVersion")
                rows.append({"name": v.get("PkgName"), "version": v.get("InstalledVersion"),
                             "ecosystem": result.get("Type"), "context": result.get("Target"),
                             "identity": v.get("PkgIdentifier", {}).get("PURL") if isinstance(v.get("PkgIdentifier", {}), dict) else None,
                             "advisory": v.get("VulnerabilityID"), "severity": v.get("Severity", "unknown"),
                             "fixed": [x.strip() for x in fixed.split(",") if x.strip()], "vendor": src.get("ID")})
    elif format == "grype":
        descriptor = _obj(root.get("descriptor"), "descriptor")
        if descriptor.get("name") != "grype":
            raise ValueError("Brak identyfikacji natywnego raportu Grype")
        _text(descriptor.get("version"), "descriptor.version")
        distro = root.get("distro")
        if distro is not None:
            distro = _obj(distro, "distro")
            if distro.get("name") and distro.get("version"):
                os_release = _text(distro['name'], 'distro.name') + ':' + _text(distro['version'], 'distro.version')
        for match in _list(root.get("matches"), "matches"):
            match = _obj(match, "match")
            a = _obj(match.get("artifact"), "artifact")
            v = _obj(match.get("vulnerability"), "vulnerability")
            fix = _obj(v.get("fix") or {}, "fix")
            rows.append({"name": a.get("name"), "version": a.get("version"),
                         "ecosystem": a.get("type"), "context": a.get("id"), "identity": a.get("purl"),
                         "advisory": v.get("id"), "severity": v.get("severity", "unknown"),
                         "fixed": _list(fix.get("versions") or [], "fix.versions"), "vendor": v.get("namespace")})
    else:
        raise ValueError("Nieobsługiwany format skanera")
    if len(rows) > 20000:
        raise ValueError("Zbyt wiele wyników")
    components: dict[str, Component] = {}
    vulnerabilities: dict[str, Vulnerability] = {}
    for row in rows:
        name = _text(row["name"], "package name")
        version = _text(row["version"], "installed version")
        ecosystem = _text(row["ecosystem"], "ecosystem")
        advisory = _text(row["advisory"], "advisory id")
        vendor = None if row["vendor"] is None else _text(row["vendor"], "advisory namespace")
        # Hash the native target/PURL to keep distinct package instances separate,
        # without disclosing paths in the normalized projection.
        component_id = _id("component", [name, version, ecosystem, row["context"], row["identity"], vendor])
        components[component_id] = Component(id=component_id, asset_ref=context.asset_ref,
            name=name, version=version, ecosystem=ecosystem, vendor=vendor, os_release=os_release,
            observed_at=context.scanned_at, identity_verified=False)
        severity = _text(row["severity"], "severity").lower()
        if severity not in {"unknown", "low", "medium", "high", "critical"}:
            severity = "unknown"
        fixed_versions = [_text(x, "fixed version") for x in row["fixed"]]
        vid = _id("vuln", [component_id, advisory, vendor, fixed_versions])
        vulnerabilities[vid] = Vulnerability(id=vid, component_ref=component_id,
            advisory_id=advisory, assessed_version=version, assessment="affected", authority="scanner",
            source_ref=format, observed_at=context.scanned_at, feed_updated_at=context.feed_updated_at,
            fixed_versions=fixed_versions, severity=severity)
    return SecurityBundle(case_ref=context.case_ref, host_ref=context.host_ref, tenant_ref=context.tenant_ref,
        assets=[Asset(id=context.asset_ref, kind=context.asset_kind, host_ref=context.host_ref,
                      tenant_ref=context.tenant_ref, observed_at=context.scanned_at, identity_verified=False)],
        components=list(components.values()), vulnerabilities=list(vulnerabilities.values()),
        # Native reports do not prove all scopes/scanners were enabled or completed.
        coverage=[Coverage(area="vulnerability", status="partial", observed_at=context.scanned_at)])


def summarize_postqueue(text: str) -> dict[str, Any]:
    """Aggregate one saved `postqueue -j` snapshot; never infer spam or auth user.

    Queue IDs can be reused; this function deduplicates only within ONE input
    snapshot. Do not use it to join separate hosts or periods. Input is NDJSON.
    """
    if len(text.encode()) > 12_000_000:
        raise ValueError("Kolejka przekracza limit 12 MB")
    queues: Counter[str] = Counter()
    seen: dict[str, tuple[Any, ...]] = {}
    recipients = 0
    duplicates = 0
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        if number > 20000:
            raise ValueError("Zbyt wiele linii kolejki")
        row = _obj(json.loads(line), "queue row")
        qid = row.get("queue_id")
        if not isinstance(qid, str) or not re.fullmatch(r"[A-Za-z0-9]{1,100}", qid):
            raise ValueError("Niepoprawny queue_id")
        queue = row.get("queue_name")
        if queue not in {"active", "deferred", "hold", "incoming", "maildrop", "corrupt", "bounce"}:
            raise ValueError("Nieobsługiwana nazwa kolejki")
        arrival = row.get("arrival_time")
        size = row.get("message_size")
        if type(arrival) is not int or arrival < 0 or type(size) is not int or size < 0:
            raise ValueError("Niepoprawne metadane kolejki")
        rcpts = _list(row.get("recipients"), "recipients")
        # Validate shape but never output addresses or delivery error text.
        for r in rcpts:
            _obj(r, "recipient")
            _text(r.get("address"), "recipient address")
        # Include canonical private row digest in deduplication, but never emit it.
        signature = (queue, arrival, size, _id("row", row))
        if qid in seen:
            if seen[qid] != signature:
                raise ValueError("Sprzeczne dane tego samego queue_id; powtórz ograniczony odczyt")
            duplicates += 1
            continue
        seen[qid] = signature
        queues[queue] += 1
        recipients += len(rcpts)
    return {"kind": "postqueue_snapshot_summary", "messages": len(seen), "recipients": recipients,
            "queues": dict(sorted(queues.items())), "duplicate_rows": duplicates,
            "spam_proven": False, "sender_identity_proven": False, "delivery_proven": False,
            "notice": "Jedna zapisana migawka; nie obejmuje historii ani dróg omijających ten MTA. Nie zapisano adresów lub treści wiadomości."}
