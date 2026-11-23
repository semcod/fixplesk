"""URTLog (uritime.urtlog.record/v2 & access-audit/v1) bridge for fixplesk hygiene."""
from __future__ import annotations

import hashlib
import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..errors import ConfigurationError
from ..security import redact

URTLOG_RECORD_SCHEMA = "uritime.urtlog.record/v2"
URTLOG_ACCESS_AUDIT_SCHEMA = "uritime.urtlog.access-audit/v1"


def format_urt(dt: datetime | None = None) -> str:
    now = dt or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    else:
        now = now.astimezone(timezone.utc)
    return "t/" + now.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def sha256_json(data: Any) -> str:
    raw = json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


class UrtLogBridge:
    """Emits uritime.urtlog.record/v2 NDJSON and optionally writes to urtlog SQLite store."""

    def __init__(
        self,
        *,
        ndjson_path: Path | None = None,
        sqlite_path: Path | None = None,
        actor: str = "fixplesk",
        source: str = "fixplesk",
        repository: str = "semcod/fixplesk",
        run_id: str | None = None,
    ) -> None:
        self.ndjson_path = ndjson_path
        self.sqlite_path = sqlite_path
        self.actor = actor
        self.source = source
        self.repository = repository
        self.run_id = run_id or f"fixplesk-{uuid.uuid4().hex[:12]}"
        self._seq = 0
        self.records: list[dict[str, Any]] = []
        self.audit_records: list[dict[str, Any]] = []
        self._store: Any = None
        if sqlite_path is not None:
            self._store = self._open_urtlog_store(sqlite_path)

    @staticmethod
    def _open_urtlog_store(sqlite_path: Path) -> Any:
        try:
            from urtlog.store import UrtLogStore
        except ImportError as exc:
            raise ConfigurationError(
                "Pakiet urtlog nie jest zainstalowany; użyj --urtlog-out dla strumienia NDJSON "
                "lub zainstaluj pakiet urtlog (pip install fixplesk[urtlog])."
            ) from exc
        sqlite_path.parent.mkdir(parents=True, exist_ok=True)
        return UrtLogStore(sqlite_path)

    def _append_ndjson(self, entry: dict[str, Any]) -> None:
        if self.ndjson_path is None:
            return
        self.ndjson_path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(redact(entry), ensure_ascii=False, separators=(",", ":")) + "\n"
        fd = os.open(str(self.ndjson_path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, line.encode("utf-8"))
        finally:
            os.close(fd)

    def emit_event(
        self,
        *,
        operation: str,
        status: str,
        summary: str,
        kind: str = "log",
        stage: str = "completed",
        sensitivity: str = "internal",
        inputs: list[dict[str, Any]] | None = None,
        outputs: list[dict[str, Any]] | None = None,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        urt_status = {"completed": "succeeded"}.get(status, status)
        if urt_status not in {"planned", "started", "succeeded", "failed", "unknown", "canceled"}:
            urt_status = "unknown"
        urt_kind = kind if kind in {"log", "intent"} else "log"
        urt_stage = {"analyzed": "completed", "planned": "commissioned"}.get(stage, stage)
        if urt_stage not in {"commissioned", "started", "in_flight", "completed", "failed"}:
            urt_stage = "completed"
        self._seq += 1
        now = datetime.now(timezone.utc)
        urt_str = format_urt(now)
        op_slug = operation.lstrip("/")
        uri = f"ops://fixplesk.local/hygiene/{op_slug}"
        event_id = f"{self.run_id}-{self._seq:04d}"
        safe_payload = redact(payload or {})
        out_refs = list(outputs or [])
        if not out_refs and safe_payload:
            out_refs.append({
                "urn": f"urn:uritime:fixplesk:{self.run_id}:{self._seq:04d}:payload",
                "role": "hygiene_result",
                "digest": sha256_json(safe_payload),
                "sensitivity": sensitivity,
            })
        record: dict[str, Any] = {
            "schema": URTLOG_RECORD_SCHEMA,
            "event_id": event_id,
            "kind": urt_kind,
            "source": self.source,
            "urt": urt_str,
            "uri": uri,
            "status": urt_status,
            "actor": self.actor,
            "sensitivity": sensitivity,
            "repository": self.repository,
            "run_id": self.run_id,
            "stage": urt_stage,
            "inputs": list(inputs or []),
            "outputs": out_refs,
            "summary": redact(summary),
            "payload": safe_payload,
        }
        self.records.append(record)
        self._append_ndjson(record)

        if self._store is not None:
            from urtlog.dsl import DataRef, OperationUri, UrtEventRecord, UrtTime

            ts_us = int(now.timestamp() * 1_000_000)
            in_models = tuple(
                DataRef(
                    urn=str(r["urn"]),
                    role=str(r.get("role", "input")),
                    digest=r.get("digest"),
                    sensitivity=str(r.get("sensitivity", sensitivity)),
                )
                for r in record["inputs"]
            )
            out_models = tuple(
                DataRef(
                    urn=str(r["urn"]),
                    role=str(r.get("role", "output")),
                    digest=r.get("digest"),
                    sensitivity=str(r.get("sensitivity", sensitivity)),
                )
                for r in record["outputs"]
            )
            self._store.append(
                UrtEventRecord(
                    event_id=event_id,
                    kind=urt_kind,
                    source=self.source,
                    urt=UrtTime(at_us=ts_us),
                    uri=OperationUri.parse(uri),
                    inputs=in_models,
                    outputs=out_models,
                    status=urt_status,
                    repository=self.repository,
                    actor=self.actor,
                    sensitivity=sensitivity,
                    owner_principal=self.actor,
                    run_id=self.run_id,
                    stage=urt_stage,
                    summary=record["summary"],
                )
            )
        return record

    def emit_access_audit(
        self,
        *,
        action: str,
        target_urn: str,
        outcome: str,
        reason: str = "",
    ) -> dict[str, Any]:
        """Non-recursive access audit record (uritime.urtlog.access-audit/v1)."""
        now = datetime.now(timezone.utc)
        entry = {
            "schema": URTLOG_ACCESS_AUDIT_SCHEMA,
            "audit_id": f"aud-{self.run_id}-{len(self.audit_records) + 1:04d}",
            "urt": format_urt(now),
            "actor": self.actor,
            "action": action,
            "target_urn": target_urn,
            "outcome": outcome,
            "reason": redact(reason),
            "source": self.source,
            "run_id": self.run_id,
        }
        self.audit_records.append(entry)
        self._append_ndjson(entry)
        if self._store is not None and hasattr(self._store, "record_audit"):
            from urtlog.security import AccessAuditEntry

            audit_action = "read" if "analyze" in action else "execute"
            self._store.record_audit(
                AccessAuditEntry(
                    audit_id=entry["audit_id"],
                    at_us=int(now.timestamp() * 1_000_000),
                    time_path=now.strftime("/%Y/%m/%d/%H/%M/%S"),
                    accessor=self.actor,
                    accessor_groups=("fixplesk",),
                    accessor_roles=("operator",),
                    target_kind="urn",
                    target_ref=target_urn,
                    target_path=f"/hygiene/{action}",
                    action=audit_action,
                    decision="ALLOW" if outcome == "allow" else "DENY",
                    matched_rule=f"fixplesk.hygiene.{action}",
                    reason=reason or outcome,
                    commissioned_by=self.actor,
                    run_id=self.run_id,
                )
            )
        return entry
