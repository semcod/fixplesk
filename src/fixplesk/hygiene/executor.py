"""Guarded, dry-run-by-default hygiene executor with URTLog audit trail."""
from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import PurePosixPath
from typing import Literal

import httpx
from pydantic import Field

from ..errors import AuthorizationError
from ..models import Model
from ..transport import Runner
from .analyzer import DiskStatus, HygieneAction, HygieneReport, _human, _parse_df_b1
from .urtlog_bridge import UrtLogBridge, sha256_json

ALLOWED_PREFIXES = ("/var/www/vhosts/", "/var/lib/psa/dumps/")


class ActionExecution(Model):
    action_id: str
    category: str
    risk: str
    status: Literal["planned", "completed", "skipped", "failed"]
    detail: str = ""
    command_preview: str = ""


class HygieneExecutionReport(Model):
    schema_version: int = 1
    executed_at: str
    host: str
    transport: Literal["local", "ssh"]
    dry_run: bool
    disk_before: DiskStatus
    disk_after: DiskStatus
    reclaimed_bytes: int = 0
    health_url: str | None = None
    health_status_code: int | None = None
    results: list[ActionExecution] = Field(default_factory=list)
    urtlog_run_id: str | None = None


def _assert_safe_target_path(path: str, protected: set[str]) -> None:
    if not path or "\x00" in path or "\n" in path:
        raise AuthorizationError("Nieprawidłowa ścieżka docelowa")
    p = PurePosixPath(path)
    if not p.is_absolute() or ".." in p.parts or len(p.parts) < 5:
        raise AuthorizationError(f"Odrzucono zbyt szeroką lub względną ścieżkę: {path}")
    if not any(path.startswith(prefix) for prefix in ALLOWED_PREFIXES):
        raise AuthorizationError(f"Ścieżka poza dozwolonym obszarem Plesk: {path}")
    for prot in protected:
        if not prot:
            continue
        if path == prot or prot.startswith(path.rstrip("/") + "/"):
            raise AuthorizationError(f"Ścieżka jest chroniona (aktywne wydanie lub storage): {path}")


def _assert_safe_dump_spec(spec: str) -> None:
    if not re.fullmatch(r"backup_info_[0-9A-Za-z_.-]+\.xml", spec):
        raise AuthorizationError(f"Nieprawidłowa specyfikacja kopii Pleska: {spec}")


def _run_action(runner: Runner, action: HygieneAction, protected: set[str]) -> tuple[bool, str]:
    if action.category in ("staging_cleanup", "old_release_cleanup"):
        for path in action.target_paths:
            _assert_safe_target_path(path, protected)
        res = runner.run(["/bin/rm", "-rf", "--", *action.target_paths])
        return (res.returncode == 0, res.stderr.strip() or f"Usunięto {len(action.target_paths)} katalogów")

    if action.category in ("old_db_backup_cleanup", "nested_archive_cleanup"):
        for path in action.target_paths:
            _assert_safe_target_path(path, protected)
        res = runner.run(["/bin/rm", "-f", "--", *action.target_paths])
        return (res.returncode == 0, res.stderr.strip() or f"Usunięto {len(action.target_paths)} plików")

    if action.category == "journal_vacuum":
        mb = max(32, min(4096, int(action.journal_max_mb)))
        res = runner.run(["/usr/bin/journalctl", f"--vacuum-size={mb}M"])
        return (res.returncode == 0, (res.stderr.strip() or res.stdout.strip())[:300])

    if action.category == "apt_clean":
        res = runner.run(["/usr/bin/apt-get", "clean"])
        return (res.returncode == 0, res.stderr.strip() or "Wyczyszczono cache APT")

    if action.category == "plesk_dump_delete":
        _assert_safe_dump_spec(action.dump_spec)
        res = runner.run([
            "/usr/local/psa/admin/bin/pmm-ras",
            "--delete-dump",
            f"--dump-specification={action.dump_spec}",
            "--session-path=/var/log/plesk/PMM",
        ])
        return (res.returncode == 0, (res.stderr.strip() or res.stdout.strip() or f"Usunięto kopię {action.dump_spec}")[:300])

    raise AuthorizationError(f"Nieobsługiwana kategoria akcji: {action.category}")


def execute_hygiene(
    runner: Runner,
    report: HygieneReport,
    *,
    apply: bool = False,
    action_ids: list[str] | None = None,
    approve_high_risk: bool = False,
    allow_sole_backup: bool = False,
    health_url: str | None = None,
    bridge: UrtLogBridge | None = None,
) -> HygieneExecutionReport:
    """Plan (dry-run) or execute guarded storage hygiene actions with URTLog audit records."""
    selected = set(action_ids) if action_ids else None
    protected = set(report.protected_paths)
    results: list[ActionExecution] = []

    df_before_out = runner.run(["/bin/df", "-B1", "/"]).stdout if apply else ""
    disk_before = _parse_df_b1(df_before_out) if df_before_out else report.disk

    for action in report.actions:
        if selected is not None and action.action_id not in selected:
            continue

        # Risk gates
        if action.risk != "low":
            if selected is None or not approve_high_risk:
                reason = "Wymaga jawnego --action-id oraz --approve-high-risk"
                results.append(ActionExecution(
                    action_id=action.action_id,
                    category=action.category,
                    risk=action.risk,
                    status="skipped",
                    detail=reason,
                    command_preview=action.command_preview,
                ))
                if bridge is not None:
                    bridge.emit_access_audit(
                        action=f"hygiene.{action.category}",
                        target_urn=f"urn:uritime:plesk:{report.host}:action:{action.action_id}",
                        outcome="deny",
                        reason=reason,
                    )
                continue
            if action.sole_backup and not allow_sole_backup:
                reason = "To jedyna lokalna kopia Pleska; wymaga dodatkowo --allow-sole-backup"
                results.append(ActionExecution(
                    action_id=action.action_id,
                    category=action.category,
                    risk=action.risk,
                    status="skipped",
                    detail=reason,
                    command_preview=action.command_preview,
                ))
                if bridge is not None:
                    bridge.emit_access_audit(
                        action=f"hygiene.{action.category}",
                        target_urn=f"urn:uritime:plesk:{report.host}:action:{action.action_id}",
                        outcome="deny",
                        reason=reason,
                    )
                continue

        if not apply:
            results.append(ActionExecution(
                action_id=action.action_id,
                category=action.category,
                risk=action.risk,
                status="planned",
                detail=f"Dry-run: szacowane zwolnienie {_human(action.reclaim_bytes)}",
                command_preview=action.command_preview,
            ))
            continue

        ok, detail = _run_action(runner, action, protected)
        status: Literal["completed", "failed"] = "completed" if ok else "failed"
        results.append(ActionExecution(
            action_id=action.action_id,
            category=action.category,
            risk=action.risk,
            status=status,
            detail=detail,
            command_preview=action.command_preview,
        ))
        if bridge is not None:
            bridge.emit_event(
                operation=f"apply/{action.category}",
                status=status,
                stage="completed" if ok else "failed",
                summary=f"{action.action_id} ({action.category}): {status} — {detail}",
                payload={
                    "host": report.host,
                    "action_id": action.action_id,
                    "category": action.category,
                    "risk": action.risk,
                    "target_paths": action.target_paths,
                    "dump_spec": action.dump_spec,
                    "detail": detail,
                },
            )
            bridge.emit_access_audit(
                action=f"hygiene.{action.category}",
                target_urn=f"urn:uritime:plesk:{report.host}:action:{action.action_id}",
                outcome="allow" if ok else "error",
                reason=detail,
            )

    disk_after = disk_before
    if apply:
        df_after_out = runner.run(["/bin/df", "-B1", "/"]).stdout
        if df_after_out:
            disk_after = _parse_df_b1(df_after_out)
    reclaimed = max(0, disk_after.avail_bytes - disk_before.avail_bytes)

    health_code: int | None = None
    if apply and health_url:
        try:
            resp = httpx.get(health_url, timeout=10.0, follow_redirects=False)
            health_code = resp.status_code
        except Exception:
            health_code = 0

    exec_report = HygieneExecutionReport(
        executed_at=datetime.now(timezone.utc).isoformat(),
        host=report.host,
        transport=report.transport,
        dry_run=not apply,
        disk_before=disk_before,
        disk_after=disk_after,
        reclaimed_bytes=reclaimed,
        health_url=health_url,
        health_status_code=health_code,
        results=results,
        urtlog_run_id=bridge.run_id if bridge is not None else None,
    )

    if bridge is not None:
        bridge.emit_event(
            operation="apply" if apply else "plan",
            status="completed" if all(r.status != "failed" for r in results) else "failed",
            stage="completed" if apply else "planned",
            summary=(
                f"Hygiene {'apply' if apply else 'dry-run'} on {report.host}: "
                f"{len(results)} actions, reclaimed {_human(reclaimed)}."
            ),
            payload={
                "host": report.host,
                "dry_run": not apply,
                "reclaimed_bytes": reclaimed,
                "health_url": health_url,
                "health_status_code": health_code,
                "execution_digest": sha256_json(exec_report.model_dump(mode="json")),
            },
        )
    return exec_report
