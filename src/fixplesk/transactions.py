"""Transactional config backups, hash capture, partial-failure stop, and verified rollback receipts (FIX-004)."""
from __future__ import annotations

import hashlib
import os
import shutil
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Literal

from pydantic import ConfigDict, Field, field_validator

from .errors import ExecutionError
from .models import Model, Snapshot, utcnow
from .security import private_dir, redact


def _file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(65_536):
            h.update(chunk)
    return h.hexdigest()


class FileSnapshot(Model):
    model_config = ConfigDict(extra="forbid")

    path: str
    existed: bool
    sha256: str | None = None
    mode: int | None = None
    backup_path: str | None = None


class RollbackReceipt(Model):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1] = 1
    transaction_id: str
    status: Literal["committed", "rolled_back", "rollback_failed"]
    created_at: datetime = Field(default_factory=utcnow)
    snapshots: list[FileSnapshot] = Field(default_factory=list)
    applied_steps: list[str] = Field(default_factory=list)
    restored_paths: list[str] = Field(default_factory=list)
    failed_step: str | None = None
    error_detail: str = ""
    verification: dict[str, bool] = Field(default_factory=dict)

    _aware = field_validator("created_at")(Snapshot.aware.__func__)


class ConfigTransaction:
    """Capture pre-image SHA-256 backups, stop on partial failure, and verify restore."""

    def __init__(self, backup_dir: Path, transaction_id: str = "tx-001") -> None:
        self.backup_dir = private_dir(backup_dir)
        self.transaction_id = transaction_id
        self.snapshots: list[FileSnapshot] = []
        self._seen_paths: set[str] = set()

    def snapshot_file(self, path: Path) -> FileSnapshot:
        resolved = str(path.resolve())
        if resolved in self._seen_paths:
            return next(s for s in self.snapshots if s.path == resolved)
        if path.is_symlink():
            raise ExecutionError("Konfiguracja nie może być dowiązaniem symbolicznym", error_code="FIXPLESK-EXEC-001")
        if path.exists():
            digest = _file_sha256(path)
            mode = path.stat().st_mode & 0o777
            b_name = f"{len(self.snapshots):03d}-{digest[:12]}.bak"
            b_path = self.backup_dir / b_name
            shutil.copy2(path, b_path)
            os.chmod(b_path, 0o600)
            snap = FileSnapshot(path=resolved, existed=True, sha256=digest, mode=mode, backup_path=str(b_path))
        else:
            snap = FileSnapshot(path=resolved, existed=False)
        self._seen_paths.add(resolved)
        self.snapshots.append(snap)
        return snap

    def rollback(self) -> tuple[list[str], dict[str, bool]]:
        restored: list[str] = []
        verification: dict[str, bool] = {}
        for snap in reversed(self.snapshots):
            target = Path(snap.path)
            if not snap.existed:
                if target.exists():
                    target.unlink()
                restored.append(snap.path)
                verification[snap.path] = not target.exists()
                continue
            assert snap.backup_path is not None
            b_path = Path(snap.backup_path)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(b_path, target)
            if snap.mode is not None:
                os.chmod(target, snap.mode)
            verified = target.exists() and _file_sha256(target) == snap.sha256
            restored.append(snap.path)
            verification[snap.path] = verified
        return restored, verification

    def apply_steps(self, steps: list[tuple[str, Path, Callable[[], Any]]]) -> RollbackReceipt:
        """Execute `(step_name, target_path, fn)` sequentially; stop & rollback on first failure."""
        applied: list[str] = []
        for step_name, target_path, fn in steps:
            self.snapshot_file(target_path)
            try:
                fn()
                applied.append(step_name)
            except Exception as exc:  # noqa: BLE001
                restored, verification = self.rollback()
                all_verified = all(verification.values()) if verification else True
                return RollbackReceipt(
                    transaction_id=self.transaction_id,
                    status="rolled_back" if all_verified else "rollback_failed",
                    snapshots=list(self.snapshots),
                    applied_steps=applied,
                    restored_paths=restored,
                    failed_step=step_name,
                    error_detail=redact(f"{type(exc).__name__}: {exc}")[:500],
                    verification=verification,
                )

        return RollbackReceipt(
            transaction_id=self.transaction_id,
            status="committed",
            snapshots=list(self.snapshots),
            applied_steps=applied,
            verification={s.path: (not Path(s.path).exists() if not s.existed else Path(s.path).exists()) for s in self.snapshots},
        )
