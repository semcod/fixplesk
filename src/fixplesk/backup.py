"""Verify local backup artefact bytes, scope and operator restore-test attestation.

This does not create backups, prove application consistency, or execute a restore.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
from datetime import datetime
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator

from .config import Target
from .errors import AuthorizationError, ExecutionError
from .models import Model, Snapshot, utcnow
from .security import check_private_file


class BackupManifest(Model):
    schema_version: Literal[1] = 1
    domain: str
    tenant_id: str
    created_at: datetime
    restore_tested_at: datetime
    artifact: Path
    sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    size_bytes: int = Field(gt=0, le=2_147_483_648)
    coverage: list[Literal["database", "files", "configuration", "lab-state"]] = Field(min_length=1)
    restore_instructions: str = Field(min_length=20, max_length=8000)
    _aware = field_validator("created_at", "restore_tested_at")(Snapshot.aware.__func__)


def verify_backup(path: str | Path, target: Target) -> dict:
    path = Path(path).expanduser()
    check_private_file(path)
    if path.stat().st_size > 32_000:
        raise ExecutionError("Manifest kopii jest zbyt duży")
    manifest = BackupManifest.model_validate_json(path.read_bytes())
    if (manifest.domain, manifest.tenant_id) != (target.domain, target.tenant_id):
        raise AuthorizationError("Kopia należy do innej domeny/tenant")
    age = (utcnow() - manifest.created_at).total_seconds()
    restore_age = (utcnow() - manifest.restore_tested_at).total_seconds()
    if not 0 <= age <= 86400 or not 0 <= restore_age <= 90 * 86400:
        raise ExecutionError("Wymagana kopia z ostatnich 24h i deklaracja testu odtworzenia z ostatnich 90 dni")
    artifact = manifest.artifact
    if not artifact.is_absolute():
        raise ExecutionError("Artefakt backupu wymaga ścieżki bezwzględnej")
    check_private_file(artifact)
    digest = hashlib.sha256()
    fd = os.open(artifact, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size != manifest.size_bytes:
            raise ExecutionError("Nieprawidłowy rozmiar/typ artefaktu kopii")
        total = 0
        while chunk := stream.read(1024 * 1024):
            total += len(chunk)
            if total > manifest.size_bytes:
                raise ExecutionError("Kopia zmieniła rozmiar podczas kontroli")
            digest.update(chunk)
        after = os.fstat(stream.fileno())
    if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
        raise ExecutionError("Kopia zmieniła się podczas kontroli")
    if digest.hexdigest() != manifest.sha256 or total != manifest.size_bytes:
        raise ExecutionError("Niezgodność SHA-256 kopii")
    return {"check": "backup_artifact", "status": "passed", "sha256": manifest.sha256,
            "size_bytes": total, "coverage": manifest.coverage,
            "restore_test": "operator_attestation_only", "restore_executed": False,
            "application_consistency_verified": False}
