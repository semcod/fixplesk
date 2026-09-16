from __future__ import annotations

import json
import os
import pwd
from pathlib import Path

import pytest

from fixplesk.config import Config, Principal, Target
from fixplesk.models import Plan, Step
from fixplesk.recovery import inventory_digest
from fixplesk.transport import CommandResult


class FakeRunner:
    def __init__(self, outputs=None):
        self.calls = []
        self.outputs = list(outputs or [])

    def run(self, argv):
        self.calls.append(list(argv))
        result = self.outputs.pop(0) if self.outputs else (0, "", "")
        if isinstance(result, Exception):
            raise result
        if isinstance(result, dict):
            result = (0, json.dumps(result), "")
        if isinstance(result, str):
            result = (0, result, "")
        return CommandResult(tuple(argv), *result)


def _fixture_unix_user() -> str:
    euid = os.geteuid()
    try:
        current = pwd.getpwuid(euid)
    except KeyError:
        current = None
    if current is not None and current.pw_uid != 0:
        return current.pw_name
    for name in ("alice", "guard", "nobody"):
        try:
            entry = pwd.getpwnam(name)
        except KeyError:
            continue
        if entry.pw_uid != 0:
            return name
    return "nobody"


@pytest.fixture
def config(tmp_path):
    return Config(principal=Principal(id="operator", role="admin", tenant_id="admin"),
                  state_dir=tmp_path / "state",
                  targets=[Target(domain="example.com", tenant_id="tenant-a", subscription_id="sub-a",
                                  domain_id=1, plesk_client_id=5, document_root=tmp_path / "site",
                                  unix_user=_fixture_unix_user(), allowed_roots=[tmp_path],
                                  instance_id=7, php_version="8.2", php_handler="plesk-php82-fpm",
                                  php_fpm_socket=tmp_path / "php.sock", php_fpm_service="plesk-php82-fpm.service",
                                  allowed_php_handlers=["plesk-php82-fpm"],
                                  probe_url="https://example.com", allow_mutations=True)])


@pytest.fixture
def user_config(config):
    c = config.model_copy(deep=True)
    c.principal = Principal(id="a", role="user", tenant_id="tenant-a", allowed_domains=["example.com"], allowed_subscriptions=["sub-a"])
    return c


@pytest.fixture
def runner():
    return FakeRunner()


@pytest.fixture
def plan(config):
    target = config.targets[0]
    return Plan(domain=target.domain, tenant_id=target.tenant_id, subscription_id=target.subscription_id,
                inventory_digest=inventory_digest(config, target), steps=[Step(call_tool="checks.document_root")])

@pytest.fixture
def backup_manifest(config, tmp_path):
    import hashlib
    from fixplesk.models import utcnow
    artifact = tmp_path / "backup.bin"
    artifact.write_bytes(b"synthetic-fixture-backup")
    artifact.chmod(0o600)
    manifest = tmp_path / "backup-manifest.json"
    manifest.write_text(json.dumps({"schema_version": 1, "domain": "example.com", "tenant_id": "tenant-a",
        "created_at": utcnow().isoformat(), "restore_tested_at": utcnow().isoformat(),
        "artifact": str(artifact), "sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
        "size_bytes": artifact.stat().st_size, "coverage": ["lab-state"],
        "restore_instructions": "Synthetic test fixture only; restore the in-memory model from this artefact."}))
    manifest.chmod(0o600)
    return str(manifest)
