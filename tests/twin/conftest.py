from __future__ import annotations

import hashlib
import json
import os
import threading
from pathlib import Path

import pytest

from fixplesk.config import Config, Principal, SSHConfig, Target
from fixplesk.models import Plan, ReadCheck, Step, utcnow
from fixplesk.recovery import inventory_digest
from fixplesk.tools import BoundArgs, ToolSpec, default_registry
from lab.client import TwinRunner, request
from lab.twin_server import make_server


@pytest.fixture(scope="session")
def twin_url():
    external = os.environ.get("FIXPLESK_TWIN_URL")
    if external:
        yield external
        return
    server, twin = make_server()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)


@pytest.fixture
def twin(twin_url, tmp_path):
    request(twin_url, "/reset", {})
    config = Config(principal=Principal(id="operator", role="admin", tenant_id="ops"),
                    ssh=SSHConfig(host="synthetic.invalid", user="alice"), state_dir=tmp_path/"state",
                    targets=[Target(domain=f"{name}.test", tenant_id=f"tenant-{name}", subscription_id=f"sub-{name}",
                                    document_root=Path(f"/var/www/vhosts/{name}.test/httpdocs"), unix_user=owner,
                                    instance_id=i, allow_mutations=True,
                                    php_fpm_socket=Path(f"/var/www/vhosts/{name}.test/php.sock"),
                                    php_fpm_service="plesk-php83-fpm.service")
                             for i, (name, owner) in enumerate((("alpha", "alice"), ("beta", "bob")), 1)])
    registry = default_registry()
    registry.register(ToolSpec("lab.http_healthy", "Synthetic HEAD health contract", BoundArgs,
                             lambda c, t, a: ["/usr/local/bin/lab-http", "lab-http", t.domain]))
    artifact = tmp_path/"backup.json"
    data = json.dumps(request(twin_url, "/state")).encode()
    artifact.write_bytes(data); artifact.chmod(0o600)
    manifest = tmp_path/"backup-manifest.json"
    manifest.write_text(json.dumps({"schema_version": 1, "domain": "alpha.test", "tenant_id": "tenant-alpha",
        "created_at": utcnow().isoformat(), "restore_tested_at": utcnow().isoformat(), "artifact": str(artifact),
        "sha256": hashlib.sha256(data).hexdigest(), "size_bytes": len(data), "coverage": ["lab-state"],
        "restore_instructions": "LAB ONLY: reset the synthetic state from this fixture; not a production restore."}))
    manifest.chmod(0o600)
    runner = TwinRunner(twin_url)
    def plan(steps=None, policy="rollback_verified"):
        return Plan(domain="alpha.test", tenant_id="tenant-alpha", subscription_id="sub-alpha", origin="manual",
                    inventory_digest=inventory_digest(config, config.targets[0]), failure_policy=policy,
                    steps=steps or [Step(call_tool="wp_cli.plugin_deactivate", args={"plugin": "bad-plugin"},
                       rationale="Symulacja: bad-plugin daje HTTP 503; izoluję go, zachowując pozostałe wtyczki.",
                       postconditions=[ReadCheck(call_tool="lab.http_healthy")])])
    return {"url": twin_url, "config": config, "registry": registry, "runner": runner, "plan": plan,
            "backup": str(manifest), "state": lambda: request(twin_url, "/state"),
            "reset": lambda fault=None: request(twin_url, "/reset", {"fault": fault})}
