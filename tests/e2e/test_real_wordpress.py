"""Real PHP + WordPress + MariaDB tests. Run ONLY through the isolated Compose lab.

Skipped on a normal host; these do not claim Plesk panel integration coverage.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path

import pytest

from fixplesk.config import Config, Principal, Target
from fixplesk.errors import ExecutionError, TransportError
from fixplesk.executor import Executor
from fixplesk.models import Plan, ReadCheck, Step, utcnow
from fixplesk.recovery import inventory_digest
from fixplesk.tools import BoundArgs, ToolSpec, default_registry
from fixplesk.transport import LocalRunner

pytestmark = pytest.mark.skipif(os.environ.get("FIXPLESK_REAL_WORDPRESS") != "1", reason="Real WordPress Docker profile not running")


def wp(*args):
    return subprocess.run(["/usr/sbin/runuser", "--user", "www-data", "--", "/usr/local/bin/wp",
                           "--path=/var/www/html", "--skip-plugins", "--skip-themes", *args],
                          check=True, capture_output=True, timeout=40).stdout


@pytest.fixture
def real_site(tmp_path):
    wp("plugin", "deactivate", "fixplesk-breaker")
    config = Config(principal=Principal(id="lab-operator", role="admin", tenant_id="lab-admin"),
                    state_dir=tmp_path/"state", targets=[Target(domain="wordpress.test", tenant_id="tenant-lab",
                    subscription_id="sub-lab", unix_user="www-data", document_root=Path("/var/www/html"), allow_mutations=True)])
    registry = default_registry()
    registry.register(ToolSpec("lab.http_healthy", "Actual HTTP status of isolated WP fixture", BoundArgs,
        lambda c, t, a: ["/opt/fixplesk-venv/bin/python", "/app/lab/wordpress/http_probe.py"]))
    # A real DB export for this fixture, still NOT proof of a successful restore drill.
    backup = tmp_path/"wordpress.sql"
    backup.write_bytes(wp("db", "export", "-", "--quiet")); backup.chmod(0o600)
    manifest = tmp_path/"backup-manifest.json"
    manifest.write_text(json.dumps({"schema_version": 1, "domain": "wordpress.test", "tenant_id": "tenant-lab",
        "created_at": utcnow().isoformat(), "restore_tested_at": utcnow().isoformat(), "artifact": str(backup),
        "sha256": hashlib.sha256(backup.read_bytes()).hexdigest(), "size_bytes": backup.stat().st_size,
        "coverage": ["database"], "restore_instructions": "LAB: import this SQL using wp db import; then check fixture users and HTTP. Restore drill is operator-attested, not run by this test."}))
    manifest.chmod(0o600)
    yield config, registry, str(manifest)
    wp("plugin", "deactivate", "fixplesk-breaker")


def make_plan(config, tool):
    return Plan(domain="wordpress.test", tenant_id="tenant-lab", subscription_id="sub-lab", origin="manual",
                inventory_digest=inventory_digest(config, config.targets[0]), failure_policy="rollback_verified",
                steps=[Step(call_tool=tool, args={"plugin": "fixplesk-breaker"},
                            rationale="Controlled outage fixture: verify actual front-page HTTP after toggling the plugin.",
                            postconditions=[ReadCheck(call_tool="lab.http_healthy")])])


def test_actual_wordpress_user_roles(real_site):
    users = json.loads(wp("user", "list", "--fields=user_login,roles", "--format=json"))
    assert {"administrator", "editor", "subscriber"} <= {u["roles"] for u in users}


def test_actual_dryrun_does_not_toggle_plugin(real_site):
    config, registry, backup = real_site
    plan = make_plan(config, "wp_cli.plugin_activate")
    before = wp("plugin", "get", "fixplesk-breaker", "--field=status")
    report = Executor(config, registry).run(plan)
    assert report.dry_run and not config.state_dir.exists()
    assert wp("plugin", "get", "fixplesk-breaker", "--field=status") == before


def test_actual_plugin_fix_restores_http_200(real_site):
    config, registry, backup = real_site
    wp("plugin", "activate", "fixplesk-breaker")
    plan = make_plan(config, "wp_cli.plugin_deactivate")
    report = Executor(config, registry).run(plan, execute=True, approve=plan.digest, backup_ref=backup)
    assert report.status == "succeeded"
    assert wp("plugin", "get", "fixplesk-breaker", "--field=status").strip() == b"inactive"


def test_actual_http_failure_compensates_and_verifies(real_site):
    config, registry, backup = real_site
    plan = make_plan(config, "wp_cli.plugin_activate")
    report = Executor(config, registry).run(plan, execute=True, approve=plan.digest, backup_ref=backup)
    assert report.status == "compensated"
    assert wp("plugin", "get", "fixplesk-breaker", "--field=status").strip() == b"inactive"
    assert LocalRunner().run(["/opt/fixplesk-venv/bin/python", "/app/lab/wordpress/http_probe.py"]).returncode == 0


def test_actual_side_effect_then_lost_ack_does_not_repeat(real_site):
    config, registry, backup = real_site
    plan = make_plan(config, "wp_cli.plugin_activate")
    inner = LocalRunner()
    class LostAck:
        def run(self, argv):
            result = inner.run(argv)
            if "activate" in argv:
                raise TransportError("Synthetic loss after actual local side effect")
            return result
    report = Executor(config, registry, LostAck()).run(plan, execute=True, approve=plan.digest, backup_ref=backup)
    assert report.status == "needs_recovery"
    assert wp("plugin", "get", "fixplesk-breaker", "--field=status").strip() == b"active"
    next_plan = make_plan(config, "wp_cli.plugin_deactivate")
    with pytest.raises(ExecutionError):
        Executor(config, registry).run(next_plan, execute=True, approve=next_plan.digest, backup_ref=backup)
