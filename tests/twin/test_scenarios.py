from __future__ import annotations

import json
from dataclasses import replace

import pytest

from fixplesk.config import Principal
from fixplesk.errors import AuthorizationError, ExecutionError
from fixplesk.executor import Executor
from fixplesk.models import Plan, ReadCheck, Snapshot, Step, utcnow
from fixplesk.operations import reconcile
from fixplesk.recovery import inventory_digest
from fixplesk.store import Store
from lab.client import TwinRunner, request


def execute(twin, plan=None):
    plan = plan or twin["plan"]()
    result = Executor(twin["config"], twin["registry"], twin["runner"]).run(
        plan, execute=True, approve=plan.digest, backup_ref=twin["backup"])
    return plan, result


def test_dry_run_has_reasons_and_zero_calls(twin):
    plan = twin["plan"]()
    result = Executor(twin["config"], twin["registry"], twin["runner"]).run(plan)
    assert result.explanation["static_valid"]
    step = result.explanation["steps"][0]
    assert "bad-plugin" in step["why"] and step["rollback"]["preimage_captured"] is False
    assert not twin["runner"].calls and not twin["state"]()["calls"]
    assert not twin["config"].state_dir.exists()


def test_fixture_has_two_tenants_and_three_wp_roles(twin):
    state = twin["state"]()
    assert len(state["sites"]) == 2
    assert {u["role"] for u in state["sites"]["alpha.test"]["users"]} == {"administrator", "editor", "subscriber"}
    assert state["sites"]["alpha.test"]["unix_user"] != state["sites"]["beta.test"]["unix_user"]


def test_plugin_fix_and_live_postconditions(twin):
    before_beta = twin["state"]()["sites"]["beta.test"]
    plan, result = execute(twin)
    state = twin["state"]()
    assert result.status == "succeeded"
    assert state["sites"]["alpha.test"]["plugins"]["bad-plugin"]["status"] == "inactive"
    assert state["sites"]["beta.test"] == before_beta
    assert len(state["mutations"]) == 1
    assert any(v["check"] == "expected_state" and v["status"] == "passed" for v in result.validations)
    assert any(v["check"] == "lab.http_healthy" and v["status"] == "passed" for v in result.validations)
    assert Store(twin["config"].state_dir).verify_audit()["valid"]


def test_tenant_cross_scope_denied_without_request(twin):
    config = twin["config"]
    config.principal = Principal(id="alice", role="user", tenant_id="tenant-alpha", allowed_domains=["alpha.test"])
    plan = Plan(domain="beta.test", tenant_id="tenant-beta", subscription_id="sub-beta",
                steps=[Step(call_tool="wp_cli.plugin_list")])
    with pytest.raises(AuthorizationError):
        Executor(config, twin["registry"], twin["runner"]).run(plan)
    assert not twin["runner"].calls


def test_server_enforces_tenant_independently(twin):
    runner = TwinRunner(twin["url"], token="lab-tenant-alpha")
    result = runner.run(["/usr/local/bin/wp", "--path=/var/www/vhosts/beta.test/httpdocs", "user", "list"])
    assert result.returncode == 77 and not twin["state"]()["calls"]


def test_precondition_failure_performs_no_mutation(twin):
    plan = twin["plan"]()
    plan.steps[0].preconditions = [ReadCheck(call_tool="wp_cli.plugin_info", args={"plugin": "bad-plugin"}, json_contains={"version": "99.0"})]
    _, result = execute(twin, plan)
    assert result.status == "failed" and result.stop_reason == "precondition_failed"
    assert not twin["state"]()["mutations"]


def test_http_postcondition_failure_compensates(twin):
    twin["reset"]("http_failure")
    _, result = execute(twin)
    assert result.status == "compensated"
    assert twin["state"]()["sites"]["alpha.test"]["plugins"]["bad-plugin"]["status"] == "active"
    assert len(twin["state"]()["mutations"]) == 2
    assert result.rollback_actions[0]["verification"] == "preimage_matches"
    assert "nie pliki" in result.rollback_scope


def test_reverse_order_two_step_compensation(twin):
    steps = [Step(call_tool="wp_cli.maintenance_activate"),
             Step(call_tool="wp_cli.plugin_deactivate", args={"plugin": "bad-plugin"},
                  postconditions=[ReadCheck(call_tool="lab.http_healthy")])]
    _, result = execute(twin, twin["plan"](steps))
    assert result.status == "compensated"
    assert [r["index"] for r in result.rollback_actions] == [1, 0]
    state = twin["state"]()["sites"]["alpha.test"]
    assert not state["maintenance"] and state["plugins"]["bad-plugin"]["status"] == "active"


def test_known_failure_after_side_effect_is_reconciled(twin):
    twin["reset"]("write_failure_after")
    _, result = execute(twin)
    assert result.status == "compensated"
    assert len(twin["state"]()["mutations"]) == 2


def test_failure_before_effect_does_not_reactivate_unnecessarily(twin):
    twin["reset"]("write_failure_before")
    _, result = execute(twin)
    assert result.status == "compensated"
    assert not twin["state"]()["mutations"]
    assert result.rollback_actions[0]["changed"] is False


def test_disconnect_after_write_blocks_retry_and_new_plan(twin):
    twin["reset"]("disconnect_after_write")
    plan, result = execute(twin)
    assert result.status == "needs_recovery"
    assert len(twin["state"]()["mutations"]) == 1 and not result.rollback_actions
    store = Store(twin["config"].state_dir)
    assert store.recovery_state(plan.digest)["steps"][0]["state"] == "unknown"
    with pytest.raises(ExecutionError):
        execute(twin, twin["plan"]())
    assert len(twin["state"]()["mutations"]) == 1


def test_rollback_version_conflict_does_not_overwrite(twin):
    twin["reset"]("version_drift")
    _, result = execute(twin)
    assert result.status == "rollback_failed"
    state = twin["state"]()
    assert len(state["mutations"]) == 1
    assert state["sites"]["alpha.test"]["plugins"]["bad-plugin"]["version"] == "2.0.0"


def test_rollback_failure_stops_older_compensations(twin):
    twin["reset"]("rollback_failure")
    steps = [Step(call_tool="wp_cli.maintenance_activate"),
             Step(call_tool="wp_cli.plugin_deactivate", args={"plugin": "bad-plugin"},
                  postconditions=[ReadCheck(call_tool="lab.http_healthy")])]
    _, result = execute(twin, twin["plan"](steps))
    assert result.status == "rollback_failed" and len(result.rollback_actions) == 1
    assert twin["state"]()["sites"]["alpha.test"]["maintenance"] is True


def test_stop_policy_preserves_state_and_requires_operator(twin):
    twin["reset"]("http_failure")
    _, result = execute(twin, twin["plan"](policy="stop"))
    assert result.status == "needs_recovery" and not result.rollback_actions
    assert len(twin["state"]()["mutations"]) == 1


def test_replay_protection_after_success(twin):
    plan, result = execute(twin)
    assert result.status == "succeeded"
    with pytest.raises(ExecutionError):
        execute(twin, plan)
    assert len(twin["state"]()["mutations"]) == 1


def test_multisite_rejected_before_write(twin):
    twin["reset"]("multisite")
    with pytest.raises(AuthorizationError):
        execute(twin)
    assert not twin["state"]()["mutations"]


def test_wp_toolkit_identity_mismatch(twin):
    twin["reset"]("identity_mismatch")
    twin["config"].targets[0].wp_backend = "wp_toolkit"
    with pytest.raises(AuthorizationError):
        execute(twin)
    assert not twin["state"]()["mutations"]


def test_preflight_is_explicit_live_readonly(twin):
    result = Executor(twin["config"], twin["registry"], twin["runner"]).preflight(twin["plan"]())
    assert result["passed"] and result["mutations_dispatched"] == 0
    assert twin["state"]()["calls"] and not twin["state"]()["mutations"]
    assert not twin["config"].state_dir.exists()


def test_mutating_precondition_is_rejected(twin):
    plan = twin["plan"]()
    plan.steps[0].preconditions = [ReadCheck(call_tool="wp_cli.maintenance_activate")]
    with pytest.raises(AuthorizationError):
        execute(twin, plan)
    assert not twin["runner"].calls


def test_kill_switch_before_plan(twin):
    cfg = twin["config"]
    cfg.state_dir.mkdir(mode=0o700)
    (cfg.state_dir/"STOP").touch()
    with pytest.raises(AuthorizationError):
        execute(twin)
    assert not twin["runner"].calls


def test_keyboard_interrupt_after_dispatch_is_durable(twin):
    inner = twin["runner"]
    class Interrupted:
        def run(self, argv):
            result = inner.run(argv)
            if "deactivate" in argv:
                raise KeyboardInterrupt()
            return result
    twin["runner"] = Interrupted()
    plan, report = execute(twin)
    assert report.status == "interrupted"
    assert Store(twin["config"].state_dir).recovery_state(plan.digest)["steps"][0]["state"] == "unknown"
    assert len(twin["state"]()["mutations"]) == 1


def test_durable_started_run_simulates_sigkill_quarantine(twin):
    plan = twin["plan"]()
    store = Store(twin["config"].state_dir)
    store.claim(plan.digest, plan.tenant_id, plan.domain)
    store.save_context(plan, plan.inventory_digest)
    store.journal(plan.digest, 0, "started", {"tool": "wp_cli.plugin_deactivate", "dispatched": True})
    with pytest.raises(ExecutionError):
        execute(twin, twin["plan"]())
    assert not twin["state"]()["mutations"]


def test_operator_reconciliation_requires_fresh_scoped_evidence(twin):
    twin["reset"]("disconnect_after_write")
    plan, result = execute(twin)
    snapshot = Snapshot(domain=plan.domain, tenant_id=plan.tenant_id, subscription_id=plan.subscription_id,
                        observations={"successful_sources": ["synthetic-twin"]})
    with pytest.raises(AuthorizationError):
        reconcile(twin["config"], plan.digest, snapshot, approve=plan.digest, note="Checked synthetic state and stopped remote process", confirm_quiescent=False)
    outcome = reconcile(twin["config"], plan.digest, snapshot, approve=plan.digest,
                        note="Checked synthetic state and stopped remote process", confirm_quiescent=True)
    assert outcome["status"] == "reconciled" and not outcome["automatic_resume"]
    with pytest.raises(ExecutionError):
        execute(twin, plan)


def test_automatic_compensation_forbids_multisite_even_with_opt_in(twin):
    twin['reset']('multisite')
    twin['config'].targets[0].allow_multisite_changes = True
    plan = twin['plan']()
    with pytest.raises(AuthorizationError):
        execute(twin, plan)
    assert not twin['state']()['mutations']
