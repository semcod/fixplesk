from __future__ import annotations

from datetime import timedelta

import pytest

from fixplesk.errors import AuthorizationError, CapabilityError, ExecutionError, RuleError, TransportError
from fixplesk.executor import Executor
from fixplesk.models import Plan, Step, utcnow
from fixplesk.store import Store
from fixplesk.tools import default_registry
from conftest import FakeRunner


def changed(plan, name, args=None):
    return plan.model_copy(update={"steps": [Step(call_tool=name, args=args or {}, postconditions=[{"call_tool": "checks.document_root"}], manual_recovery="Operator must restore the reviewed configuration backup and verify service health.")]}, deep=True)


def test_dry_run_zero_side_effects(config, plan, runner):
    result = Executor(config, runner=runner).run(plan)
    assert result.dry_run and result.status == "dry_run"
    assert result.actions[0].command[0] == "/usr/bin/test"
    assert not runner.calls and not config.state_dir.exists()


def test_approval_required_and_exact(config, plan, runner):
    executor = Executor(config, runner=runner)
    for approve in (None, "yes", plan.digest[:10], "0" * 64):
        with pytest.raises(AuthorizationError):
            executor.run(plan, execute=True, approve=approve)
    assert not runner.calls


def test_execute_and_replay_protection(config, plan, runner):
    result = Executor(config, runner=runner).run(plan, execute=True, approve=plan.digest)
    assert result.status == "succeeded" and len(runner.calls) == 1
    store = Store(config.state_dir)
    assert store.verify_audit()["valid"]
    with pytest.raises(ExecutionError):
        Executor(config, runner=runner).run(plan, execute=True, approve=plan.digest)
    assert len(runner.calls) == 1


def test_complete_preflight_before_first_command(config, plan, runner):
    plan.steps.append(Step(call_tool="shell.exec"))
    with pytest.raises(RuleError):
        Executor(config, runner=runner).run(plan, execute=True, approve=plan.digest)
    assert not runner.calls


def test_scope_binding(config, plan, runner):
    bad = plan.model_copy(update={"tenant_id": "another"})
    with pytest.raises(AuthorizationError):
        Executor(config, runner=runner).run(bad)
    for args in ({"domain": "evil.example"}, {"instance_id": 999}):
        bad = changed(plan, "checks.document_root", args)
        with pytest.raises(AuthorizationError):
            Executor(config, runner=runner).run(bad)


def test_expiration(config, plan, runner):
    for time in (utcnow() - timedelta(days=2), utcnow() + timedelta(days=2)):
        plan.created_at = time
        with pytest.raises(AuthorizationError):
            Executor(config, runner=runner).run(plan, execute=True, approve=plan.digest)
    assert not runner.calls


def test_mutation_backup_and_enable(config, plan, runner, backup_manifest):
    plan = changed(plan, "plesk.php_switch", {"handler_id": "plesk-php82-fpm"})
    config.targets[0].allow_mutations = False
    with pytest.raises(AuthorizationError):
        Executor(config, runner=runner).run(plan, execute=True, approve=plan.digest, backup_ref=backup_manifest, accept_manual_recovery=True)
    config.targets[0].allow_mutations = True
    with pytest.raises(AuthorizationError):
        Executor(config, runner=runner).run(plan, execute=True, approve=plan.digest)
    assert not runner.calls
    result = Executor(config, runner=runner).run(plan, execute=True, approve=plan.digest, backup_ref=backup_manifest, accept_manual_recovery=True)
    assert result.status == "succeeded"


def test_global_restart_gate(config, plan, runner):
    plan = changed(plan, "plesk.restart_php_fpm")
    with pytest.raises(AuthorizationError):
        Executor(config, runner=runner).run(plan, execute=True, approve=plan.digest)
    result = Executor(config, runner=runner).run(plan, execute=True, approve=plan.digest, allow_server_wide=True, accept_manual_recovery=True)
    assert result.status == "succeeded"
    assert runner.calls[0][-1] == "plesk-php82-fpm.service"


def test_user_cannot_restart(user_config, plan, runner):
    plan = changed(plan, "plesk.restart_nginx")
    with pytest.raises(AuthorizationError):
        Executor(user_config, runner=runner).run(plan)


def test_verify_cannot_select_arbitrary_file(config, plan, runner):
    plan.steps = [Step(verify={"check": "path_exists", "path": "/etc/shadow"})]
    with pytest.raises(AuthorizationError):
        Executor(config, runner=runner).run(plan)


def test_failed_step_stops_remaining(config, plan):
    plan.steps = [Step(call_tool="checks.document_root"), Step(call_tool="checks.php_fpm_socket")]
    runner = FakeRunner([(1, "", "fail")])
    report = Executor(config, runner=runner).run(plan, execute=True, approve=plan.digest)
    assert report.status == "failed"
    assert [r.status for r in report.actions] == ["failed", "skipped"]
    assert len(runner.calls) == 1


def test_llm_origin_extra_gate(config, plan, runner):
    plan.origin = "llm"
    with pytest.raises(AuthorizationError):
        Executor(config, runner=runner).run(plan, execute=True, approve=plan.digest)
    assert Executor(config, runner=runner).run(plan, execute=True, approve=plan.digest, approve_llm=True).status == "succeeded"


def test_shared_object_cache_refused(config, plan, runner):
    plan = changed(plan, "wp_cli.cache_flush")
    with pytest.raises(AuthorizationError):
        Executor(config, runner=runner).run(plan, execute=True, approve=plan.digest)
    assert not runner.calls


def test_multisite_preflight_failure(config, plan, backup_manifest):
    plan = changed(plan, "wp_cli.plugin_update", {"plugin": "hello"})
    runner = FakeRunner(["true"])
    with pytest.raises(AuthorizationError):
        Executor(config, runner=runner).run(plan, execute=True, approve=plan.digest, backup_ref=backup_manifest, accept_manual_recovery=True)
    assert len(runner.calls) == 1 and "update" not in runner.calls[0]


def test_wp_mutation_preflight_and_command(config, plan, backup_manifest):
    plan = changed(plan, "wp_cli.plugin_update", {"plugin": "hello"})
    runner = FakeRunner(["false", "https://example.com", "Updated", ""])
    report = Executor(config, runner=runner).run(plan, execute=True, approve=plan.digest, backup_ref=backup_manifest, accept_manual_recovery=True)
    assert report.status == "succeeded"
    assert "update" in runner.calls[-2]
    assert "--allow-root" not in runner.calls[-1]


def test_unavailable_not_faked(config, plan, runner):
    for name in ("wp_toolkit.repair_instance", "wp_toolkit.security_scan"):
        with pytest.raises(CapabilityError):
            Executor(config, runner=runner).run(changed(plan, name))
    assert not runner.calls


def test_search_replace_is_literal_and_native_dryrun(config):
    _, values, argv = default_registry().prepare(config, config.targets[0], "wp_cli.search_replace", {"old": "old", "new": "new; touch /tmp/evil"})
    assert "new; touch /tmp/evil" in argv
    assert "--dry-run" in argv and "--skip-columns=guid" in argv
    assert values.dry_run


def test_disallowed_php_and_clone_target(config):
    reg = default_registry()
    with pytest.raises(AuthorizationError):
        reg.prepare(config, config.targets[0], "plesk.php_switch", {"handler_id": "not-approved"})
    with pytest.raises(AuthorizationError):
        reg.prepare(config, config.targets[0], "wp_toolkit.clone", {"target_domain": "evil.example", "target_path": "stage"})
