from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path

import pytest

from fixplesk.backup import verify_backup
from fixplesk.cli import main
from fixplesk.errors import AuthorizationError, ConfigurationError, ExecutionError, RuleError
from fixplesk.executor import Executor
from fixplesk.explain import explain_plan, render_explanation
from fixplesk.models import Plan, ReadCheck, Snapshot, Step, utcnow
from fixplesk.twin import build_fact, snapshot_fact, validate_fact


def test_backup_actual_hash_checked(config, backup_manifest):
    result = verify_backup(backup_manifest, config.targets[0])
    assert result["status"] == "passed" and result["restore_test"] == "operator_attestation_only"
    assert not result["application_consistency_verified"]


def test_backup_tamper_rejected(config, backup_manifest):
    data = json.loads(Path(backup_manifest).read_text())
    Path(data["artifact"]).write_bytes(b"corrupted backup file!!")
    with pytest.raises(ExecutionError):
        verify_backup(backup_manifest, config.targets[0])


def test_backup_other_tenant_rejected(config, backup_manifest):
    data = json.loads(Path(backup_manifest).read_text())
    data["tenant_id"] = "different"
    Path(backup_manifest).write_text(json.dumps(data))
    with pytest.raises(AuthorizationError):
        verify_backup(backup_manifest, config.targets[0])


def test_backup_expired_rejected(config, backup_manifest):
    data = json.loads(Path(backup_manifest).read_text())
    data["created_at"] = (utcnow() - timedelta(days=2)).isoformat()
    Path(backup_manifest).write_text(json.dumps(data))
    with pytest.raises(ExecutionError):
        verify_backup(backup_manifest, config.targets[0])


def test_backup_symlink_rejected(config, backup_manifest, tmp_path):
    link = tmp_path/"link.json"
    link.symlink_to(backup_manifest)
    with pytest.raises(ConfigurationError):
        verify_backup(str(link), config.targets[0])


def test_dry_run_static_checks_do_not_claim_live_state(config, plan, runner):
    explanation = explain_plan(config, plan, Executor(config, runner=runner))
    assert explanation["static_valid"] and not explanation["server_checks_performed"]
    assert all(v["scope"] == "static" for v in explanation["validations"])
    assert "Testy live: NIE WYKONANO" in render_explanation(explanation)
    assert not runner.calls and not config.state_dir.exists()


def test_unsupported_mutation_is_blocked_without_contract(config, plan, runner):
    plan.steps = [Step(call_tool="wp_cli.core_update")]
    explanation = explain_plan(config, plan, Executor(config, runner=runner))
    assert not explanation["static_valid"]
    with pytest.raises(AuthorizationError):
        Executor(config, runner=runner).run(plan, execute=True, approve=plan.digest)
    assert not runner.calls


def test_inventory_change_invalidates_approved_plan(config, plan, runner):
    plan.steps = [Step(call_tool="wp_cli.maintenance_activate")]
    approved = plan.digest
    config.targets[0].unix_user = "different-user"
    # Changed role/command/transport/target changes inventory fingerprint, even though
    # the plan JSON digest itself has not changed.
    assert plan.digest == approved
    explanation = explain_plan(config, plan, Executor(config, runner=runner))
    assert not explanation["static_valid"] and not runner.calls


def test_failure_policy_and_postconditions_in_approval_digest(plan):
    previous = plan.digest
    plan.failure_policy = "rollback_verified"
    assert plan.digest != previous
    previous = plan.digest
    plan.steps[0].postconditions = [ReadCheck(call_tool="checks.document_root")]
    assert plan.digest != previous


def test_unsafe_read_check_is_rejected_even_dry_run(config, plan, runner):
    plan.steps[0].postconditions = [ReadCheck(call_tool="wp_cli.plugin_update_all")]
    with pytest.raises(AuthorizationError):
        Executor(config, runner=runner).run(plan)
    assert not runner.calls


def test_uri_fact_query_integrity_and_no_authority():
    fact = build_fact("plesk://host/site/query/docroot", "panel-1", {"domain": "example.com", "docroot": "/var/www"})
    outcome = validate_fact(fact, instance_id="panel-1")
    assert outcome["valid"] and outcome["authority_change"] == "none"
    assert outcome["signature_verified"] is False
    fact["payload"]["docroot"] = "/etc"
    with pytest.raises(RuleError):
        validate_fact(fact, instance_id="panel-1")


def test_uri_fact_never_accepts_command_or_credentials():
    with pytest.raises(AuthorizationError):
        build_fact("plesk://host/site/command/publish", "panel-1", {})
    with pytest.raises(RuleError):
        build_fact("plesk://host/site/query/docroot", "panel-1", {"users": [{"password": "x"}]})


def test_uri_fact_instance_freshness_and_missing_root():
    snapshot = Snapshot(domain="example.com", tenant_id="a")
    fact = snapshot_fact(snapshot, "panel-1")
    assert fact["payload"]["docroot"] is None
    with pytest.raises(AuthorizationError):
        validate_fact(fact, instance_id="panel-2")
    fact["observed_at"] = (utcnow()-timedelta(hours=1)).isoformat()
    with pytest.raises(RuleError):
        validate_fact(fact, instance_id="panel-1")


def test_cli_llm_preview_no_config_no_network(tmp_path, capsys):
    path = tmp_path/"snapshot.json"
    path.write_text(Snapshot(domain="customer-private.example", tenant_id="private-tenant").model_dump_json())
    assert main(["llm-preview", "--snapshot", str(path)]) == 0
    data = json.loads(capsys.readouterr().out)
    assert not data["sent"] and "customer-private.example" not in json.dumps(data)


def test_python_package_renamed():
    import importlib.util
    import tomllib

    import fixplesk
    metadata = tomllib.loads((Path(__file__).resolve().parents[1] / "pyproject.toml").read_text())
    assert fixplesk.__version__ == metadata["project"]["version"]
    assert importlib.util.find_spec("pleskme") is None


def test_pyproject_has_no_direct_url_dependencies():
    import tomllib

    from packaging.requirements import Requirement

    metadata = tomllib.loads((Path(__file__).resolve().parents[1] / "pyproject.toml").read_text())
    project = metadata["project"]
    all_deps = list(project.get("dependencies", []))
    for extra_deps in project.get("optional-dependencies", {}).values():
        all_deps.extend(extra_deps)
    direct_urls = [dep for dep in all_deps if Requirement(dep).url]
    assert direct_urls == [], f"PyPI rejects direct URL dependencies: {direct_urls}"


def test_unresolved_server_scope_blocks_other_domains(tmp_path):
    from fixplesk.store import Store
    store = Store(tmp_path/'state')
    store.claim('a'*64, 'one', 'alpha.test', server_wide=True)
    store.finish('a'*64, 'needs_recovery')
    with pytest.raises(ExecutionError):
        store.claim('b'*64, 'two', 'beta.test')


def test_unresolved_clone_destination_is_quarantined(tmp_path):
    from fixplesk.store import Store
    store = Store(tmp_path/'state')
    store.claim('a'*64, 'one', 'alpha.test', domains=['alpha.test', 'beta.test'])
    store.finish('a'*64, 'needs_recovery')
    with pytest.raises(ExecutionError):
        store.claim('b'*64, 'two', 'beta.test')
    store.claim('c'*64, 'three', 'gamma.test')  # Unrelated, scoped operation remains possible.
    with pytest.raises(ExecutionError):
        store.claim('d'*64, 'admin', 'delta.test', server_wide=True)


def test_old_unknown_run_without_scope_is_conservatively_global(tmp_path):
    from fixplesk.store import Store
    store = Store(tmp_path/'state')
    with store.connect() as db:
        db.execute('INSERT INTO executions VALUES (?,?,?,?,?)', ('a'*64, 't', 'alpha.test', 'running', utcnow().isoformat()))
    with pytest.raises(ExecutionError):
        store.claim('b'*64, 'two', 'beta.test')


@pytest.mark.parametrize('error_type', ['TransportError', 'PrivacyError'])
def test_llm_outage_preserves_local_report(config, tmp_path, monkeypatch, error_type):
    from fixplesk import cli, errors
    source = tmp_path/'snapshot.json'
    source.write_text(Snapshot(domain='example.com', tenant_id='tenant-a', subscription_id='sub-a', wordpress={'debug_mode':True}).model_dump_json())
    output, plan_file = tmp_path/'report.json', tmp_path/'plan.json'
    monkeypatch.setattr(cli, 'load_config', lambda p: config)
    def fail(*a, **k):
        raise getattr(errors, error_type)('private-customer-secret-never-log')
    monkeypatch.setattr(cli.LLMEngine, 'analyze', fail)
    code = main(['diagnose', '--snapshot', str(source), '--llm', '--allow-remote', '--output', str(output), '--plan-out', str(plan_file)])
    assert code == 3
    data = json.loads(output.read_text())
    assert data['findings'] and data['llm']['status'] == 'unavailable'
    assert data['llm']['error_type'] == error_type
    assert 'private-customer-secret-never-log' not in output.read_text()
    assert plan_file.exists()


def test_other_inventory_target_change_invalidates_binding(config):
    from fixplesk.recovery import inventory_digest
    first = inventory_digest(config, config.targets[0])
    other = config.targets[0].model_copy(update={'domain': 'other.test'})
    config.targets.append(other)
    assert inventory_digest(config, config.targets[0]) != first


def test_sigkill_preserves_committed_intent_and_blocks_new_plan(tmp_path):
    import os
    import signal
    import subprocess
    import sys

    from fixplesk.store import Store
    directory = tmp_path/'state'
    code = '''import sys,time
from pathlib import Path
from fixplesk.store import Store
s=Store(Path(sys.argv[1]))
s.claim('a'*64,'tenant','alpha.test')
s.journal('a'*64,0,'started',{'tool':'wp_cli.plugin_activate','dispatched':True})
print('committed',flush=True)
time.sleep(20)
'''
    env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1]/'src'))
    proc = subprocess.Popen([sys.executable, '-u', '-c', code, str(directory)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
    try:
        import select
        ready, _, _ = select.select([proc.stdout], [], [], 10)
        assert ready and proc.stdout.readline().strip() == 'committed'
        proc.kill()
        proc.wait(timeout=5)
        assert proc.returncode == -signal.SIGKILL
        store = Store(directory)
        assert store.recovery_state('a'*64)['steps'][0]['state'] == 'started'
        with pytest.raises(ExecutionError):
            store.claim('b'*64, 'tenant', 'alpha.test')
    finally:
        if proc.poll() is None:
            proc.kill(); proc.wait(timeout=5)
        proc.stdout.close(); proc.stderr.close()


def test_cli_blocked_dryrun_has_nonzero_status_without_live_calls(config, tmp_path, monkeypatch):
    from fixplesk import cli
    plan = Plan(domain='example.com', tenant_id='tenant-a', subscription_id='sub-a', steps=[Step(call_tool='wp_cli.core_update')])
    file = tmp_path/'unsafe.json'
    file.write_text(plan.model_dump_json())
    monkeypatch.setattr(cli, 'load_config', lambda p: config)
    out = tmp_path/'dry-run.json'
    assert main(['apply','--plan',str(file),'--output',str(out)]) == 3
    result = json.loads(out.read_text())
    assert not result['explanation']['static_valid']
    assert not config.state_dir.exists()
