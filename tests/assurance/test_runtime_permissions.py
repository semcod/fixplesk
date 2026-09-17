import json
import os
from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from fixplesk.assurance.common import now
from fixplesk.assurance.observe import (
    HTTPCheck,
    ObservationPolicy,
    compare_observations,
    log_cursors,
    log_deltas,
    observe,
)
from fixplesk.assurance.permissions import (
    check_mode,
    execute,
    make_plan,
    reconcile,
)
from fixplesk.assurance.runtime import ScriptSpec, Session
from fixplesk.errors import ExecutionError
from fixplesk.store import Store


@pytest.fixture
def site(config):
    root = config.targets[0].document_root; root.mkdir()
    f = root / 'index.php'; f.write_text('<?php /* synthetic fixture */'); f.chmod(0o666)
    return root, f


def policy():
    return ObservationPolicy(http_checks=[HTTPCheck(path='/', expected_status=200, required_text='OK')])


def observation(*, passed=True, content='same', pid='1'):
    return {'kind':'observations','domain':'example.com','tenant':'tenant-a','observed_at':now(),
            'http':[{'path':'/','passed':passed,'status_code':200 if passed else 503,
                     'content_sha256':content,'body_truncated':False}],
            'services':[], 'checks_passed':passed, 'coverage':{'services':[], 'http_paths':['/']}}


class Observations:
    def __init__(self, values): self.values = list(values); self.calls = 0
    def __call__(self, *args, **kwargs):
        self.calls += 1
        value = self.values.pop(0)
        if isinstance(value, Exception): raise value
        if callable(value): return value()
        return value


def plan(config, *, rollback=False):
    return make_plan(config, 'example.com','index.php','0640',policy(),'Remove unnecessary public write permission',
                     allow_restore_previous_mode=rollback)


@pytest.mark.parametrize('operation', ['file.stat', 'file.sha256'])
def test_generated_script_executes_only_reviewed_bytes(config, site, tmp_path, operation):
    session = Session.create(config, config.targets[0], base=tmp_path)
    spec = ScriptSpec(operation=operation, origin='llm', path='index.php', purpose='Measure file only')
    rec = session.stage(spec)
    assert (session.path / rec['script']).stat().st_mode & 0o777 == 0o400
    assert (session.path / rec['rollback']).exists()
    before = site[1].read_bytes()
    preview = session.run(rec['id'], approved_digest=rec['sha256'])
    assert preview['status'] == 'dry_run'
    result = session.run(rec['id'], approved_digest=rec['sha256'], execute=True)
    assert result['status'] == 'completed'
    assert result['output']['size'] == len(before)
    assert site[1].read_bytes() == before
    assert Store(config.state_dir).verify_audit()['valid']


def test_tampered_script_and_wrong_approval(config, site, tmp_path):
    session = Session.create(config, config.targets[0], base=tmp_path)
    rec = session.stage(ScriptSpec(operation='file.stat', path='index.php', purpose='Read metadata'))
    with pytest.raises(ValueError): session.run(rec['id'], approved_digest='0'*64, execute=True)
    file = session.path / rec['script']; file.chmod(0o600); file.write_text('print("changed")')
    with pytest.raises(ValueError): session.run(rec['id'], approved_digest=rec['sha256'], execute=True)


@pytest.mark.parametrize('spec', [
    {'operation':'shell','path':'index.php','purpose':'arbitrary'},
    {'operation':'file.stat','path':'../etc/shadow','purpose':'arbitrary'},
    {'operation':'file.stat','path':'index.php','purpose':'x','code':'import os'},
    {'operation':'file.stat','path':'index.php','purpose':'x','network':True},
])
def test_dsl_no_arbitrary_source(spec):
    with pytest.raises(ValidationError): ScriptSpec.model_validate(spec)


def test_cross_tenant_session_refused(config, site, tmp_path):
    session = Session.create(config, config.targets[0], base=tmp_path)
    other = config.model_copy(deep=True); other.targets[0].tenant_id = 'other'
    with pytest.raises(ValueError): Session(session.path, other, other.targets[0])


def test_read_script_does_not_follow_symlink(config, site, tmp_path):
    outside = tmp_path / 'secret'; outside.write_text('DO-NOT-READ')
    (site[0] / 'link').symlink_to(outside)
    session = Session.create(config, config.targets[0], base=tmp_path)
    rec = session.stage(ScriptSpec(operation='file.sha256', path='link', purpose='Observe only'))
    result = session.run(rec['id'], approved_digest=rec['sha256'], execute=True)
    assert result['status'] == 'read_failed'
    assert 'DO-NOT-READ' not in json.dumps(result)


@pytest.mark.parametrize('old,new', [(0o640,0o644),(0o600,0o400),(0o666,0o666),(0o4666,0o640),(0o066,0o060)])
def test_unsafe_mode_transition(old, new):
    with pytest.raises(ValueError): check_mode(old,new)


def test_dry_run_no_store_network_or_mutation(config, site):
    p = plan(config)
    result = execute(config, p, approved_digest='', execute_changes=False,
                     observer=lambda *a,**k: pytest.fail('dry run must not probe'))
    assert result['status'] == 'dry_run'
    assert not config.state_dir.exists()
    assert site[1].stat().st_mode & 0o777 == 0o666


def test_permission_apply_success(config, site):
    p = plan(config); observers = Observations([observation(),observation()])
    out = execute(config,p,approved_digest=p.digest,execute_changes=True,allow_network=True,observer=observers)
    assert out['status'] == 'succeeded_within_observed_scope'
    assert site[1].stat().st_mode & 0o777 == 0o640
    state = Store(config.state_dir).recovery_state(p.digest)
    assert any(s['state']=='write_observed' for s in state['steps'])
    assert Store(config.state_dir).verify_audit()['valid']


def test_preflight_failure_does_not_change(config, site):
    p = plan(config)
    out = execute(config,p,approved_digest=p.digest,execute_changes=True,allow_network=True,
                  observer=Observations([observation(passed=False)]))
    assert out['status']=='preflight_failed'
    assert site[1].stat().st_mode & 0o777 == 0o666


def test_unknown_postcheck_requires_recovery_no_blind_rollback(config, site):
    p = plan(config)
    out = execute(config,p,approved_digest=p.digest,execute_changes=True,allow_network=True,
                  observer=Observations([observation(),TimeoutError()]))
    assert out['status']=='needs_recovery'
    assert site[1].stat().st_mode & 0o777 == 0o640
    with pytest.raises(ExecutionError):
        Store(config.state_dir).claim('new-different', 'tenant-a', 'example.com')


def test_default_does_not_restore_exposure(config, site):
    p = plan(config)
    out = execute(config,p,approved_digest=p.digest,execute_changes=True,allow_network=True,
                  observer=Observations([observation(),observation(passed=False)]))
    assert out['status']=='needs_recovery'
    assert site[1].stat().st_mode & 0o777 == 0o640


def test_explicit_rollback_and_validation(config, site):
    p = plan(config,rollback=True)
    out = execute(config,p,approved_digest=p.digest,execute_changes=True,allow_network=True,
                  observer=Observations([observation(),observation(passed=False),observation()]))
    assert out['status']=='rolled_back'
    assert site[1].stat().st_mode & 0o777 == 0o666
    assert out['rollback_comparison']['accepted']


def test_rollback_failure_quarantines_scope(config, site):
    p = plan(config,rollback=True)
    out = execute(config,p,approved_digest=p.digest,execute_changes=True,allow_network=True,
                  observer=Observations([observation(),observation(passed=False),observation(passed=False)]))
    assert out['status']=='rollback_failed'
    with pytest.raises(ExecutionError): Store(config.state_dir).claim('other','tenant-a','example.com')


def test_conflict_during_postcheck_blocks_rollback(config, site):
    p = plan(config,rollback=True)
    def conflict():
        site[1].write_text('Concurrent legitimate deployment')
        return observation(passed=False)
    out = execute(config,p,approved_digest=p.digest,execute_changes=True,allow_network=True,
                  observer=Observations([observation(),conflict]))
    assert out['status']=='needs_recovery'
    assert site[1].read_text()=='Concurrent legitimate deployment'
    assert site[1].stat().st_mode & 0o777 == 0o640


def test_exception_after_fchmod_never_marked_no_change(config, site, monkeypatch):
    p = plan(config); original = os.fchmod
    def change_then_fail(fd, mode):
        original(fd,mode)
        raise OSError('simulated failure after kernel changed mode')
    monkeypatch.setattr(os,'fchmod',change_then_fail)
    out = execute(config,p,approved_digest=p.digest,execute_changes=True,allow_network=True,
                  observer=Observations([observation()]))
    assert out['status']=='needs_recovery'
    assert site[1].stat().st_mode & 0o777 == 0o640
    assert Store(config.state_dir).recovery_state(p.digest)['run']['status']=='needs_recovery'


def test_plan_changed_before_apply_and_expired(config, site):
    p = plan(config); site[1].write_text('new contents')
    out = execute(config,p,approved_digest=p.digest,execute_changes=True,allow_network=True,
                  observer=Observations([observation()]))
    assert out['status']=='preflight_failed'
    assert site[1].stat().st_mode & 0o777 == 0o666
    p = plan(config)
    p.created_at = datetime.now(timezone.utc)-timedelta(hours=1)
    with pytest.raises(ValueError): execute(config,p,approved_digest=p.digest,execute_changes=True,allow_network=True)


def test_no_mutation_consent_or_network(config, site):
    p = plan(config)
    with pytest.raises(ValueError): execute(config,p,approved_digest=p.digest,execute_changes=True)
    config.targets[0].allow_mutations=False
    with pytest.raises(ValueError): execute(config,p,approved_digest=p.digest,execute_changes=True,allow_network=True)


def test_acl_blocks_planning(config, site, monkeypatch):
    monkeypatch.setattr(os,'listxattr',lambda fd: ['system.posix_acl_access'])
    with pytest.raises(ValueError): plan(config)


def test_shared_store_blocks_unresolved_old_executor(config, site):
    p = plan(config); store=Store(config.state_dir)
    store.claim('old-run', 'tenant-a','example.com')
    store.finish('old-run','needs_recovery')
    with pytest.raises(ExecutionError):
        execute(config,p,approved_digest=p.digest,execute_changes=True,allow_network=True,
                observer=Observations([observation(),observation()]))
    assert site[1].stat().st_mode & 0o777 == 0o666


def test_reconcile_does_not_write_target(config, site):
    p = plan(config)
    execute(config,p,approved_digest=p.digest,execute_changes=True,allow_network=True,
            observer=Observations([observation(),observation(passed=False)]))
    before = site[1].stat()
    out = reconcile(config,p.digest,acknowledge=True,allow_network=True,observer=Observations([observation()]))
    assert out['status']=='reconciled_applied'
    assert site[1].stat().st_ctime_ns==before.st_ctime_ns
    assert out['writes_to_target'] is False


def test_observation_drift_requires_explicit_policy():
    p = policy(); a=observation(); b=observation(content='changed')
    assert not compare_observations(a,b,p)['accepted']
    p.allow_content_drift=True
    assert compare_observations(a,b,p)['accepted']
    b['tenant']='other'
    with pytest.raises(ValueError): compare_observations(a,b,p)


@pytest.mark.parametrize('path', ['//other.com/','/../x','/x?token=secret','/x#y','/x%2fy','/x\\y'])
def test_probe_url_restrictions(path):
    with pytest.raises(ValidationError): HTTPCheck(path=path)


def test_http_probe_metadata_only_and_no_redirect(config, site):
    import httpx
    calls=[]
    def handler(req):
        calls.append(req)
        return httpx.Response(200,text='OK private-body-not-for-report')
    result=observe(config,config.targets[0],policy(),allow_network=True,
                   client=httpx.Client(transport=httpx.MockTransport(handler)))
    assert result['checks_passed']
    assert len(calls)==1 and calls[0].method=='GET'
    assert 'private-body-not-for-report' not in json.dumps(result)


def test_new_log_signatures_and_rotation(config, site):
    log=site[0].parent/'access.log'; log.write_text('old line\n')
    config.targets[0].log_files=[log]
    cursors=log_cursors(config.targets[0])
    with log.open('a') as f: f.write('PHP Fatal error contains-password-no-archive\n')
    delta=log_deltas(config.targets[0],cursors)
    assert delta[0]['signatures']=={'PHP Fatal error':1}
    assert 'contains-password-no-archive' not in json.dumps(delta)
    log.rename(log.with_suffix('.old'));log.write_text('new')
    assert log_deltas(config.targets[0],cursors)[0]['reason']=='rotation_or_truncation'


@pytest.mark.parametrize('kill_after_write', [False, True])
def test_real_sigkill_keeps_durable_scope_quarantine(config, site, kill_after_write):
    import signal
    if not hasattr(os, 'fork'): pytest.skip('POSIX fork required')
    p = plan(config)
    Store(config.state_dir)
    child = os.fork()
    if child == 0:
        original_journal = Store.journal
        original_chmod = os.fchmod
        if kill_after_write:
            def change_then_kill(fd, mode):
                original_chmod(fd, mode)
                os.kill(os.getpid(), signal.SIGKILL)
            os.fchmod = change_then_kill
        else:
            def journal_then_kill(self, dg, index, state, payload):
                original_journal(self, dg, index, state, payload)
                if state == 'write_intent': os.kill(os.getpid(), signal.SIGKILL)
            Store.journal = journal_then_kill
        execute(config,p,approved_digest=p.digest,execute_changes=True,allow_network=True,
                observer=Observations([observation(), observation()]))
        os._exit(90)
    _, status = os.waitpid(child, 0)
    assert os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGKILL
    assert site[1].stat().st_mode & 0o777 == (0o640 if kill_after_write else 0o666)
    state=Store(config.state_dir).recovery_state(p.digest)
    assert state['run']['status']=='running'
    assert any(s['state']=='write_intent' for s in state['steps'])
    with pytest.raises(ExecutionError): Store(config.state_dir).claim('next', 'tenant-a','example.com')


def test_changes_during_passing_probe_not_mislabeled_success(config, site):
    p = plan(config)
    def conflict():
        site[1].write_text('deployment during healthy-looking probe')
        return observation()
    out = execute(config,p,approved_digest=p.digest,execute_changes=True,allow_network=True,
                  observer=Observations([observation(),conflict]))
    assert out['status']=='needs_recovery'
