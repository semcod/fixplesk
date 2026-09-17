"""One-file POSIX permission tightening with durable intent and scoped validation.

No chown, recursive chmod, symlinks, ACL rewrites, arbitrary shell or automatic
restoration of insecure permissions without an explicit approval in the plan.
"""
from __future__ import annotations

import errno
import os
import re
import uuid
from pathlib import Path
from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StrictBool, field_validator

from fixplesk.config import Config, Target
from fixplesk.recovery import inventory_digest
from fixplesk.store import Store

from .common import anchored_file, digest, file_hash, fresh, identity, now, open_dir, relative
from .observe import (
    ObservationPolicy,
    compare_observations,
    log_cursors,
    log_deltas,
    observe,
    validate_scope,
)


class Preimage(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    device: int
    inode: int
    uid: int
    gid: int
    mode: int
    size: int
    mtime_ns: int
    ctime_ns: int
    nlink: int
    sha256: str = Field(pattern=r'^[a-f0-9]{64}$')


class PermissionPlan(BaseModel):
    model_config = ConfigDict(extra='forbid')
    schema_version: Literal[1] = 1
    kind: Literal['guard_permission_plan'] = 'guard_permission_plan'
    id: str
    created_at: AwareDatetime
    domain: str
    tenant_id: str
    inventory_digest: str
    path: str
    before: Preimage
    root_device: int
    root_inode: int
    new_mode: int = Field(ge=0, le=511)
    observation_policy: ObservationPolicy
    why: str = Field(min_length=8, max_length=512)
    allow_restore_previous_mode: StrictBool = False
    rollback_notice: Literal['Restoring old mode can reopen exposure; restoring file permissions does not restore application state.'] = 'Restoring old mode can reopen exposure; restoring file permissions does not restore application state.'

    @field_validator('path')
    @classmethod
    def relative_path(cls, value):
        return relative(value)

    @property
    def digest(self) -> str:
        return digest(self.model_dump(mode='json'))


def check_mode(old: int, new: int) -> None:
    if old & ~0o777 or new & ~old or new == old or (new & 0o700) != (old & 0o700):
        raise ValueError('Dozwolone tylko usunięcie praw grupy/other z jednego pliku, bez zmiany owner i bitów specjalnych')
    if not new & 0o400:
        raise ValueError('Właściciel musi zachować odczyt')


def reject_acl(fd: int) -> None:
    try:
        names = os.listxattr(fd)
    except OSError as exc:
        if exc.errno not in (errno.ENOTSUP, errno.EOPNOTSUPP):
            raise ValueError('Nie można sprawdzić ACL; odmowa') from None
        names = []
    if any(name in ('system.posix_acl_access', 'system.posix_acl_default') for name in names):
        raise ValueError('Plik ma ACL. Zwykły chmod mógłby zmienić maskę ACL; wymagana inna procedura')


def checked_target(config: Config, domain: str) -> Target:
    target = config.target(domain)
    if config.ssh or target.document_root is None:
        raise ValueError('Guard wymaga lokalnego jawnego document_root, bez konfiguracji SSH')
    return target


def make_plan(config: Config, domain: str, path: str, new_mode: str, policy: ObservationPolicy,
              why: str, *, allow_restore_previous_mode: bool = False) -> PermissionPlan:
    target = checked_target(config, domain)
    validate_scope(config, target, policy)
    if not re.fullmatch(r'0?[0-7]{3}', new_mode):
        raise ValueError('Tryb musi być jawną wartością ósemkową, np. 0640')
    mode = int(new_mode, 8)
    root = open_dir(target.document_root)
    try:
        root_identity = os.fstat(root)
    finally:
        os.close(root)
    with anchored_file(target.document_root, path) as fd:
        st = os.fstat(fd)
        reject_acl(fd)
        check_mode(st.st_mode & 0o7777, mode)
        before = identity(st)
        before['sha256'] = file_hash(fd)
        if st.st_dev != root_identity.st_dev:
            raise ValueError('Plik na innym systemie plików')
    return PermissionPlan(id=uuid.uuid4().hex, created_at=now(), domain=target.domain,
                          tenant_id=target.tenant_id, inventory_digest=inventory_digest(config, target),
                          path=path, before=before, root_device=root_identity.st_dev, root_inode=root_identity.st_ino,
                          new_mode=mode, observation_policy=policy, why=why,
                          allow_restore_previous_mode=allow_restore_previous_mode)


def dry_run(plan: PermissionPlan) -> dict:
    check_mode(plan.before.mode, plan.new_mode)
    return {'status': 'dry_run', 'digest': plan.digest, 'plan': plan.model_dump(mode='json'),
            'steps': [
                'Sprawdź uprawnienia operatora, aktualność planu, tożsamość inventory i blokady wspólnego Store.',
                'Wykonaj baseline HTTP/usług i zapisz pozycje logów. Błąd baseline zatrzymuje zmianę.',
                'Ponownie odczytaj inode, hash, właściciela, ACL i prawa. Zapisz zamiar w SQLite przed fchmod.',
                'Zmień prawa jednego przypiętego deskryptora. Sprawdź tę samą ścieżkę i tożsamość pliku.',
                'Powtórz zadeklarowane sondy, porównaj treść/status/procesy i policz nowe sygnatury w logach.',
                'Przy niepowodzeniu zatrzymaj się; rollback tylko przy zgodzie na stare prawa i braku konfliktu.',
            ], 'static_validated': ['schema', 'restrictive_mode_transition'],
            'not_validated': ['live_permissions', 'current_file', 'HTTP', 'service_states', 'application_semantics'],
            'scope': 'one regular local file; no ACL/symlink/chown/directory changes',
            'all_services_tested': False, 'writes_performed': False}


def _same_path(root: Path, path: str, fd: int) -> bool:
    try:
        with anchored_file(root, path) as current:
            a, b = os.fstat(fd), os.fstat(current)
            return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)
    except (OSError, ValueError):
        return False


def _validate_current(fd: int, before: Preimage, *, changed_mode: int | None = None) -> None:
    reject_acl(fd)
    current = identity(os.fstat(fd))
    expected = before.model_dump(exclude={'sha256'})
    if changed_mode is not None:
        expected['mode'] = changed_mode
        expected.pop('ctime_ns')
        current.pop('ctime_ns')
    if current != expected or file_hash(fd) != before.sha256:
        raise ValueError('Stan/treść pliku zmienione przez inny proces; nie nadpisuję konfliktu')


def execute(config: Config, plan: PermissionPlan, *, approved_digest: str, execute_changes: bool = False,
            allow_network: bool = False, observer=observe) -> dict:
    if not execute_changes:
        return dry_run(plan)
    target = checked_target(config, plan.domain)
    if (not target.allow_mutations or target.tenant_id != plan.tenant_id or
            plan.inventory_digest != inventory_digest(config, target)):
        raise ValueError('Brak pozwolenia na zapis lub zmienione inventory')
    if approved_digest != plan.digest:
        raise ValueError('Akceptacja nie pasuje do skrótu planu')
    if not fresh(plan.created_at.isoformat(), 900):
        raise ValueError('Plan przekroczył 15 minut ważności lub ma czas z przyszłości')
    if not allow_network:
        raise ValueError('Wykonanie wymaga jawnych sond sieciowych przed i po zmianie')
    check_mode(plan.before.mode, plan.new_mode)
    validate_scope(config, target, plan.observation_policy)
    store = Store(config.state_dir)
    outcome = {'kind': 'guard_permission_execution', 'digest': plan.digest, 'domain': target.domain,
               'tenant': target.tenant_id, 'status': 'started', 'started_at': now()}
    with store.locks([target.domain]):
        store.claim(plan.digest, target.tenant_id, target.domain)
        store.save_context(plan, plan.inventory_digest)
        write_started = False
        try:
            root = open_dir(target.document_root)
            try:
                st_root = os.fstat(root)
                if (st_root.st_dev, st_root.st_ino) != (plan.root_device, plan.root_inode):
                    raise ValueError('Katalog docelowy zastąpiono')
            finally:
                os.close(root)
            cursors = log_cursors(target) if plan.observation_policy.collect_log_deltas else []
            baseline = observer(config, target, plan.observation_policy, allow_network=True)
            outcome['before'] = baseline
            store.journal(plan.digest, 0, 'baseline', {'plan': plan.model_dump(mode='json'), 'observation': baseline, 'log_cursors': cursors})
            if not baseline['checks_passed']:
                outcome['status'] = 'preflight_failed'
                store.finish(plan.digest, 'preflight_failed')
                store.audit(target.tenant_id, 'guard.permission_preflight_failed', outcome)
                return outcome
            with anchored_file(target.document_root, plan.path) as fd:
                _validate_current(fd, plan.before)
                if not _same_path(target.document_root, plan.path, fd):
                    raise ValueError('Ścieżka przestała wskazywać sprawdzony plik')
                write_started = True
                store.journal(plan.digest, 1, 'write_intent', {'operation': 'fchmod', 'path': plan.path,
                              'before': plan.before.model_dump(), 'new_mode': plan.new_mode})
                # From this point, a missing outcome is unresolved, not safe to retry.
                phase = 'write'
                try:
                    os.fchmod(fd, plan.new_mode)
                    os.fsync(fd)
                    _validate_current(fd, plan.before, changed_mode=plan.new_mode)
                    if not _same_path(target.document_root, plan.path, fd):
                        raise ValueError('Ścieżka zmieniona po zapisie')
                    store.journal(plan.digest, 1, 'write_observed', {'identity': identity(os.fstat(fd)), 'sha256': plan.before.sha256})
                    after = observer(config, target, plan.observation_policy, allow_network=True)
                    outcome['after'] = after
                    compared = compare_observations(baseline, after, plan.observation_policy)
                    outcome['comparison'] = compared
                    outcome['logs'] = log_deltas(target, cursors) if cursors else []
                    if any(x.get('status') != 'observed' or x.get('signatures') for x in outcome['logs']):
                        compared['accepted'] = False
                        compared['changes'].append({'kind': 'log_gap_or_new_error_signatures', 'causation_proven': False})
                    store.journal(plan.digest, 2, 'postconditions', {'observation': after, 'comparison': compared, 'logs': outcome['logs']})
                    _validate_current(fd, plan.before, changed_mode=plan.new_mode)
                    if not _same_path(target.document_root, plan.path, fd):
                        raise ValueError('Ścieżka zmieniona podczas kontroli po operacji')
                    if compared['accepted']:
                        outcome['status'] = 'succeeded_within_observed_scope'
                    elif not plan.allow_restore_previous_mode:
                        outcome['status'] = 'needs_recovery'
                        outcome['reason'] = 'Niepowodzenie kontroli. Stare prawa mogą przywrócić ekspozycję; rollback nie był zatwierdzony.'
                    else:
                        _validate_current(fd, plan.before, changed_mode=plan.new_mode)
                        if not _same_path(target.document_root, plan.path, fd):
                            raise ValueError('Konflikt ścieżki przed rollbackiem')
                        phase = 'rollback'
                        store.journal(plan.digest, 3, 'rollback_intent', {'mode': plan.before.mode, 'risk_acknowledged': True})
                        os.fchmod(fd, plan.before.mode)
                        os.fsync(fd)
                        _validate_current(fd, plan.before, changed_mode=plan.before.mode)
                        restored = observer(config, target, plan.observation_policy, allow_network=True)
                        _validate_current(fd, plan.before, changed_mode=plan.before.mode)
                        if not _same_path(target.document_root, plan.path, fd):
                            raise ValueError('Ścieżka zmieniona podczas rollbacku')
                        outcome['rollback_observation'] = restored
                        outcome['rollback_comparison'] = compare_observations(baseline, restored, plan.observation_policy)
                        outcome['status'] = 'rolled_back' if outcome['rollback_comparison']['accepted'] else 'rollback_failed'
                        store.journal(plan.digest, 3, outcome['status'], {'mode': plan.before.mode, 'observation': restored})
                except (Exception, KeyboardInterrupt) as exc:
                    outcome['status'] = 'rollback_failed' if phase == 'rollback' else 'needs_recovery'
                    outcome['error_type'] = type(exc).__name__
                    outcome['reason'] = 'Przerwanie/konflikt po zamiarze zapisu; nie ponawiam i nie cofam w ciemno.'
                store.finish(plan.digest, outcome['status'])
        except (Exception, KeyboardInterrupt) as exc:
            outcome['status'] = 'needs_recovery' if write_started else 'preflight_failed'
            outcome['error_type'] = type(exc).__name__
            store.finish(plan.digest, outcome['status'])
        outcome['finished_at'] = now()
        store.audit(target.tenant_id, 'guard.permission_finished', outcome)
    return outcome


def reconcile(config: Config, digest_value: str, *, acknowledge: bool = False,
              allow_network: bool = False, observer=observe) -> dict:
    """Read-only reconciliation of this synchronous local primitive; never resume a write."""
    if not re.fullmatch(r'[a-f0-9]{64}', digest_value):
        raise ValueError('Nieprawidłowy digest')
    store = Store(config.state_dir)
    state = store.recovery_state(digest_value)
    if not state.get('context'):
        raise ValueError('Brak kontekstu')
    plan = PermissionPlan.model_validate_json(state['context']['plan'])
    target = checked_target(config, plan.domain)
    if target.tenant_id != plan.tenant_id or plan.inventory_digest != inventory_digest(config, target):
        raise ValueError('Niezgodne inventory; wymagana osobna procedura ręczna')
    with store.locks([target.domain]):
        current_state = store.recovery_state(digest_value)['run']['status']
        if current_state not in ('running', 'needs_recovery', 'interrupted', 'rollback_failed'):
            raise ValueError('Operacja nie wymaga rozliczenia')
        with anchored_file(target.document_root, plan.path) as fd:
            mode = os.fstat(fd).st_mode & 0o7777
            if mode not in (plan.new_mode, plan.before.mode):
                raise ValueError('Prawa nie odpowiadają żadnemu zatwierdzonemu stanowi')
            _validate_current(fd, plan.before, changed_mode=mode)
        root_fd = open_dir(target.document_root)
        try:
            root_st = os.fstat(root_fd)
            if (root_st.st_dev, root_st.st_ino) != (plan.root_device, plan.root_inode):
                raise ValueError('Zmieniony katalog główny wymaga ręcznej procedury')
        finally:
            os.close(root_fd)
        observations = observer(config, target, plan.observation_policy, allow_network=allow_network)
        with anchored_file(target.document_root, plan.path) as fd:
            _validate_current(fd, plan.before, changed_mode=mode)
        result = {'digest': plan.digest, 'observed_mode': oct(mode), 'observations': observations,
                  'can_reconcile': bool(observations['checks_passed']), 'writes_to_target': False,
                  'status': 'awaiting_operator_acknowledgment'}
        if acknowledge and observations['checks_passed']:
            result['status'] = 'reconciled_applied' if mode == plan.new_mode else 'reconciled_restored'
            store.audit(target.tenant_id, 'guard.permission_reconciled', result)
            store.finish(plan.digest, result['status'])
        return result
