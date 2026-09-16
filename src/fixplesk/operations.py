"""Operator-attested reconciliation, deliberately no blind resume or retry command."""
from __future__ import annotations

from .config import Config
from .errors import AuthorizationError, ExecutionError
from .models import Snapshot, utcnow
from .recovery import inventory_digest
from .security import canonical_hash
from .store import Store


def recovery_status(config: Config, digest: str, store: Store | None = None) -> dict:
    state = (store or Store(config.state_dir)).recovery_state(digest)
    target = config.target(state["run"]["domain"])
    if target.tenant_id != state["run"]["tenant"]:
        raise AuthorizationError("Uruchomienie należy do innego tenanta")
    return state


def reconcile(config: Config, digest: str, snapshot: Snapshot, *, approve: str,
              note: str, confirm_quiescent: bool) -> dict:
    if approve != digest or len(note.strip()) < 20 or not confirm_quiescent:
        raise AuthorizationError("Reconciliation wymaga pełnego digest, opisu kontroli i --confirm-quiescent")
    store = Store(config.state_dir)
    state = recovery_status(config, digest, store)
    target = config.target(state["run"]["domain"])
    if state["scope"].get("server_wide") and config.principal.role != "admin":
        raise AuthorizationError("Uzgodnienie operacji współdzielonej wymaga administratora")
    import json
    for domain in json.loads(state["scope"].get("domains", "[]")):
        config.target(domain)  # Include the clone destination in the operator's scope.
    if state["run"]["status"] not in {"running", "needs_recovery", "interrupted", "rollback_failed", "failed_or_unknown"}:
        raise ExecutionError("Uruchomienie nie wymaga ręcznego uzgodnienia")
    if (snapshot.domain, snapshot.tenant_id, snapshot.subscription_id) != (target.domain, target.tenant_id, target.subscription_id):
        raise AuthorizationError("Snapshot kontrolny nie odpowiada celowi")
    from datetime import datetime
    if not 0 <= (utcnow() - snapshot.collected_at).total_seconds() <= 300:
        raise ExecutionError("Wymagany snapshot z ostatnich 5 minut")
    if snapshot.collected_at <= datetime.fromisoformat(state["run"]["updated"]):
        raise ExecutionError("Snapshot musi być zebrany po przerwaniu operacji")
    if not snapshot.observations.get("successful_sources"):
        raise ExecutionError("Snapshot nie potwierdza żadnego udanego źródła odczytu")
    if state["context"] and state["context"]["inventory_digest"] != inventory_digest(config, target):
        raise AuthorizationError("Zmienił się zakres/transport inventory; wymagany przegląd operatora, nie automatyczny reset")
    # Global exclusive lock also excludes a cooperating cross-domain operation.
    with store.locks([target.domain], server_wide=True):
        fresh = store.recovery_state(digest)
        if fresh["run"]["status"] != state["run"]["status"] or fresh["run"]["updated"] != state["run"]["updated"]:
            raise ExecutionError("Stan uruchomienia zmienił się podczas przeglądu")
        store.audit(target.tenant_id, "plan.reconciled_by_operator", {
            "digest": digest, "principal": config.principal.id, "note": note,
            "evidence_sha256": canonical_hash(snapshot.model_dump(mode="json")),
            "remote_process_quiescence": "operator_attested", "application_health": "not_proven_by_reconciliation"})
        store.finish(digest, "reconciled")
    return {"status": "reconciled", "automatic_resume": False,
            "next_action": "Wymagana nowa diagnoza, nowy plan i jego nowe zatwierdzenie; stary digest nadal nie może być uruchomiony ponownie."}
