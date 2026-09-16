"""Pure, non-executing repair-protocol model for planning and digital-twin tests.

Production execution still uses Executor + Store from 0.2; this model does not claim
crash persistence, exactly-once effects, or a second production orchestrator.
"""
from __future__ import annotations

from typing import Literal

from .local_analysis import dependency_order

State = Literal["draft", "validated", "approved", "writing", "verifying", "succeeded",
                "rolling_back", "compensated", "stopped", "needs_recovery", "rollback_failed"]

TRANSITIONS: dict[tuple[str, str], State] = {
    ("draft", "checks_pass"): "validated",
    ("draft", "checks_fail"): "stopped",
    ("validated", "approve"): "approved",
    ("validated", "drift"): "stopped",
    ("approved", "start_write"): "writing",
    ("approved", "drift"): "stopped",
    ("writing", "write_ack"): "verifying",
    ("writing", "known_no_effect_failure"): "stopped",
    ("writing", "timeout"): "needs_recovery",
    ("writing", "disconnect"): "needs_recovery",
    ("writing", "interrupt"): "needs_recovery",
    ("writing", "known_partial_failure"): "rolling_back",
    ("verifying", "health_ok"): "succeeded",
    ("verifying", "health_failed"): "rolling_back",
    ("verifying", "observation_unavailable"): "needs_recovery",
    ("verifying", "interrupt"): "needs_recovery",
    ("rolling_back", "preimage_restored"): "compensated",
    ("rolling_back", "conflict"): "rollback_failed",
    ("rolling_back", "known_failure"): "rollback_failed",
    ("rolling_back", "timeout"): "needs_recovery",
    ("rolling_back", "interrupt"): "needs_recovery",
}


def transition(state: State, event: str) -> State:
    try:
        return TRANSITIONS[(state, event)]
    except KeyError as exc:
        raise ValueError(f"Niedozwolone przejście protokołu: {state} → {event}. Nie wznawiaj w ciemno.") from exc


def simulate_protocol(events: list[str]) -> dict:
    if len(events) > 50:
        raise ValueError("Symulacja protokołu ma limit 50 zdarzeń")
    state: State = "draft"
    trace = []
    for event in events:
        previous = state
        state = transition(state, event)
        trace.append({"before": previous, "event": event, "after": state})
    return {"mode": "protocol_simulation", "state": state, "trace": trace,
            "processes_started": 0, "network_calls": 0, "writes": 0,
            "automatic_resume": False,
            "notice": "Symulacja przejść, nie wykonana naprawa. COMPENSATED oznacza preimage parametru, nie sprawną aplikację."}


DOCROOT_DEPENDENCIES = {
    "identity": [],
    "capabilities": [],
    "path_scope": ["identity"],
    "layout": ["path_scope"],
    "preimage": ["identity"],
    "backup": ["preimage", "layout"],
    "approval": ["capabilities", "backup"],
    "revalidate_live": ["approval"],
    "write": ["revalidate_live"],
    "verify": ["write"],
}


def docroot_order(backend: str = "builtin") -> list[str]:
    return dependency_order(DOCROOT_DEPENDENCIES, backend=backend)
