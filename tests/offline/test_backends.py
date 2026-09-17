import builtins
import itertools

import pytest

from fixplesk.errors import CapabilityError
from fixplesk.local_analysis import (
    constraint_audit,
    dependency_order,
    robust_metric_check,
    search_runbooks,
)
from fixplesk.workflow import TRANSITIONS, docroot_order, simulate_protocol, transition


@pytest.mark.parametrize("values", list(itertools.product([True,False,None], repeat=3)))
def test_exhaustive_gate_truth_table(values):
    report = constraint_audit(dict(zip(["identity","scope","capability"],values)))
    assert report["all_satisfied"] is all(v is True for v in values)
    assert not report["authorizes_execution"]


@pytest.mark.parametrize("gates", [{}, {"a":1}, {"a":"True"}, {"--bad":True}])
def test_bad_gate_input(gates):
    with pytest.raises(ValueError): constraint_audit(gates)


def test_optional_solver_missing_is_explicit(monkeypatch):
    original = builtins.__import__
    def guarded(name,*args,**kwargs):
        if name == "z3": raise ImportError("test backend missing")
        return original(name,*args,**kwargs)
    monkeypatch.setattr(builtins,"__import__",guarded)
    with pytest.raises(CapabilityError): constraint_audit({"a":True},backend="z3")


def test_z3_parity_when_installed():
    pytest.importorskip("z3", reason="Optional Z3 solver not installed in this environment")
    for values in itertools.product([True,False,None],repeat=3):
        gates = dict(zip(["a","b","c"],values))
        assert constraint_audit(gates,backend="z3")["all_satisfied"] == constraint_audit(gates)["all_satisfied"]


def test_graph_backend_parity():
    pytest.importorskip("networkx")
    assert docroot_order() == docroot_order("networkx")
    assert docroot_order().index("revalidate_live") < docroot_order().index("write")


@pytest.mark.parametrize("backend", ["builtin","networkx"])
@pytest.mark.parametrize("graph", [{"a":["b"],"b":["a"]},{"a":["missing"]},{"a":["a"]},{"a":["b","b"],"b":[]}])
def test_bad_graphs_not_silently_scheduled(backend, graph):
    if backend == "networkx": pytest.importorskip("networkx")
    with pytest.raises(ValueError): dependency_order(graph,backend=backend)


@pytest.mark.parametrize("backend", ["builtin","sklearn"])
def test_local_search_not_causal_confidence(backend):
    if backend == "sklearn": pytest.importorskip("sklearn")
    r = search_runbooks("AH01075 PHP FPM socket",backend=backend)
    assert r["results"] and "fpm_connectivity" in [b["id"] for b in r["results"]]
    assert not r["llm_used"] and not r["network_calls"]
    assert "nie diagnozy przyczyn" in r["notice"]


def test_empty_search_rejected():
    with pytest.raises(ValueError): search_runbooks(" ")


def test_mad_detects_deviation_without_authorization():
    r = robust_metric_check([1,2,3,4,5,6,7,8,9,10],[5,100])
    assert [x["status"] for x in r["observations"]] == ["within_baseline","outlier"]
    assert not r["authorizes_execution"]


def test_zero_mad_not_a_healthy_verdict():
    r = robust_metric_check([2]*10,[2,900])
    assert all(x["status"] == "indeterminate_zero_mad" and x["score"] is None for x in r["observations"])


@pytest.mark.parametrize("value", [True,"5",float("nan"),float("inf")])
def test_invalid_metrics(value):
    with pytest.raises(ValueError): robust_metric_check([1]*10,[value])


@pytest.mark.parametrize("value", [True,0,-1,float("inf")])
def test_invalid_threshold(value):
    with pytest.raises(ValueError): robust_metric_check([1]*10,[5],threshold=value)


@pytest.mark.parametrize("ending,state", [(["write_ack","health_ok"],"succeeded"),
    (["write_ack","health_failed","preimage_restored"],"compensated"),
    (["timeout"],"needs_recovery"),(["interrupt"],"needs_recovery"),
    (["known_no_effect_failure"],"stopped"),
    (["write_ack","health_failed","conflict"],"rollback_failed"),
    (["known_partial_failure","timeout"],"needs_recovery")])
def test_protocol_terminal_paths(ending,state):
    r = simulate_protocol(["checks_pass","approve","start_write"]+ending)
    assert r["state"] == state and r["writes"] == r["network_calls"] == 0
    for event in {event for _,event in TRANSITIONS}:
        with pytest.raises(ValueError): transition(state,event)


def test_protocol_cannot_write_before_approval():
    with pytest.raises(ValueError): simulate_protocol(["start_write"])
    with pytest.raises(ValueError): simulate_protocol(["checks_pass","start_write"])
    with pytest.raises(ValueError): simulate_protocol(["checks_pass","approve","drift","start_write"])


def test_protocol_all_reachable_paths_terminate_without_cycles():
    def paths(state, seen=()):
        assert state not in seen
        nexts = [next_state for (previous,_), next_state in TRANSITIONS.items() if previous == state]
        if not nexts:
            assert state in {"succeeded","compensated","stopped","needs_recovery","rollback_failed"}
        for nxt in nexts: paths(nxt,seen+(state,))
    paths("draft")


def test_metric_arithmetic_overflow_is_rejected():
    with pytest.raises(ValueError, match="Przepełnienie"):
        robust_metric_check([1e308]*10,[-1e308])
