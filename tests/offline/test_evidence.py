from datetime import timedelta

import pytest
from pydantic import ValidationError

from fixplesk.errors import AuthorizationError
from fixplesk.models import Event
from fixplesk.offline import (
    EvidenceBundle,
    Fact,
    advisory_plan,
    fact_state,
    load_runbooks,
    render_triage,
    triage,
)


def fact(clock, value=True, **kwargs):
    return Fact(key="paths.current_exists", value=value, observed_at=clock, source="fixture", **kwargs)


@pytest.mark.parametrize("value,state", [(True, "true"), (False, "false"), (None, "unknown")])
def test_three_values_are_distinct(clock, value, state):
    assert fact_state([fact(clock, value)], "paths.current_exists", clock)["state"] == state


@pytest.mark.parametrize("value", ["true", "false", 1, 0, [], {}])
def test_boolean_coercion_is_forbidden(clock, value):
    with pytest.raises(ValidationError):
        fact(clock, value)


@pytest.mark.parametrize("delta,state", [(0,"true"), (900,"true"), (901,"stale"), (-1,"stale")])
def test_freshness_boundaries(clock, delta, state):
    f = fact(clock - timedelta(seconds=delta))
    assert fact_state([f], f.key, clock)["state"] == state


def test_conflicting_sources_not_majority_vote(clock):
    fs = [fact(clock)] * 100 + [fact(clock, False)]
    assert fact_state(fs, fs[0].key, clock)["state"] == "conflict"


@pytest.mark.parametrize("error", ["permission_denied", "timeout", "unavailable"])
def test_failed_fresh_read_invalidates_old_success(clock, error):
    fs = [fact(clock - timedelta(seconds=1)), fact(clock, error=error)]
    assert fact_state(fs, fs[0].key, clock)["state"] == "unknown"


def test_new_fresh_evidence_can_replace_expired(clock):
    fs = [fact(clock - timedelta(hours=1), False), fact(clock)]
    assert fact_state(fs, fs[0].key, clock)["state"] == "true"


def test_missing_is_not_false(clock):
    assert fact_state([], "paths.current_exists", clock)["state"] == "unknown"


def test_naive_time_is_rejected(clock):
    with pytest.raises(ValidationError):
        fact(clock.replace(tzinfo=None))


@pytest.mark.parametrize("field,value", [("tenant_id","tenant-b"), ("subscription_id","sub-b"),
                                           ("subscription_id",None), ("domain","other.example.test")])
def test_evidence_scope_is_exact(symptom, clock, field, value):
    data = dict(domain=symptom.domain, tenant_id=symptom.tenant_id, subscription_id=symptom.subscription_id)
    data[field] = value
    with pytest.raises(AuthorizationError):
        triage(symptom, EvidenceBundle(**data), now=clock)


def test_unknown_checks_are_next_reads_not_actions(symptom, clock):
    report = triage(symptom, now=clock)
    assert report["next_checks"]
    assert all(not c["performed"] for c in report["next_checks"])
    assert all(h["status"] == "needs_evidence" for b in report["runbooks"] for h in b["hypotheses"])
    assert not report["llm_used"] and report["mutations"] == report["network_calls"] == 0
    keys = [c["id"] for c in report["next_checks"]]
    assert len(keys) == len(set(keys))


def test_each_hypothesis_requires_all_evidence(symptom, clock):
    # Exercise every shipped branch, including required FALSE observations.
    cat = load_runbooks()
    for book in cat.runbooks:
        snap = symptom.model_copy(deep=True)
        snap.events = [Event(id="evt", pattern=book.patterns[0], source="fixture", message="synthetic")]
        for hypothesis in book.hypotheses:
            bundle = EvidenceBundle(domain=snap.domain, tenant_id=snap.tenant_id, subscription_id=snap.subscription_id,
                facts=[Fact(key=k,value=v,source="fixture",observed_at=clock) for k,v in hypothesis.requires.items()])
            report = triage(snap, bundle, now=clock, catalogue=cat)
            branch = next(h for b in report["runbooks"] if b["id"] == book.id
                          for h in b["hypotheses"] if h["id"] == hypothesis.id)
            assert branch["status"] == "supported_by_supplied_evidence"
            assert branch["coverage"]["not_a_probability"]
            bundle.facts[0].value = not bundle.facts[0].value
            report = triage(snap, bundle, now=clock, catalogue=cat)
            branch = next(h for b in report["runbooks"] if b["id"] == book.id
                          for h in b["hypotheses"] if h["id"] == hypothesis.id)
            assert branch["status"] == "contradicted"


def test_deterministic_report(symptom, clock):
    assert triage(symptom, now=clock) == triage(symptom, now=clock)


def test_advisory_cannot_export_a_write(symptom, clock):
    report = triage(symptom, now=clock)
    plan = advisory_plan(symptom, report)
    assert plan.steps and all(s.suggest and not s.call_tool and not s.verify for s in plan.steps)
    assert not plan.inventory_digest
    report["tenant_id"] = "other"
    with pytest.raises(AuthorizationError):
        advisory_plan(symptom, report)


def test_unknown_symptom_not_healthy(symptom, clock):
    symptom.events[0].pattern = "UNRECOGNIZED_NEW_FAILURE"
    report = triage(symptom, now=clock)
    assert not report["runbooks"] and report["unmatched_patterns"] == ["UNRECOGNIZED_NEW_FAILURE"]
    assert "nie potwierdza zdrowia" in render_triage(report)


def test_shipped_signatures_have_runbooks():
    from fixplesk.normalizer import SIGNATURES
    cat = load_runbooks()
    covered = {p for b in cat.runbooks for p in b.patterns}
    assert {name for name, _, _ in SIGNATURES} <= covered
    assert {"HTTP_403", "HTTP_404", "HTTP_500", "HTTP_502", "HTTP_503", "HTTP_504"} <= covered


def test_catalogue_isolated_between_callers():
    first = load_runbooks()
    first.runbooks.clear()
    assert load_runbooks().runbooks
