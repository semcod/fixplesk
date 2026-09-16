import pytest

from fixplesk.errors import AuthorizationError
from lab.docroot_twin import DocrootTwin, ModelSite


@pytest.fixture
def twin(investigation):
    i = investigation
    return DocrootTwin({i.domain:ModelSite(i.domain,i.tenant_id,i.subscription_id,i.subscription_root,i.current_document_root),
                       "other.example.test":ModelSite("other.example.test","tenant-b","sub-b","/tenant-b","/tenant-b/httpdocs")})


def run(twin, investigation, clock, **kwargs):
    return twin.run(investigation,now=clock,expected_tenant="tenant-a",expected_subscription="sub-a",**kwargs)


def test_twin_dry_run_no_mutation(twin, investigation, clock):
    result = run(twin,investigation,clock)
    assert result["state"] == "validated" and not twin.mutations


@pytest.mark.parametrize("fault,state,writes", [
    ("none","succeeded",1), ("before_write","stopped",0), ("after_write","compensated",2),
    ("unhealthy","compensated",2), ("timeout_after_write","needs_recovery",1),
    ("foreign_change","rollback_failed",1), ("rollback_failure","rollback_failed",1)])
def test_fault_injection_on_mutable_model(twin, investigation, clock, fault, state, writes):
    before_other = vars(twin.sites["other.example.test"]).copy()
    result = run(twin,investigation,clock,execute=True,fault=fault)
    assert result["state"] == state and result["mutations_this_run"] == writes
    assert vars(twin.sites["other.example.test"]) == before_other
    if state == "compensated":
        assert result["final_docroot"] == investigation.current_document_root
        assert not result["application_health_restored"]
    elif state == "needs_recovery":
        assert result["final_docroot"] != investigation.current_document_root
        with pytest.raises(RuntimeError,match="unresolved_scope"):
            run(twin,investigation,clock,execute=True)
        assert len(twin.mutations) == 1
    elif fault == "foreign_change":
        assert "operator-change" in result["final_docroot"]


def test_twin_cannot_write_another_tenant(twin, investigation, clock):
    with pytest.raises(AuthorizationError):
        twin.run(investigation,now=clock,execute=True,expected_tenant="tenant-b",expected_subscription="sub-b")
    assert not twin.mutations


def test_twin_drift_before_write(twin, investigation, clock):
    twin.sites[investigation.domain].document_root = investigation.subscription_root + "/newer/httpdocs"
    result = run(twin,investigation,clock,execute=True)
    assert result["state"] == "stopped" and not twin.mutations


@pytest.mark.parametrize("wrong", ["--httpdocs","--docroot","--hgroup"])
def test_twin_rejects_original_bad_flags(twin, investigation, wrong):
    site = twin.sites[investigation.domain]
    with pytest.raises(ValueError):
        twin._set_parameter(site,["plesk","bin","subdomain","--update","site","-domain","example.test",wrong,"new/httpdocs"],0)
    assert not twin.mutations


def test_compensation_uses_selected_candidate_not_first_list_entry(twin, investigation, clock):
    from copy import deepcopy
    unrelated = deepcopy(investigation.candidates[0])
    unrelated.path = investigation.subscription_root + "/other-instance/httpdocs"
    unrelated.realpath = unrelated.path
    unrelated.matches_instance = False
    investigation.candidates.insert(0, unrelated)
    result = run(twin, investigation, clock, execute=True, fault="unhealthy")
    assert result["state"] == "compensated"
    assert result["final_docroot"] == investigation.current_document_root
    assert result["mutations_this_run"] == 2
