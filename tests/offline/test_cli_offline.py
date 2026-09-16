import json
import socket
import subprocess
from datetime import timedelta

import pytest

from fixplesk.cli import main
from fixplesk.models import Plan, utcnow


@pytest.fixture
def no_remote(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("offline attempted network/process/config")
    monkeypatch.setattr(socket.socket,"connect",forbidden)
    monkeypatch.setattr(socket,"create_connection",forbidden)
    monkeypatch.setattr(subprocess,"Popen",forbidden)
    monkeypatch.setattr("fixplesk.cli.load_config",forbidden)
    monkeypatch.setattr("fixplesk.llm.LLMEngine.analyze",forbidden)
    monkeypatch.setattr("fixplesk.collector.Collector.collect",forbidden)


def save(tmp_path, name, obj):
    path = tmp_path/name
    path.write_text(obj.model_dump_json() if hasattr(obj,"model_dump_json") else json.dumps(obj))
    return str(path)


def test_offline_diagnose_ignores_llm_keys_and_config(no_remote, symptom, tmp_path, monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_KEY","secret-must-not-be-used")
    input_ = save(tmp_path,"snapshot.json",symptom)
    out = tmp_path/"report.json"
    assert main(["--config","/missing-config","diagnose","--offline","--snapshot",input_,"--output",str(out)]) == 0
    data = json.loads(out.read_text())
    assert data["offline"]["runbooks"] and data["llm"] is None
    assert "secret-must-not-be-used" not in out.read_text()


@pytest.mark.parametrize("conflict", ["--llm","--fetch-sources","--allow-remote"])
def test_explicit_offline_rejects_remote_flags_before_config(no_remote, symptom, tmp_path, conflict):
    input_ = save(tmp_path,"snapshot.json",symptom)
    assert main(["diagnose","--offline","--snapshot",input_,conflict]) == 2


def test_offline_rejects_live_domain(no_remote):
    assert main(["diagnose","--offline","--domain","example.test"]) == 2


@pytest.mark.parametrize("format_", ["json","markdown","text"])
def test_triage_exports_only_advice(no_remote, symptom, tmp_path, format_):
    input_ = save(tmp_path,"snapshot.json",symptom)
    out, plan = tmp_path/"out", tmp_path/"plan.json"
    assert main(["triage","--snapshot",input_,"--format",format_,"--output",str(out),"--plan-out",str(plan)]) == 0
    p = Plan.model_validate_json(plan.read_text())
    assert p.steps and all(s.suggest for s in p.steps)


def test_docroot_cli_with_fresh_synthetic_inputs(no_remote, investigation, tmp_path):
    time = utcnow()
    investigation.observed_at = time
    investigation.candidates[0].observed_at = time
    investigation.capabilities[0].captured_at = time
    input_ = save(tmp_path,"docroot.json",investigation)
    out = tmp_path/"proposal.json"
    assert main(["docroot-plan","--input",input_,"--format","json","--output",str(out)]) == 0
    assert json.loads(out.read_text())["status"] == "proposal_only"
    investigation.observed_at = time - timedelta(days=1)
    save(tmp_path,"docroot.json",investigation)
    assert main(["docroot-plan","--input",input_]) == 3


@pytest.mark.parametrize("action,value", [("list",[]),("validate",[]),("show",["document_root"]),
                                            ("search",["AH01075"])])
def test_catalogue_cli_without_network(no_remote, action, value):
    assert main(["runbooks",action]+value) == 0


@pytest.mark.parametrize("kind", ["evidence","docroot","capability","runbooks"])
def test_new_schemas(no_remote, kind, capsys):
    assert main(["schema",kind]) == 0
    assert "properties" in json.loads(capsys.readouterr().out)


def test_cli_protocol_and_metrics(no_remote, tmp_path):
    assert main(["protocol-simulate","--events",'["checks_pass","approve","start_write","timeout"]']) == 0
    assert main(["protocol-simulate","--events",'["start_write"]']) == 2
    assert main(["workflow-order"]) == 0
    path = save(tmp_path,"metrics.json",{"baseline":list(range(10)),"observations":[100]})
    assert main(["metrics-check","--input",path]) == 0


def test_offline_unstructured_evidence_is_not_added_to_llm_payload(symptom):
    from fixplesk.config import LLMConfig
    from fixplesk.privacy import private_payload
    from fixplesk.offline import triage
    symptom.observations["offline"] = {"private_evidence":"NEVER_SEND_PRIVATE_INVESTIGATION_SENTINEL"}
    payload, _ = private_payload(symptom,[],[],LLMConfig())
    assert "NEVER_SEND_PRIVATE_INVESTIGATION_SENTINEL" not in json.dumps(payload)
    assert triage(symptom)["network_calls"] == 0
