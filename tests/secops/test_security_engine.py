from __future__ import annotations
import json
import socket
import subprocess
from datetime import datetime, timedelta, timezone
from copy import deepcopy

import pytest
from pydantic import ValidationError
from fixplesk.secops.demo import demo_bundle
from fixplesk.secops.engine import analyze, advisory_plan, catalog, render, safe_summary
from fixplesk.secops.models import Asset, Observation, SecurityBundle, Policy
from fixplesk.secops.importers import ImportContext, import_scanner, summarize_postqueue
from fixplesk.cli import main
from fixplesk.models import Plan

NOW = datetime(2026, 9, 15, 12, tzinfo=timezone.utc)
CAT = catalog()


def single(book, *, offset=30, verified=True):
    stamp = NOW - timedelta(seconds=offset)
    asset = Asset(id="asset-a", kind=book["asset_kinds"][0], host_ref="host-a", tenant_ref="tenant-a",
                  observed_at=stamp, identity_verified=verified)
    obs = [Observation(id=f"e-{i}", asset_ref=asset.id, fact=f, outcome="present", observed_at=stamp,
                       source_ref="fixture", correlation_ref="session-a") for i, f in enumerate(book["required"])]
    return SecurityBundle(case_ref="case-a", host_ref="host-a", tenant_ref="tenant-a", assets=[asset],
                          observations=obs, synthetic=True)


@pytest.mark.parametrize("book", CAT["runbooks"], ids=lambda b:b["id"])
def test_each_runbook_supported(book):
    report=analyze(single(book), now=NOW)
    f=next(x for x in report["findings"] if x["runbook_id"]==book["id"])
    assert f["status"]=="supported_hypothesis"
    assert not f["executable"]
    assert f["checks"] and f["rollback"] and f["stop_conditions"]


@pytest.mark.parametrize("book", CAT["runbooks"], ids=lambda b:b["id"])
def test_stale_never_becomes_supported(book):
    report=analyze(single(book,offset=7200), now=NOW)
    assert not any(x["status"]=="supported_hypothesis" for x in report["findings"])
    assert any(x["type"]=="stale" for x in report["gaps"])


@pytest.mark.parametrize("outcome", ["absent","error","unknown"])
def test_conflicting_or_failed_observation_blocks(outcome):
    b=single(CAT["runbooks"][0])
    other=b.observations[0].model_copy(update={"id":"new", "outcome":outcome})
    b.observations.append(other)
    f=analyze(b,now=NOW)["findings"][0]
    assert f["status"]=="needs_evidence" and f["blocked_facts"]


@pytest.mark.parametrize("kind", ["missing","different"])
def test_mail_requires_real_correlation(kind):
    book=next(x for x in CAT["runbooks"] if x["id"]=="MAIL-ACCOUNT")
    b=single(book)
    b.observations[0].correlation_ref=None if kind=="missing" else "different"
    f=next(x for x in analyze(b,now=NOW)["findings"] if x["runbook_id"]=="MAIL-ACCOUNT")
    assert f["status"]=="needs_evidence" and not f["correlation_satisfied"]


def test_no_cross_asset_correlation():
    book=next(x for x in CAT["runbooks"] if x["id"]=="PROC-CHAIN")
    b=single(book)
    b.assets.append(b.assets[0].model_copy(update={"id":"asset-b"}))
    b.observations[1].asset_ref="asset-b"
    assert all(f["status"]=="needs_evidence" for f in analyze(b,now=NOW)["findings"])


def test_unverified_identity_blocks():
    assert all(f["status"]=="needs_evidence" for f in analyze(single(CAT["runbooks"][0],verified=False),now=NOW)["findings"])


def test_future_observations_are_not_fresh():
    r=analyze(single(CAT["runbooks"][0],offset=-1),now=NOW)
    assert r["findings"][0]["status"]=="needs_evidence"
    assert any(g["type"]=="future" for g in r["gaps"])


def test_no_findings_never_clean():
    b=single(CAT["runbooks"][0]); b.observations=[]
    r=analyze(b,now=NOW)
    assert r["findings"]==[] and r["clean_server_claim"] is False and len(r["gaps"])==6


@pytest.mark.parametrize("mutation", ["extra","cross_tenant","cross_host","unknown_asset","duplicate","raw_fact","naive_time","string_bool"])
def test_invalid_contracts_rejected(mutation):
    d=single(CAT["runbooks"][0]).model_dump(mode="json")
    if mutation=="extra": d["raw_mail_body"]="PRIVATE"
    if mutation=="cross_tenant": d["assets"][0]["tenant_ref"]="other"
    if mutation=="cross_host": d["assets"][0]["host_ref"]="other"
    if mutation=="unknown_asset": d["observations"][0]["asset_ref"]="other"
    if mutation=="duplicate": d["observations"].append(deepcopy(d["observations"][0]))
    if mutation=="raw_fact": d["observations"][0]["fact"]="password=PRIVATE"
    if mutation=="naive_time": d["observations"][0]["observed_at"]="2026-09-15T12:00:00"
    if mutation=="string_bool": d["assets"][0]["identity_verified"]="false"
    with pytest.raises(ValidationError): SecurityBundle.model_validate(d)


def vuln_f(b):
    return next(x for x in analyze(b,now=NOW)["findings"] if x["area"]=="vulnerability")


def test_demo_vulnerability_is_not_exploitation():
    f=vuln_f(demo_bundle(NOW))
    assert f["status"]=="reported_affected"
    assert "nie dowód" in f["title"]


@pytest.mark.parametrize("change", ["version","feed_none","feed_old","feed_future","inventory","under_investigation"])
def test_uncertain_vulnerabilities_never_verified(change):
    b=demo_bundle(NOW); v=b.vulnerabilities[0]
    if change=="version": v.assessed_version="9.9.9"
    if change=="feed_none": v.feed_updated_at=None
    if change=="feed_old": v.feed_updated_at=NOW-timedelta(days=2)
    if change=="feed_future": v.feed_updated_at=NOW+timedelta(seconds=1)
    if change=="inventory": b.components[0].identity_verified=False
    if change=="under_investigation": v.assessment="under_investigation"
    assert vuln_f(b)["status"]=="needs_verification"


def test_vendor_scanner_disagreement_kept():
    b=demo_bundle(NOW)
    other=b.vulnerabilities[0].model_copy(update={"id":"second", "assessment":"fixed","authority":"vendor"})
    b.vulnerabilities.append(other)
    assert vuln_f(b)["status"]=="conflict"


def test_backport_assessment_not_replaced_by_upstream_guess():
    b=demo_bundle(NOW)
    b.vulnerabilities[0].assessment="not_affected"
    b.components[0].version="1:8.0.30-0ubuntu0.22.04.4"
    b.vulnerabilities[0].assessed_version=b.components[0].version
    assert vuln_f(b)["status"]=="reported_not_affected"


def test_kev_takes_priority_over_low_epss():
    b=demo_bundle(NOW); v=b.vulnerabilities[0]
    b.vulnerabilities[0] = type(v).model_validate({**v.model_dump(), "kev": True, "epss_at": NOW, "epss": 0.001})
    f=vuln_f(b)
    assert f["priority"]=="urgent_patch_review"


def test_stale_epss_not_reported_as_current():
    b=demo_bundle(NOW); v=b.vulnerabilities[0]
    b.vulnerabilities[0] = type(v).model_validate({**v.model_dump(), "epss_at": NOW-timedelta(days=2), "epss": 0.9})
    assert vuln_f(b)["epss_current_max"] is None


def test_minimal_export_contains_no_supplied_identifiers():
    b=demo_bundle(NOW)
    b.components[0].name="private-name"
    b.vulnerabilities[0].advisory_id="private-vulnerability"
    text=json.dumps(safe_summary(analyze(b,now=NOW)))
    for secret in ["private-name","private-vulnerability","site-demo","case-demo","plugin-demo"]:
        assert secret not in text


def test_plan_selection_and_no_apply_contract():
    r=analyze(demo_bundle(NOW),now=NOW)
    p=advisory_plan(r,[r["findings"][0]["id"]])
    assert len(p["selected"])==1 and p["not_selected"] and not p["executable"]
    with pytest.raises(ValidationError): Plan.model_validate(p)
    with pytest.raises(ValueError): advisory_plan(r,["bogus"])
    with pytest.raises(ValueError): advisory_plan(r,[])


def test_markdown_escapes_advisory():
    b=demo_bundle(NOW)
    b.vulnerabilities[0].advisory_id="<script>bad()</script>\x1b[31m"
    out=render(analyze(b,now=NOW))
    assert "<script>" not in out and "\x1b" not in out


def context():
    return ImportContext(case_ref="case-a",host_ref="host-a",tenant_ref="tenant-a",asset_ref="asset-a",
                         asset_kind="host",scanned_at=NOW,feed_updated_at=NOW)


def trivy():
    return {"SchemaVersion":2,"Metadata":{"OS":{"Family":"debian","Name":"12"}},
            "Results":[{"Target":"private/path","Type":"debian","Vulnerabilities":[{
                "PkgName":"testpkg","InstalledVersion":"1:2.0-1","VulnerabilityID":"DEMO-ID",
                "Severity":"HIGH","FixedVersion":"1:2.0-2","DataSource":{"ID":"debian"},
                "Description":"PRIVATE DESCRIPTION"}]}]}


def grype():
    return {"descriptor":{"name":"grype","version":"fixture"},"distro":{"name":"debian","version":"12"},
            "matches":[{"artifact":{"id":"native-id","name":"testpkg","version":"1:2.0-1","type":"deb"},
                        "vulnerability":{"id":"DEMO-ID","namespace":"debian:distro:debian:12","severity":"High",
                                         "fix":{"versions":["1:2.0-2"],"state":"fixed"}}}]}


@pytest.mark.parametrize("fmt,maker", [("trivy",trivy),("grype",grype)])
def test_native_imports_untrusted_by_default(fmt,maker):
    b=import_scanner(maker(),context(),fmt)
    assert len(b.vulnerabilities)==1 and not b.components[0].identity_verified
    assert b.vulnerabilities[0].assessment=="affected" # fix.state fixed means patch available, not installed!
    assert "private/path" not in b.model_dump_json() and "PRIVATE DESCRIPTION" not in b.model_dump_json()
    assert vuln_f(b)["status"]=="needs_verification"


def test_duplicate_scanner_record_deduped():
    raw=trivy(); raw["Results"][0]["Vulnerabilities"]*=2
    assert len(import_scanner(raw,context(),"trivy").vulnerabilities)==1


def test_different_paths_same_package_not_merged():
    raw=trivy(); raw["Results"].append(deepcopy(raw["Results"][0])); raw["Results"][1]["Target"]="other/path"
    assert len(import_scanner(raw,context(),"trivy").components)==2


@pytest.mark.parametrize("raw,fmt", [({},"trivy"),({"SchemaVersion":3,"Results":[]},"trivy"),
                                       ({"SchemaVersion":2,"Results":None},"trivy"),({},"grype"),
                                       ({"descriptor":{"name":"not-grype","version":"x"},"matches":[]},"grype")])
def test_malformed_native_report_fails(raw,fmt):
    with pytest.raises(ValueError): import_scanner(raw,context(),fmt)


def queue_row():
    return {"queue_id":"A123","queue_name":"deferred","arrival_time":1,"message_size":400,
            "sender":"private@example.test","recipients":[{"address":"recipient@example.test","delay_reason":"PRIVATE"}]}


def test_queue_summary_no_claim_of_spam_no_addresses():
    line=json.dumps(queue_row()); r=summarize_postqueue(line+'\n'+line)
    assert r["messages"]==1 and r["duplicate_rows"]==1 and r["recipients"]==1
    assert not r["spam_proven"] and "@" not in json.dumps(r) and "PRIVATE" not in json.dumps(r)


def test_queue_id_conflict():
    a=queue_row(); b=deepcopy(a); b["recipients"][0]["address"]="other@example.test"
    with pytest.raises(ValueError): summarize_postqueue(json.dumps(a)+'\n'+json.dumps(b))


@pytest.mark.parametrize("field,value", [("queue_name","; rm"),("queue_id","../bad"),("message_size",True),("arrival_time",-1),("recipients",{})])
def test_bad_queue_inputs(field,value):
    q=queue_row(); q[field]=value
    with pytest.raises(ValueError): summarize_postqueue(json.dumps(q))


def test_offline_cli_never_network_or_executor(tmp_path, monkeypatch):
    from fixplesk.collector import Collector
    from fixplesk.executor import Executor
    import httpx
    def denied(*a,**kw): raise AssertionError("Unexpected external action")
    monkeypatch.setattr(socket,"create_connection",denied)
    monkeypatch.setattr(socket.socket,"connect",denied)
    monkeypatch.setattr(subprocess,"Popen",denied)
    monkeypatch.setattr(httpx.Client,"send",denied)
    monkeypatch.setattr(Collector,"collect",denied)
    monkeypatch.setattr(Executor,"__init__",denied)
    path=tmp_path/'bundle.json'
    assert main(["security","demo","--output",str(path)])==0
    report=tmp_path/'report.json'
    assert main(["security","triage","--input",str(path),"--format","json","--output",str(report)])==0
    r=json.loads(report.read_text())
    assert main(["security","plan","--input",str(path),"--finding",r['findings'][0]['id'],"--output",str(tmp_path/'plan.json')])==0
    assert main(["security","safe-summary","--input",str(path),"--output",str(tmp_path/'summary.json')])==0
    assert main(["security","catalog","--output",str(tmp_path/'cat.json')])==0
    assert main(["security","schema","--output",str(tmp_path/'schema.json')])==0
    assert (tmp_path/'plan.json').stat().st_mode & 0o777==0o600


def test_cli_bad_input_does_not_echo_secret(tmp_path,capsys):
    p=tmp_path/'bad.json'; p.write_text('{"password":"VERYPRIVATE"}')
    assert main(["security","triage","--input",str(p)])==2
    assert "VERYPRIVATE" not in capsys.readouterr().err


def test_reader_rejects_fifo_without_waiting(tmp_path):
    import os
    from fixplesk.secops.cli import _read
    path = tmp_path / 'pipe'
    os.mkfifo(path)
    with pytest.raises(ValueError):
        _read(path)


def test_reader_rejects_symlink(tmp_path):
    from fixplesk.secops.cli import _read
    p = tmp_path / 'source'; p.write_text('{}')
    q = tmp_path / 'link'; q.symlink_to(p)
    with pytest.raises(OSError):
        _read(q)


def test_reader_rejects_large_file(tmp_path):
    from fixplesk.secops.cli import _read
    path = tmp_path / 'large'
    with path.open('wb') as fp:
        fp.truncate(12_000_001)
    with pytest.raises(ValueError):
        _read(path)


@pytest.mark.parametrize('kind', ['bundle', 'import-context'])
def test_cli_schemas(tmp_path, kind):
    path = tmp_path / 'schema.json'
    assert main(['security', 'schema', '--kind', kind, '--output', str(path)]) == 0
    schema = json.loads(path.read_text())
    assert schema['additionalProperties'] is False


def test_cli_catalog(tmp_path):
    path = tmp_path / 'catalog.json'
    assert main(['security', 'catalog', '--output', str(path)]) == 0
    assert len(json.loads(path.read_text())['runbooks']) == 23


def test_cli_plan_and_minimal_summary(tmp_path):
    path = tmp_path / 'bundle.json'
    assert main(['security', 'demo', '--output', str(path)]) == 0
    bundle = SecurityBundle.model_validate_json(path.read_text())
    fid = analyze(bundle)['findings'][0]['id']
    dest = tmp_path / 'plan.json'
    assert main(['security', 'plan', '--input', str(path), '--finding', fid, '--output', str(dest)]) == 0
    result = json.loads(dest.read_text())
    assert result['authorized'] is False and result['executable'] is False
    assert len(result['selected']) == 1 and result['not_selected']
    dest = tmp_path / 'summary.json'
    assert main(['security', 'safe-summary', '--input', str(path), '--output', str(dest)]) == 0
    assert not json.loads(dest.read_text())['sent']
