from __future__ import annotations

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from fixplesk.dnsdiag.analyzer import analyze
from fixplesk.dnsdiag.models import DnsEvidence, DnsRecord, ModuleState, NameserverEvidence

FIXTURES = Path(__file__).resolve().parents[2] / "examples" / "dnsdiag"


def load(name: str) -> DnsEvidence:
    return DnsEvidence.model_validate(json.loads((FIXTURES / name).read_text()))


def codes(report) -> set[str]:
    return {finding.code for finding in report.findings}


def test_healthy_fixture_is_ok():
    report = analyze(load("healthy.json"))
    assert report.status == "ok"
    assert report.findings == []
    assert {row.host for row in report.hosts} == {"example.com", "www.example.com", "origin.example.com"}


def test_rotating_stale_export_classified():
    report = analyze(load("rotating-stale-export.json"))
    assert report.status == "critical"
    found = codes(report)
    assert {
        "dns.a.stale_value",
        "dns.a.rotating_single",
        "dns.ns.disagreement",
        "dns.cname.target_divergence",
        "dns.cname.multiple_targets",
        "dns.module.success_not_authoritative",
        "dns.provider.load_balancer_suspected",
    } <= found
    assert all(f.read_only for f in [report])


def test_http01_not_ready_when_public_old_origin():
    evidence = load("healthy.json")
    evidence.expected_origins = ["203.0.113.99"]
    report = analyze(evidence)
    assert "dns.http01.not_ready" in codes(report)
    finding = next(f for f in report.findings if f.code == "dns.http01.not_ready")
    assert finding.severity == "critical"
    assert finding.requires == "plesk-dns"


def test_unmapped_plesk_record_detected():
    evidence = load("healthy.json")
    for record in evidence.module.records:
        if record.host == "example.com" and record.type == "A":
            record.cf_identifier = None
    report = analyze(evidence)
    assert "dns.module.unmapped_record" in codes(report)
    assert next(f for f in report.findings if f.code == "dns.module.unmapped_record").requires == "plesk-module"


def test_rest_snapshot_without_cf_is_not_unmapped_when_module_has_mapping():
    evidence = load("healthy.json")
    for record in evidence.plesk_records:
        record.cf_identifier = None
    report = analyze(evidence)
    assert "dns.module.unmapped_record" not in codes(report)


def test_cname_shadows_a_detected():
    evidence = load("healthy.json")
    evidence.plesk_records.append(DnsRecord(host="docs.example.com", type="A", value="192.0.2.10", ttl=300, cf_identifier="cf-docs"))
    evidence.hosts.append("docs.example.com")
    evidence.nameservers[0].samples = [[*evidence.nameservers[0].samples[0], DnsRecord(host="docs.example.com", type="CNAME", value="example.com", ttl=300)]]
    evidence.nameservers[1].samples = [[*evidence.nameservers[1].samples[0], DnsRecord(host="docs.example.com", type="CNAME", value="example.com", ttl=300)]]
    report = analyze(evidence)
    assert "dns.cname.shadows_a" in codes(report)


def test_no_nameserver_is_not_healthy():
    evidence = DnsEvidence(domain="example.com", hosts=["example.com"])
    report = analyze(evidence)
    assert report.status == "warning"
    assert "dns.evidence.no_nameservers" in codes(report)


def test_evidence_defaults_hosts_to_domain():
    evidence = DnsEvidence(domain="example.com")
    assert evidence.hosts == ["example.com"]


def test_module_domain_mismatch_rejected():
    with pytest.raises(ValidationError):
        DnsEvidence(
            domain="example.com",
            module=ModuleState(name="other.example", domain="other.example"),
        )


def test_record_normalization():
    record = DnsRecord(host="WWW.Example.COM.", type="cname", value="Origin.Example.COM.", ttl="300")
    assert record.host == "www.example.com"
    assert record.type == "CNAME"
    assert record.value == "origin.example.com"
    assert record.ttl == 300
    with pytest.raises(ValidationError):
        DnsRecord(host="example.com", type="A", value="not-an-ip")


def test_duplicate_nameserver_rejected():
    ns = NameserverEvidence(name="ns1.example.net")
    with pytest.raises(ValidationError):
        DnsEvidence(domain="example.com", nameservers=[ns, ns])


def test_info_only_ttl_difference_is_not_a_failure():
    evidence = load("healthy.json")
    evidence.nameservers[0].samples[0][0].ttl = 600
    report = analyze(evidence)
    assert report.status == "ok"
    assert {f.code for f in report.findings} == {"dns.ttl.diff"}


def test_module_not_imported_is_one_global_info():
    evidence = load("healthy.json")
    evidence.module.is_imported = False
    report = analyze(evidence)
    matches = [f for f in report.findings if f.code == "dns.module.not_imported"]
    assert len(matches) == 1
    assert matches[0].host is None
    assert matches[0].severity == "info"
    assert report.status == "ok"
