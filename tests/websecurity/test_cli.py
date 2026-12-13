from __future__ import annotations

import json
import sys
import types
from pathlib import Path

import yaml

from fixplesk.cli import main


def make_fixture(tmp_path: Path) -> Path:
    path = tmp_path / "demo.plesk-project.yaml"
    path.write_text(yaml.safe_dump({
        "project": "demo",
        "subscription": {"domain": "example.com"},
        "domains": [{"host": "example.com"}],
    }))
    return path


def test_security_backends_json(tmp_path):
    output = tmp_path / "backends.json"
    assert main(["security-backends", "--format", "json", "--output", str(output)]) == 0
    data = json.loads(output.read_text())
    assert {row["name"] for row in data} == {"pentests", "fixop", "pyqual"}


def test_domain_registry_build_list_validate(tmp_path):
    make_fixture(tmp_path)
    module = tmp_path / "module.json"
    module.write_text(json.dumps([{"name": "example.com"}]))
    registry = tmp_path / "registry.json"
    assert main(["domain-registry", "build", "--fixtures", str(tmp_path), "--plesk-module-json", str(module), "--output", str(registry)]) == 0
    assert registry.exists()
    assert main(["domain-registry", "validate", "--registry", str(registry)]) == 0
    listed = tmp_path / "list.json"
    assert main(["domain-registry", "list", "--registry", str(registry), "--format", "json", "--output", str(listed)]) == 0
    assert json.loads(listed.read_text())["domains"][0]["domain"] == "example.com"


def test_site_security_requires_network_gate(tmp_path, capsys):
    make_fixture(tmp_path)
    registry = tmp_path / "registry.json"
    module = tmp_path / "module.json"
    module.write_text(json.dumps([{"name": "example.com"}]))
    assert main(["domain-registry", "build", "--fixtures", str(tmp_path), "--plesk-module-json", str(module), "--output", str(registry)]) == 0
    assert main(["site-security", "--registry", str(registry)]) == 2
    assert "--allow-network" in capsys.readouterr().err


def test_site_security_uses_fake_pentests(tmp_path, monkeypatch):
    make_fixture(tmp_path)
    registry = tmp_path / "registry.json"
    module = tmp_path / "module.json"
    module.write_text(json.dumps([{"name": "example.com"}]))
    assert main(["domain-registry", "build", "--fixtures", str(tmp_path), "--plesk-module-json", str(module), "--output", str(registry)]) == 0

    def fake_run_manifest(manifest, *, out_dir, enable_docker=False, only_ids=None, create_tickets=False, apply_tickets=False):
        return {
            "report": {
                "summary": {"targets_total": 1, "pass": 2, "warn": 0, "fail": 0, "skip": 0},
                "targets": [{"id": "example-com", "base_url": "https://example.com", "status": "PASS"}],
            },
            "tickets": [],
            "paths": {"json": f"{out_dir}/audit-report.json"},
            "log_path": f"{out_dir}/events.jsonl",
        }

    fake = types.SimpleNamespace(run_manifest=fake_run_manifest)
    monkeypatch.setitem(sys.modules, "pentests", fake)
    report = tmp_path / "site.json"
    assert main(["site-security", "--registry", str(registry), "--allow-network", "--out-dir", str(tmp_path / "pentest"), "--format", "json", "--output", str(report)]) == 0
    data = json.loads(report.read_text())
    assert data["summary"]["pass"] == 2
    assert data["targets"][0]["status"] == "PASS"


def test_security_sensor_writes_events_and_tickets(tmp_path, monkeypatch):
    make_fixture(tmp_path)
    registry = tmp_path / "registry.json"
    module = tmp_path / "module.json"
    module.write_text(json.dumps([{"name": "example.com"}]))
    assert main(["domain-registry", "build", "--fixtures", str(tmp_path), "--plesk-module-json", str(module), "--output", str(registry)]) == 0

    def fake_run_manifest(manifest, *, out_dir, enable_docker=False, only_ids=None, create_tickets=False, apply_tickets=False):
        return {
            "report": {
                "summary": {"targets_total": 1, "pass": 0, "warn": 1, "fail": 0, "skip": 0},
                "targets": [{
                    "id": "example-com", "base_url": "https://example.com", "repo_path": "",
                    "findings": [{"control": "PT-001", "check": "/ HSTS", "status": "WARN", "detail": "missing"}],
                }],
            },
            "tickets": [], "paths": {},
        }

    monkeypatch.setitem(sys.modules, "pentests", types.SimpleNamespace(run_manifest=fake_run_manifest))
    out = tmp_path / "sensor"
    report = tmp_path / "sensor.json"
    assert main(["security-sensor", "--registry", str(registry), "--allow-network", "--out-dir", str(out), "--format", "json", "--output", str(report)]) == 0
    data = json.loads(report.read_text())
    assert data["events"] == 1 and data["tickets"] == 1
    assert (out / "events.jsonl").exists()
    assert json.loads((out / "sensor-summary.json").read_text())["chain"] is True
