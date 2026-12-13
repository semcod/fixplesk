from __future__ import annotations

import json
from pathlib import Path

from fixplesk.cli import main

FIXTURES = Path(__file__).resolve().parents[2] / "examples" / "dnsdiag"


def test_cli_offline_healthy(tmp_path, capsys):
    output = tmp_path / "report.json"
    assert main(["dns-audit", "--evidence", str(FIXTURES / "healthy.json"), "--output", str(output)]) == 0
    data = json.loads(output.read_text())
    assert data["status"] == "ok"
    assert data["read_only"] is True
    assert capsys.readouterr().err == ""


def test_cli_offline_divergence_exit_3(tmp_path):
    output = tmp_path / "report.json"
    assert main(["dns-audit", "--evidence", str(FIXTURES / "rotating-stale-export.json"), "--output", str(output)]) == 3
    data = json.loads(output.read_text())
    assert data["status"] == "critical"
    assert any(f["code"] == "dns.module.success_not_authoritative" for f in data["findings"])


def test_cli_markdown(tmp_path):
    output = tmp_path / "report.md"
    assert main(["dns-audit", "--evidence", str(FIXTURES / "rotating-stale-export.json"),
                 "--format", "markdown", "--output", str(output)]) == 3
    text = output.read_text()
    assert "DNS divergence report" in text
    assert "dns.cname.target_divergence" in text
    assert "Read-only" in text or "tylko do odczytu" in text


def test_cli_requires_network_gate(capsys):
    assert main(["dns-audit", "--domain", "example.com"]) == 2
    assert "--allow-network" in capsys.readouterr().err


def test_cli_evidence_cannot_mix_live(tmp_path, capsys):
    assert main(["dns-audit", "--evidence", str(FIXTURES / "healthy.json"), "--allow-network"]) == 2
    assert "--evidence" in capsys.readouterr().err


def test_cli_live_requires_plesk_or_module(tmp_path, capsys):
    # No network is attempted because the missing evidence guard runs first.
    assert main(["dns-audit", "--domain", "example.com", "--allow-network"]) == 2
    assert "plesk" in capsys.readouterr().err
