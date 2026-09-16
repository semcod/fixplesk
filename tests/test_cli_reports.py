from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from fixplesk.cli import main
from fixplesk.diagnostics import diagnose
from fixplesk.graph import correlation_graph, to_dot
from fixplesk.models import Snapshot
from fixplesk.reports import report_html, report_markdown


@pytest.mark.parametrize("args", [["rules", "validate"], ["rules", "list"], ["tools", "list"], ["sources", "list"],
                                  ["schema", "snapshot"], ["schema", "rules"], ["schema", "plan"], ["schema", "config"], ["schema", "report"], ["schema", "execution"], ["schema", "backup"]])
def test_offline_commands(args, tmp_path):
    output = tmp_path / "result.json"
    assert main(args + ["--output", str(output)]) == 0
    assert json.loads(output.read_text()) is not None


@pytest.mark.parametrize("fmt", ["json", "markdown", "text", "html"])
def test_demo(fmt, tmp_path):
    output = tmp_path / "report"
    plan = tmp_path / "plan.json"
    snapshot = tmp_path / "snapshot.json"
    assert main(["demo", "--format", fmt, "--output", str(output), "--plan-out", str(plan), "--snapshot-out", str(snapshot)]) == 0
    assert output.stat().st_size > 500
    assert main(["plan-digest", str(plan)]) == 0
    assert main(["graph", "--snapshot", str(snapshot), "--format", "dot", "--output", str(tmp_path / "g.dot")]) == 0
    assert main(["diagnose", "--snapshot", str(snapshot), "--output", str(tmp_path / "second.json")]) == 0


def test_init_doctor_and_audit(tmp_path):
    conf = tmp_path / "config.toml"
    assert main(["--config", str(conf), "init", "--non-interactive"]) == 0
    # Give this run a private ephemeral state directory, not the operator's real HOME.
    text = conf.read_text().replace('methods = ["files"]', 'methods = ["files"]\nstate_dir = ' + json.dumps(str(tmp_path / "state")))
    conf.write_text(text)
    assert main(["--config", str(conf), "doctor", "--output", str(tmp_path / "doctor.json")]) == 0
    for action in ("verify", "show"):
        assert main(["--config", str(conf), "audit", action]) == 0
    assert main(["--config", str(conf), "init", "--non-interactive"]) == 2


def test_module_entrypoint():
    env = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")}
    result = subprocess.run([sys.executable, "-m", "fixplesk", "--version"], text=True, capture_output=True, env=env)
    from fixplesk import __version__
    assert result.returncode == 0 and result.stdout.strip() == f"fixplesk {__version__}"


def test_reports_escape_untrusted_text():
    s = Snapshot(domain="example.com", tenant_id="a", wordpress={"debug_mode": True}, warnings=['<script>alert("x")</script>'])
    report = diagnose(s)
    report.findings[0].title = '<img src=x onerror=alert(1)>'
    text = report_html(report)
    assert '<script>' not in text and '<img src=x' not in text
    assert '&lt;script&gt;' in text and 'Content-Security-Policy' in text
    assert '\\<script' in report_markdown(report)
    graph = correlation_graph(report)
    assert {node["kind"] for node in graph["nodes"]} >= {"Domain", "WpInstance", "Rule"}
    assert 'digraph' in to_dot(graph)


def test_cli_validation_error_not_raw_data(tmp_path, capsys):
    p = tmp_path / "snapshot.json"
    p.write_text(json.dumps({"domain": "bad", "tenant_id": "a", "PASSWORD": "SECRET_SENTINEL"}))
    assert main(["diagnose", "--snapshot", str(p)]) == 2
    assert "SECRET_SENTINEL" not in capsys.readouterr().err
