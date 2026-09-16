from __future__ import annotations

import json
import os
import shlex
import sys

import httpx
import pytest

from fixplesk.cli import demo_snapshot
from fixplesk.config import SSHConfig
from fixplesk.errors import ExecutionError, TransportError
from fixplesk.store import Store
from fixplesk.transport import HTTP, LocalRunner, SSHRunner


def test_audit_chain_and_scope(tmp_path):
    store = Store(tmp_path / "state")
    store.audit("a", "read", {"password": "secret!"})
    store.audit("b", "read", {"value": 2})
    assert store.verify_audit()["entries"] == 2
    assert len(store.audit_events("a")) == 1
    assert "secret!" not in store.audit_events("a")[0]["payload"]
    with store.connect() as db:
        db.execute("UPDATE audit SET payload='changed' WHERE seq=1")
    assert store.verify_audit()["valid"] is False


def test_snapshot_scope_and_locks(tmp_path):
    store = Store(tmp_path / "state")
    snapshot = demo_snapshot()
    store.save_snapshot(snapshot)
    assert store.latest_snapshot(snapshot.tenant_id, snapshot.domain) is not None
    assert store.latest_snapshot("other", snapshot.domain) is None
    with store.locks(["example.com"]):
        with pytest.raises(ExecutionError):
            with store.locks(["example.com"]):
                pass
        with store.locks(["other.example"]):
            pass
        with pytest.raises(ExecutionError):
            with store.locks(["other.example"], server_wide=True):
                pass


def test_local_runner_no_shell_or_secret_env(monkeypatch, tmp_path):
    monkeypatch.setenv("OPENROUTER_API_KEY", "SECRET_SENTINEL")
    runner = LocalRunner(timeout=3)
    result = runner.run([sys.executable, "-c", "import os,sys;print(os.getenv('OPENROUTER_API_KEY'));print(sys.argv[1])", "; touch /tmp/NEVER"])
    assert result.returncode == 0
    assert result.stdout == "None\n; touch /tmp/NEVER\n"
    assert "SECRET_SENTINEL" not in result.stdout


def test_runner_time_output_and_executable_limits():
    with pytest.raises(TransportError):
        LocalRunner(timeout=1).run([sys.executable, "-c", "import time;time.sleep(5)"])
    with pytest.raises(TransportError):
        LocalRunner(max_output_bytes=1024).run([sys.executable, "-c", "print('x'*10000)"])
    with pytest.raises(TransportError):
        LocalRunner().run(["echo", "bad"])
    with pytest.raises(TransportError):
        LocalRunner().run(["/does/not/exist"])


def test_ssh_quoting(config):
    config.ssh = SSHConfig(host="host.example", user="operator")
    argv = ["/bin/echo", "a;$(id)", "x'y z"]
    wrapped = SSHRunner(config).wrap(argv)
    assert shlex.split(wrapped[-1]) == argv
    assert "StrictHostKeyChecking=yes" in wrapped
    assert "BatchMode=yes" in wrapped
    assert wrapped[-2] == "host.example"


def test_http_redirect_no_credential_forward():
    calls = []
    def handler(request):
        calls.append(request)
        return httpx.Response(302, headers={"Location": "https://evil.example"})
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        http = HTTP(client=client)
        with pytest.raises(TransportError):
            http.request("GET", "https://example.com", headers={"Authorization": "Bearer secret"})
    assert len(calls) == 1


def test_http_read_retry_but_mutation_no_retry():
    calls = []
    def handler(request):
        calls.append(request)
        return httpx.Response(503 if len(calls) == 1 else 200, json={"ok": True})
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        http = HTTP(client=client)
        assert http.json("GET", "https://example.com", read_only=True)["ok"]
        assert len(calls) == 2
        calls.clear()
        with pytest.raises(TransportError):
            http.json("POST", "https://example.com", json={"value": 1})
        assert len(calls) == 1


def test_http_response_bounds_and_non_json():
    for content, limit in ((b"x" * 20, 10), (b"not-json", 100)):
        with httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, content=content))) as client:
            with pytest.raises(TransportError):
                HTTP(client=client, max_bytes=limit).json("GET", "https://example.com")
    with pytest.raises(TransportError):
        HTTP().request("GET", "http://example.com")
