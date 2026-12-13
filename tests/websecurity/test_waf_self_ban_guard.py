from __future__ import annotations

import types
from pathlib import Path

from fixplesk.websecurity.backend import _scope_for_manifest, run_pentests
from fixplesk.websecurity.sensor import normalize_security_report


def test_scope_defaults_to_conservative_shared_origin_qps() -> None:
    class Backend:
        @staticmethod
        def parse_scope_policy(data):
            return data

    scope = _scope_for_manifest(Backend, {"targets": [{"base_url": "https://subactor.com"}]})
    assert scope["max_qps"] == 1.0


def test_run_pentests_forwards_skip_sensitive_paths(tmp_path: Path, monkeypatch) -> None:
    captured: dict = {}

    def fake_run_manifest(manifest, skip_sensitive_paths=False, **kwargs):
        captured["manifest"] = manifest
        captured["kwargs"] = {**kwargs, "skip_sensitive_paths": skip_sensitive_paths}
        return {"report": {"targets": []}}

    fake_pkg = types.ModuleType("pentests")
    fake_pkg.__version__ = "0.2.0"
    fake_pkg.run_manifest = fake_run_manifest
    monkeypatch.setitem(__import__("sys").modules, "pentests", fake_pkg)

    out_dir = tmp_path / "pentest-out"
    res = run_pentests(
        {"schema": "wellmanifest.pentest/targets/v1", "targets": [{"id": "s1", "base_url": "https://subactor.com"}]},
        out_dir=out_dir,
        skip_sensitive_paths=True,
    )
    assert res["report"] == {"targets": []}
    assert captured["kwargs"]["skip_sensitive_paths"] is True

    # Legacy backend without explicit skip_sensitive_paths parameter still marks targets safely.
    legacy_captured: dict = {}

    def legacy_run_manifest(manifest, **kwargs):
        legacy_captured["manifest"] = manifest
        return {"report": {"targets": []}}

    fake_pkg.run_manifest = legacy_run_manifest
    run_pentests(
        {"schema": "wellmanifest.pentest/targets/v1", "targets": [{"id": "s1", "base_url": "https://subactor.com"}]},
        out_dir=out_dir,
        skip_sensitive_paths=True,
    )
    assert legacy_captured["manifest"]["targets"][0]["skip_sensitive_paths"] is True


def test_sensor_emits_fail2ban_self_ban_event_on_multi_host_refusal() -> None:
    report = {
        "targets": [
            {
                "id": "subactor-com",
                "base_url": "https://subactor.com",
                "findings": [
                    {
                        "control": "PT-001",
                        "check": "GET / reachability",
                        "status": "FAIL",
                        "detail": "URLError: <urlopen error [Errno 111] Connection refused>",
                    }
                ],
            },
            {
                "id": "cybermysz-pl",
                "base_url": "https://cybermysz.pl",
                "findings": [
                    {
                        "control": "PT-001",
                        "check": "GET / reachability",
                        "status": "FAIL",
                        "detail": "URLError: <urlopen error [Errno 111] Connection refused>",
                    }
                ],
            },
        ]
    }
    events, tickets = normalize_security_report(report)
    codes = {e.code for e in events}
    assert "PT-WAF-001:fail2ban-self-ban-suspected" in codes
    assert any(t.host == "origin-fleet" and "PT-WAF-001" in t.title for t in tickets)
