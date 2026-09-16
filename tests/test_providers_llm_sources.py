from __future__ import annotations

import json

import httpx
import pytest

from fixplesk.cli import demo_snapshot
from fixplesk.config import LLMConfig, PleskConfig
from fixplesk.diagnostics import diagnose
from fixplesk.errors import AuthorizationError, CapabilityError, TransportError
from fixplesk.llm import LLMEngine, advisory_payload
from fixplesk.providers.plesk import PleskREST, PleskXML, WPToolkit
from fixplesk.sources import KnowledgeBase, PlainText, _download, catalogue
from fixplesk.store import Store
from fixplesk.transport import HTTP
from conftest import FakeRunner


def test_rest_admin_only(user_config):
    user_config.plesk = PleskConfig(base_url="https://panel.example:8443")
    with pytest.raises(AuthorizationError):
        PleskREST(user_config, HTTP())


def test_rest_exact_endpoint(config, monkeypatch):
    config.plesk.base_url = "https://panel.example:8443"
    monkeypatch.setenv("PLESK_API_KEY", "token")
    def handler(req):
        assert req.url.path == "/api/v2/domains"
        assert req.headers["X-API-Key"] == "token"
        return httpx.Response(200, json=[{"id": 1, "name": "example.com", "hosting_type": "virtual", "password": "TOPSECRET"}])
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        provider = PleskREST(config, HTTP(client=client))
        assert "TOPSECRET" not in str(provider.collect(config.targets[0]))


def test_xml_filtered_and_safe(config, monkeypatch):
    config.plesk.base_url = "https://panel.example:8443"
    monkeypatch.setenv("PLESK_LOGIN", "a")
    monkeypatch.setenv("PLESK_PASSWORD", "b")
    def handler(req):
        assert b"<name>example.com</name>" in req.content
        if b"<webspace>" in req.content:
            xml = '<packet><webspace><get><result><status>error</status><errcode>1013</errcode></result></get></webspace></packet>'
        else:
            xml = '<packet><site><get><result><status>ok</status><id>1</id><data><gen_info><name>example.com</name></gen_info></data></result></get></site></packet>'
        return httpx.Response(200, text=xml)
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = PleskXML(config, HTTP(client=client)).collect(config.targets[0])
        assert result["xml_domain"]["name"] == "example.com"
    xml = '<!DOCTYPE a [<!ENTITY secret SYSTEM "file:///etc/passwd">]><packet>&secret;</packet>'
    with httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(200, text=xml))) as client:
        with pytest.raises(TransportError):
            PleskXML(config, HTTP(client=client)).get("site", "example.com")


def test_wpt_scope_and_identity(config):
    runner = FakeRunner([{"url": "https://example.com", "id": 7}])
    WPToolkit(config, runner).verify_identity(config.targets[0])
    assert runner.calls[0] == [config.commands.plesk, "ext", "wp-toolkit", "--info", "-instance-id", "7", "-format", "json"]
    for value in ({"url": "https://evil.example"}, {"unknown": "shape"}):
        with pytest.raises((AuthorizationError, CapabilityError)):
            WPToolkit(config, FakeRunner([value])).verify_identity(config.targets[0])


def test_source_cache_search_and_secondary_gate(tmp_path):
    calls = []
    def fetch(url):
        calls.append(url)
        return b'<html><script>bad script</script><h1>PHP FPM</h1><p>AH01075: inspect PHP FPM socket and document root. This is documentation text.</p></html>'
    kb = KnowledgeBase(Store(tmp_path / "state"), fetch)
    first = kb.fetch("plesk_docs.wp_toolkit")
    assert not first["cached"]
    assert kb.fetch("plesk_docs.wp_toolkit")["cached"]
    assert len(calls) == 1
    found = kb.search("AH01075")
    assert found and found[0]["id"] == "plesk_docs.wp_toolkit"
    assert "bad script" not in found[0]["excerpt"]
    secondary = next(s["id"] for s in catalogue() if not s["primary"])
    with pytest.raises(AuthorizationError):
        kb.fetch(secondary)
    with pytest.raises(CapabilityError):
        kb.fetch("https://arbitrary.example")


def test_source_ssrf_public_ip_guard(monkeypatch):
    import socket
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: [(2, 1, 6, '', ('127.0.0.1', 443))])
    with pytest.raises(AuthorizationError):
        _download("https://docs.plesk.com")


def llm_config():
    return LLMConfig(profiles={"fast": ["openrouter/test/model-a", "openrouter/test/model-b"]}, max_input_chars=100000)


def response(advice=None, **message):
    return {"choices": [{"finish_reason": "stop", "message": {"content": json.dumps(advice or {"summary": "Sprawdź konfigurację.", "rules": {"rules": []}}), **message}}],
            "usage": {"prompt_tokens": 123, "completion_tokens": 10, "total_tokens": 133}}


def test_llm_consent_and_default_redaction():
    config = llm_config()
    report = diagnose(demo_snapshot())
    calls = []
    def completion(**kw):
        calls.append(kw)
        return response()
    engine = LLMEngine(config, completion=completion)
    with pytest.raises(AuthorizationError):
        engine.analyze(report.snapshot, report.findings)
    assert not calls
    result = engine.analyze(report.snapshot, report.findings, allow_remote=True)
    assert result["advisory_only"] and result["usage"]["prompt_tokens"] == 123
    assert result["cost_usd"] is None
    payload = json.loads(calls[0]["messages"][1]["content"])
    assert "logs" not in payload and all("sample" not in e for e in payload["events"])
    assert sum(len(m["content"]) for m in calls[0]["messages"]) <= config.max_input_chars


def test_llm_fallback_and_no_executable_tool_calls():
    report = diagnose(demo_snapshot())
    replies = [response(tool_calls=[{"function": {"name": "shell"}}]), response()]
    result = LLMEngine(llm_config(), completion=lambda **kw: replies.pop(0)).analyze(report.snapshot, report.findings, allow_remote=True)
    assert result["attempts"] == 2
    assert result["model"].endswith("model-b")


def test_llm_invalid_dsl_and_fabricated_sources():
    report = diagnose(demo_snapshot())
    proposals = [{"summary": "x", "sources": ["invented"]},
                 {"summary": "x", "rules": {"rules": [{"id": "x", "when": {"config.x": 1}, "then": {"steps": [{"call_tool": "shell.exec"}]}}]}}]
    for advice in proposals:
        with pytest.raises(TransportError):
            LLMEngine(llm_config(), completion=lambda **kw: response(advice)).analyze(report.snapshot, report.findings, allow_remote=True)


def test_llm_profile_and_size_limits():
    report = diagnose(demo_snapshot())
    with pytest.raises(CapabilityError):
        LLMEngine(LLMConfig()).analyze(report.snapshot, report.findings, allow_remote=True)
    c = llm_config()
    c.max_input_chars = 2000
    with pytest.raises(CapabilityError):
        LLMEngine(c, completion=lambda **kw: response()).analyze(report.snapshot, report.findings, allow_remote=True)
