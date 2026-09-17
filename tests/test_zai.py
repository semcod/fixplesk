"""Z.ai direct contract tests. MockTransport only; no real credentials/network."""
from __future__ import annotations

import json
import os
import socket

import httpx
import pytest
from pydantic import ValidationError

from fixplesk import zai
from fixplesk.config import LLMConfig
from fixplesk.errors import AuthorizationError, CapabilityError, TransportError
from fixplesk.llm import LLMEngine, provider_info
from fixplesk.models import Snapshot
from fixplesk.transport import HTTP


def cfg(**kwargs):
    return LLMConfig(**{"backend": "zai", "require_zdr": False,
                        "accept_provider_data_policy": True, **kwargs})


def response(content=None, finish="stop", **message):
    return {"model": "glm-5.3", "choices": [{"finish_reason": finish,
        "message": {"content": content if content is not None else json.dumps({
            "summary": "Potrzebne dodatkowe dowody.", "rules": {"rules": []}}), **message}}],
        "usage": {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120,
                  "completion_tokens_details": {"reasoning_tokens": 10}, "unknown": "secret"}}


@pytest.fixture
def snapshot():
    return Snapshot(domain="private-customer.example", tenant_id="tenant-SECRET-123", wordpress={
        "core_version": "6.8.3", "DB_PASSWORD": "DB-SECRET-987"}, logs={
        "php": ["password=DB-SECRET-987 client 192.0.2.77"]})


@pytest.fixture
def network(monkeypatch):
    calls = []
    replies = []
    def handler(request):
        calls.append(request)
        item = replies.pop(0) if replies else httpx.Response(200, json=response())
        if isinstance(item, Exception):
            raise item
        return item
    client = httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False, trust_env=False)
    monkeypatch.setenv("ZAI_API_KEY", "TEST-ONLY-ZAI-KEY")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "MUST-NOT-LEAVE-THIS-PROCESS")
    monkeypatch.setattr(zai, "HTTP", lambda **kw: HTTP(client=client, **kw))
    yield calls, replies
    client.close()


def test_provider_defaults():
    c = cfg()
    assert c.api_key_env == "ZAI_API_KEY"
    assert c.profiles == {"fast": ["glm-5.3-flash"], "accurate": ["glm-5.3"]}
    assert c.max_attempts == 1 and c.max_output_tokens == 32768 and c.timeout == 180
    assert c.zai_plan == "coding"


def test_standard_plan_uses_standard_endpoint(network, snapshot):
    calls, _ = network
    LLMEngine(cfg(zai_plan="standard")).analyze(snapshot, [], allow_remote=True)
    assert str(calls[0].url) == zai.ENDPOINTS["standard"]


def test_zai_plan_rejected_for_other_backends():
    with pytest.raises(ValidationError):
        LLMConfig(backend="deepseek", require_zdr=False, accept_provider_data_policy=True,
                  zai_plan="standard")
    with pytest.raises(ValidationError):
        LLMConfig(zai_plan="standard")


@pytest.mark.parametrize("values", [
    {"backend": "zai"},
    {"backend": "zai", "require_zdr": False},
    {"backend": "zai", "accept_provider_data_policy": True},
    {"backend": "zai", "require_zdr": False, "accept_provider_data_policy": True,
     "api_key_env": "OPENROUTER_API_KEY"},
    {"backend": "zai", "require_zdr": False, "accept_provider_data_policy": True,
     "api_key_env": "DEEPSEEK_API_KEY"},
    {"backend": "deepseek", "require_zdr": False, "accept_provider_data_policy": True,
     "api_key_env": "ZAI_API_KEY"},
    {"backend": "openrouter", "api_key_env": "ZAI_API_KEY"},
])
def test_retention_and_key_isolation_never_downgraded(values):
    with pytest.raises(ValidationError):
        LLMConfig(**values)


@pytest.mark.parametrize("values", [
    {"privacy_mode": "redacted"}, {"include_log_samples": True},
    {"api_key_env": "bad name"}, {"profiles": {"fast": ["glm-4.6"]}},
    {"profiles": {"fast": ["zai/glm-5.3"]}}, {"profiles": {"fast": ["deepseek-flash"]}},
    {"profiles": {"fast": ["https://evil.example/?key=x"]}}, {"max_output_tokens": 65537},
    {"timeout": 601}, {"thinking": "auto"},
])
def test_bad_direct_config_rejected(values):
    with pytest.raises(ValidationError):
        cfg(**values)


@pytest.mark.parametrize("model", ["glm-5.3", "glm-5.3-flash"])
def test_actual_http_dispatch(network, snapshot, model):
    calls, _ = network
    result = LLMEngine(cfg(profiles={"fast": [model]})).analyze(snapshot, [], allow_remote=True)
    request = calls[0]
    assert request.method == "POST" and str(request.url) == zai.ENDPOINTS["coding"]
    assert request.headers["Authorization"] == "Bearer TEST-ONLY-ZAI-KEY"
    body = json.loads(request.content)
    assert set(body) == {"model", "messages", "response_format", "max_tokens", "thinking", "stream"}
    assert body["model"] == model and body["thinking"] == {"type": "enabled"}
    assert body["stream"] is False and body["response_format"] == {"type": "json_object"}
    assert result["advisory_only"] and result["cost_usd"] is None
    assert result["usage"]["reasoning_tokens"] == 10
    assert result["returned_model"] == "glm-5.3"
    assert "TEST-ONLY" not in json.dumps(result)
    assert result["provider_policy"]["provider"] == "zai"
    assert result["provider_policy"]["zdr_routing_requested"] is False


def test_strict_privacy_at_real_http_boundary(network, snapshot):
    calls, _ = network
    result = LLMEngine(cfg()).analyze(snapshot, [], allow_remote=True)
    raw = calls[0].content.decode()
    for secret in (snapshot.domain, snapshot.tenant_id, "DB-SECRET-987", "192.0.2.77"):
        assert secret not in raw
    assert result["privacy"]["mode"] == "strict"


def test_remote_consent_before_network(network, snapshot):
    with pytest.raises(AuthorizationError):
        LLMEngine(cfg()).analyze(snapshot, [])
    assert not network[0]


@pytest.mark.parametrize("status", [301, 400, 401, 402, 403, 404, 422, 429, 500, 503])
def test_http_error_body_not_logged_or_retried(network, snapshot, status):
    calls, replies = network
    replies.append(httpx.Response(status, text="API-KEY-AND-CUSTOMER-SECRET"))
    with pytest.raises(TransportError) as exc:
        LLMEngine(cfg(max_attempts=2, profiles={"fast": ["glm-5.3-flash", "glm-5.3"]})).analyze(snapshot, [], allow_remote=True)
    assert len(calls) == 1 and f"HTTP_{status}" in str(exc.value)
    assert "CUSTOMER-SECRET" not in str(exc.value) and "TEST-ONLY" not in str(exc.value)


@pytest.mark.parametrize("finish", ["length", "content_filter", "tool_calls", None])
def test_incomplete_finish_rejected(network, snapshot, finish):
    network[1].append(httpx.Response(200, json=response(finish=finish)))
    with pytest.raises(TransportError):
        LLMEngine(cfg()).analyze(snapshot, [], allow_remote=True)


def test_invalid_advice_rejected(network, snapshot):
    network[1].append(httpx.Response(200, json=response(content="not JSON")))
    with pytest.raises(TransportError):
        LLMEngine(cfg()).analyze(snapshot, [], allow_remote=True)


def test_reasoning_text_not_returned(network, snapshot):
    network[1].append(httpx.Response(200, json=response(reasoning_content="DO-NOT-LOG-REASONING")))
    result = LLMEngine(cfg()).analyze(snapshot, [], allow_remote=True)
    assert "DO-NOT-LOG" not in json.dumps(result)


@pytest.mark.parametrize("payload", [[], {}, {"choices": []}, {"choices": [1]}, {"choices": [1, 2]}])
def test_invalid_envelope(network, payload):
    network[1].append(httpx.Response(200, json=payload))
    with pytest.raises(TransportError):
        zai.complete(cfg(), model="glm-5.3", messages=[{"role": "user", "content": "json"}])


def test_missing_or_invalid_key_no_connection(network, snapshot, monkeypatch):
    for key in (None, "", "key\nheader", "key with space"):
        if key is None:
            monkeypatch.delenv("ZAI_API_KEY", raising=False)
        else:
            monkeypatch.setenv("ZAI_API_KEY", key)
        with pytest.raises(TransportError):
            LLMEngine(cfg()).analyze(snapshot, [], allow_remote=True)
    assert not network[0]


def test_static_metadata_no_key_read_or_network(monkeypatch):
    def forbidden(*a, **kw):
        raise AssertionError("I/O forbidden")
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(os, "getenv", forbidden)
    info = provider_info(cfg())
    assert info["remote_verified"] is False and info["provider"] == "zai"
    assert info["endpoint"] == zai.ENDPOINTS["coding"] and info["contract_checked_at"] == "2026-09-16"
    assert any("Z.ai direct" in x for x in info["warnings"])


def test_input_budget_and_message_contract():
    with pytest.raises(CapabilityError):
        zai.request_body(cfg(max_input_chars=2000), "glm-5.3", [{"role": "user", "content": "x" * 2001}])
    with pytest.raises(CapabilityError):
        zai.request_body(cfg(), "glm-5.3", [{"role": "assistant", "content": "json"}])
    with pytest.raises(CapabilityError):
        zai.request_body(cfg(), "deepseek-flash", [{"role": "user", "content": "json"}])


def test_documented_example_configs():
    import tomllib
    from pathlib import Path

    from fixplesk.config import Config
    root = Path(__file__).resolve().parents[1]
    full = Config.model_validate(tomllib.loads((root / "examples/zai/config.toml").read_text()))
    section = LLMConfig.model_validate(tomllib.loads((root / "examples/zai/llm-section.toml").read_text())["llm"])
    assert full.llm == section and full.llm.backend == "zai"
    example = Snapshot.model_validate_json((root / "examples/zai/snapshot.json").read_text())
    target = full.target(example.domain)
    assert (example.tenant_id, example.subscription_id) == (target.tenant_id, target.subscription_id)


def test_provider_model_metadata_is_not_free_text(network):
    value = response()
    value["model"] = "https://private.example?password=secret"
    value["usage"] = {"prompt_tokens": True, "completion_tokens": -1}
    network[1].append(httpx.Response(200, json=value))
    result = zai.complete(cfg(), model="glm-5.3", messages=[{"role": "user", "content": "json"}])
    assert "model" not in result and result["usage"] == {}
