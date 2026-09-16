"""DeepSeek direct contract tests. MockTransport only; no real credentials/network."""
from __future__ import annotations

import json
import os
import socket
import sys
from pathlib import Path

import httpx
import pytest
from pydantic import ValidationError

from fixplesk import deepseek
from fixplesk.cli import demo_snapshot, main
from fixplesk.config import Config, LLMConfig
from fixplesk.errors import AuthorizationError, CapabilityError, PrivacyError, TransportError
from fixplesk.llm import LLMEngine, provider_info
from fixplesk.models import Event, Snapshot
from fixplesk.transport import HTTP


def cfg(**kwargs):
    return LLMConfig(**{"backend": "deepseek", "require_zdr": False,
                        "accept_provider_data_policy": True, **kwargs})


def write_config(path, config):
    # The application intentionally accepts trusted TOML, not an arbitrary JSON config.
    target = config.targets[0]
    text = f'''schema_version = 1
state_dir = {json.dumps(str(config.state_dir))}
[principal]
id = "operator"
role = "admin"
tenant_id = "admin"
[[targets]]
domain = {json.dumps(target.domain)}
tenant_id = {json.dumps(target.tenant_id)}
subscription_id = {json.dumps(target.subscription_id)}
[llm]
backend = "deepseek"
require_zdr = false
accept_provider_data_policy = true
'''
    path.write_text(text)
    path.chmod(0o600)


def response(content=None, finish="stop", **message):
    return {"model": "deepseek-v4-pro-0813", "choices": [{"finish_reason": finish,
        "message": {"content": content if content is not None else json.dumps({
            "summary": "Potrzebne dodatkowe dowody.", "rules": {"rules": []}}), **message}}],
        "usage": {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120,
                  "prompt_cache_hit_tokens": 50, "prompt_cache_miss_tokens": 50,
                  "completion_tokens_details": {"reasoning_tokens": 10}, "unknown": "secret"}}


@pytest.fixture
def snapshot():
    return Snapshot(domain="private-customer.example", tenant_id="tenant-SECRET-123", wordpress={
        "core_version": "6.8.3", "DB_PASSWORD": "DB-SECRET-987", "users": [{"email": "jan@private-customer.example"}]},
        logs={"php": ["password=DB-SECRET-987 client 192.0.2.77"]}, events=[
            Event(id="private", pattern="PHP_FATAL", message="jan@private-customer.example", source="php")])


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
    monkeypatch.setenv("DEEPSEEK_API_KEY", "TEST-ONLY-DEEPSEEK-KEY")
    monkeypatch.setenv("OPENROUTER_API_KEY", "MUST-NOT-LEAVE-THIS-PROCESS")
    monkeypatch.setattr(deepseek, "HTTP", lambda **kw: HTTP(client=client, **kw))
    yield calls, replies
    client.close()


def test_provider_defaults():
    c = cfg()
    assert c.api_key_env == "DEEPSEEK_API_KEY"
    assert c.profiles == {"fast": ["deepseek-flash"], "accurate": ["deepseek-v4-pro"]}
    assert c.max_attempts == 1 and c.max_output_tokens == 16384 and c.timeout == 180
    assert LLMConfig().require_zdr is True


@pytest.mark.parametrize("values", [
    {"backend": "deepseek"},
    {"backend": "deepseek", "require_zdr": False},
    {"backend": "deepseek", "accept_provider_data_policy": True},
    {"backend": "deepseek", "require_zdr": True, "accept_provider_data_policy": True},
    {"require_zdr": False}, {"backend": "openrouter", "require_zdr": False},
    {"backend": "litellm", "accept_provider_data_policy": True},
    {"backend": "openrouter", "api_key_env": "DEEPSEEK_API_KEY"},
])
def test_retention_never_silently_downgraded(values):
    with pytest.raises(ValidationError):
        LLMConfig(**values)


@pytest.mark.parametrize("values", [
    {"privacy_mode": "redacted"}, {"include_log_samples": True},
    {"require_zdr": "false"}, {"accept_provider_data_policy": "yes"},
    {"api_key_env": "OPENROUTER_API_KEY"}, {"api_key_env": "bad name"},
    {"api_key_env": "KEY\nAuthorization"}, {"base_url": "https://evil.example"},
    {"extra_body": {"provider": "evil"}}, {"thinking": "auto"},
    {"reasoning_effort": "ultra"}, {"max_output_tokens": 65537},
    {"timeout": 601}, {"max_response_bytes": 4194305},
    {"profiles": {"fast": ["deepseek-chat"]}},
    {"profiles": {"fast": ["deepseek-reasoner"]}},
    {"profiles": {"fast": ["deepseek-v4.1-flash"]}},
    {"profiles": {"fast": ["deepseek/deepseek-flash"]}},
    {"profiles": {"fast": ["openrouter/deepseek/model"]}},
    {"profiles": {"fast": ["https://evil.example/?key=x"]}},
])
def test_bad_direct_config_rejected(values):
    with pytest.raises(ValidationError):
        cfg(**values)


@pytest.mark.parametrize("model", ["deepseek-flash", "deepseek-v4-pro", "deepseek-v4-flash"])
@pytest.mark.parametrize("effort", ["low", "high", "max"])
def test_actual_http_dispatch(network, snapshot, model, effort):
    calls, _ = network
    result = LLMEngine(cfg(profiles={"fast": [model]}, reasoning_effort=effort)).analyze(snapshot, [], allow_remote=True)
    request = calls[0]
    assert request.method == "POST" and str(request.url) == deepseek.ENDPOINT
    assert request.headers["Authorization"] == "Bearer TEST-ONLY-DEEPSEEK-KEY"
    body = json.loads(request.content)
    assert set(body) == {"model", "messages", "response_format", "max_tokens", "thinking", "reasoning_effort", "stream"}
    assert body["model"] == model and body["thinking"] == {"type": "enabled"}
    assert body["reasoning_effort"] == effort and body["stream"] is False
    assert body["response_format"] == {"type": "json_object"}
    assert result["advisory_only"] and result["cost_usd"] is None
    assert result["usage"]["reasoning_tokens"] == 10
    assert result["returned_model"] == "deepseek-v4-pro-0813"
    assert "TEST-ONLY" not in json.dumps(result)
    assert "MUST-NOT-LEAVE" not in request.content.decode()
    assert result["provider_policy"]["zdr_routing_requested"] is False


def test_non_thinking_omits_effort(network, snapshot):
    calls, _ = network
    LLMEngine(cfg(thinking="disabled")).analyze(snapshot, [], allow_remote=True)
    body = json.loads(calls[0].content)
    assert body["thinking"] == {"type": "disabled"}
    assert "reasoning_effort" not in body and "temperature" not in body


def test_strict_privacy_at_real_http_boundary(network, snapshot):
    calls, _ = network
    result = LLMEngine(cfg()).analyze(snapshot, [], allow_remote=True)
    raw = calls[0].content.decode()
    for secret in (snapshot.domain, snapshot.tenant_id, "DB-SECRET-987", "192.0.2.77", "jan@"):
        assert secret not in raw
    assert result["privacy"]["mode"] == "strict"
    assert "provider" not in json.loads(raw)


def test_remote_consent_before_network(network, snapshot):
    with pytest.raises(AuthorizationError):
        LLMEngine(cfg()).analyze(snapshot, [])
    assert not network[0]


def test_privacy_failure_no_fallback(network, snapshot, monkeypatch):
    def deny(*a, **k):
        raise PrivacyError("Denied")
    monkeypatch.setattr("fixplesk.llm.private_payload", deny)
    with pytest.raises(PrivacyError):
        LLMEngine(cfg()).analyze(snapshot, [], allow_remote=True)
    assert not network[0]


def test_nested_mutation_revalidated(network, snapshot):
    engine = LLMEngine(cfg())
    engine.config.profiles["fast"].append("openrouter/not/allowed")
    with pytest.raises(ValidationError):
        engine.analyze(snapshot, [], allow_remote=True)
    assert not network[0]


@pytest.mark.parametrize("status", [301, 302, 307, 400, 401, 402, 403, 404, 422, 429, 500, 502, 503, 504])
def test_http_error_body_not_logged_or_retried(network, snapshot, status):
    calls, replies = network
    replies.append(httpx.Response(status, headers={"Location": "https://evil.example"}, text="API-KEY-AND-CUSTOMER-SECRET"))
    with pytest.raises(TransportError) as exc:
        LLMEngine(cfg(max_attempts=2, profiles={"fast": ["deepseek-flash", "deepseek-v4-pro"]})).analyze(snapshot, [], allow_remote=True)
    assert len(calls) == 1 and f"HTTP_{status}" in str(exc.value)
    assert "CUSTOMER-SECRET" not in str(exc.value) and "TEST-ONLY" not in str(exc.value)


def test_timeout_not_retried(network, snapshot):
    network[1].append(httpx.ReadTimeout("DO-NOT-PRINT-SECRET"))
    with pytest.raises(TransportError) as exc:
        LLMEngine(cfg(max_attempts=2, profiles={"fast": ["deepseek-flash", "deepseek-v4-pro"]})).analyze(snapshot, [], allow_remote=True)
    assert len(network[0]) == 1 and "DO-NOT-PRINT" not in str(exc.value)


@pytest.mark.parametrize("finish", ["length", "content_filter", "tool_calls", "insufficient_system_resource", None])
def test_incomplete_or_refused_finish_rejected(network, snapshot, finish):
    network[1].append(httpx.Response(200, json=response(finish=finish)))
    with pytest.raises(TransportError):
        LLMEngine(cfg()).analyze(snapshot, [], allow_remote=True)


@pytest.mark.parametrize("reply", [
    response(content=""), response(content="not JSON"), response(content="{\"summary\":"),
    response(content=json.dumps({"summary": "x", "sources": ["invented.source"]})),
    response(tool_calls=[{"function": {"name": "shell"}}]),
    response(function_call={"name": "exec"}), response(refusal="policy refusal"),
    response(content=json.dumps({"summary": "x", "execute": "rm -rf /"})),
])
def test_invalid_advice_no_execution(network, snapshot, reply):
    network[1].append(httpx.Response(200, json=reply))
    with pytest.raises(TransportError):
        LLMEngine(cfg()).analyze(snapshot, [], allow_remote=True)


def test_explicit_advice_fallback_same_private_payload(network, snapshot):
    network[1].append(httpx.Response(200, json=response(content="")))
    result = LLMEngine(cfg(max_attempts=2, profiles={"fast": ["deepseek-flash", "deepseek-v4-pro"]})).analyze(snapshot, [], allow_remote=True)
    assert result["attempts"] == 2 and result["model"] == "deepseek-v4-pro"
    assert json.loads(network[0][0].content)["messages"] == json.loads(network[0][1].content)["messages"]


def test_reasoning_text_not_returned_or_persisted(network, snapshot):
    network[1].append(httpx.Response(200, json=response(reasoning_content="DO-NOT-LOG-REASONING")))
    result = LLMEngine(cfg()).analyze(snapshot, [], allow_remote=True)
    assert "DO-NOT-LOG" not in json.dumps(result)
    assert "reasoning_content" not in json.dumps(result)


def test_raw_adapter_strips_reasoning(network):
    network[1].append(httpx.Response(200, json=response(reasoning_content="private reasoning")))
    result = deepseek.complete(cfg(), model="deepseek-flash", messages=[{"role": "user", "content": "json"}])
    assert "private reasoning" not in str(result) and "unknown" not in result["usage"]


def test_size_bound(network, snapshot):
    network[1].append(httpx.Response(200, text=" " * 5000))
    with pytest.raises(TransportError):
        LLMEngine(cfg(max_response_bytes=4096)).analyze(snapshot, [], allow_remote=True)
    assert len(network[0]) == 1


@pytest.mark.parametrize("payload", [[], {}, {"choices": []}, {"choices": [1]}, {"choices": [{"message": None}]}, {"choices": [1, 2]}])
def test_invalid_envelope(network, payload):
    network[1].append(httpx.Response(200, json=payload))
    with pytest.raises(TransportError):
        deepseek.complete(cfg(), model="deepseek-flash", messages=[{"role": "user", "content": "json"}])


def test_missing_or_invalid_key_no_connection(network, snapshot, monkeypatch):
    for key in (None, "", "key\nheader", "key with space", "ą-key"):
        if key is None:
            monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
        else:
            monkeypatch.setenv("DEEPSEEK_API_KEY", key)
        with pytest.raises(TransportError):
            LLMEngine(cfg()).analyze(snapshot, [], allow_remote=True)
    assert not network[0]


def test_static_metadata_no_key_read_or_network(monkeypatch):
    def forbidden(*a, **kw):
        raise AssertionError("I/O forbidden")
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(os, "getenv", forbidden)
    info = provider_info(cfg())
    assert info["remote_verified"] is False and info["provider"] == "deepseek"
    assert info["contract_checked_at"] == "2026-09-16"


def test_legacy_alias_warning():
    info = provider_info(cfg(profiles={"fast": ["deepseek-v4-flash"]}))
    assert any("aliasem" in x for x in info["warnings"])


def test_without_litellm_dependency(network, snapshot, monkeypatch):
    monkeypatch.setitem(sys.modules, "litellm", None)
    assert LLMEngine(cfg()).analyze(snapshot, [], allow_remote=True)["backend"] == "deepseek"


def test_input_budget_and_message_contract():
    with pytest.raises(CapabilityError):
        deepseek.request_body(cfg(max_input_chars=2000), "deepseek-flash", [{"role": "user", "content": "x" * 2001}])
    with pytest.raises(CapabilityError):
        deepseek.request_body(cfg(), "deepseek-flash", [{"role": "assistant", "content": "json"}])
    with pytest.raises(CapabilityError):
        deepseek.request_body(cfg(), "openrouter/evil/model", [{"role": "user", "content": "json"}])


def test_cli_preserves_local_report_on_api_failure(network, tmp_path, config, snapshot):
    config.llm = cfg()
    target = config.targets[0]
    snapshot.domain = target.domain
    snapshot.tenant_id = target.tenant_id
    snapshot.subscription_id = target.subscription_id
    path = tmp_path / "config.json"
    write_config(path, config)
    snap = tmp_path / "snapshot.json"; snap.write_text(snapshot.model_dump_json())
    report = tmp_path / "report.json"
    network[1].append(httpx.Response(401, text="PRIVATE"))
    assert main(["--config", str(path), "diagnose", "--snapshot", str(snap), "--llm", "--allow-remote", "--output", str(report)]) == 3
    value = json.loads(report.read_text())
    assert value["llm"]["status"] == "unavailable" and "findings" in value
    assert "PRIVATE" not in report.read_text()


def test_cli_info_and_preview_are_offline(network, tmp_path, config):
    config.llm = cfg()
    snap = demo_snapshot()
    target = config.targets[0]
    snap.domain, snap.tenant_id, snap.subscription_id = target.domain, target.tenant_id, target.subscription_id
    path = tmp_path / "config.json";write_config(path, config)
    sp = tmp_path / "snapshot.json";sp.write_text(snap.model_dump_json())
    out = tmp_path / "preview.json"
    assert main(["--config", str(path), "llm-info", "--output", str(out)]) == 0
    assert json.loads(out.read_text())["provider"] == "deepseek"
    assert main(["--config", str(path), "llm-preview", "--snapshot", str(sp), "--output", str(out)]) == 0
    value = json.loads(out.read_text())
    assert value["sent"] is False and value["provider_policy"]["provider"] == "deepseek"
    assert not network[0]


def test_documented_example_configs():
    import tomllib
    root = Path(__file__).resolve().parents[1]
    full = Config.model_validate(tomllib.loads((root / "examples/deepseek/config.toml").read_text()))
    section = LLMConfig.model_validate(tomllib.loads((root / "examples/deepseek/llm-section.toml").read_text())["llm"])
    assert full.llm == section and full.llm.backend == "deepseek"
    example = Snapshot.model_validate_json((root / "examples/deepseek/snapshot.json").read_text())
    target = full.target(example.domain)
    assert (example.tenant_id, example.subscription_id) == (target.tenant_id, target.subscription_id)


def test_http_client_security_flags(snapshot, monkeypatch):
    real = httpx.Client
    seen = []
    def factory(**kwargs):
        seen.append(kwargs)
        assert kwargs["verify"] is True
        assert kwargs["trust_env"] is False and kwargs["follow_redirects"] is False
        return real(transport=httpx.MockTransport(lambda req: httpx.Response(200, json=response())), **kwargs)
    monkeypatch.setattr(httpx, "Client", factory)
    monkeypatch.setenv("DEEPSEEK_API_KEY", "TEST-ONLY-KEY")
    assert LLMEngine(cfg()).analyze(snapshot, [], allow_remote=True)["advisory_only"]
    assert len(seen) == 1


def test_invalid_json_transport_not_logged(network):
    network[1].append(httpx.Response(200, content=b"PRIVATE-DATA-not-json"))
    with pytest.raises(TransportError) as exc:
        deepseek.complete(cfg(), model="deepseek-flash", messages=[{"role": "user", "content": "json"}])
    assert "PRIVATE" not in str(exc.value)


def test_provider_model_metadata_is_not_free_text(network):
    value = response();value["model"] = "https://private.example?password=secret"
    value["usage"] = {"prompt_tokens": True, "completion_tokens": -1, "total_tokens": "private"}
    network[1].append(httpx.Response(200, json=value))
    result = deepseek.complete(cfg(), model="deepseek-flash", messages=[{"role": "user", "content": "json"}])
    assert "model" not in result and result["usage"] == {}
