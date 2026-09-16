from __future__ import annotations

import json
import sys
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from fixplesk.config import LLMConfig
from fixplesk.errors import AuthorizationError, PrivacyError, TransportError
from fixplesk.llm import LLMEngine
from fixplesk.models import Event, Finding, Snapshot
from fixplesk.privacy import OutboundPrivacy, private_payload
from fixplesk.sources import source_map


@pytest.fixture
def private_snapshot():
    return Snapshot(domain="client-secret.example", tenant_id="private-customer-9274", subscription_id="private-sub-731",
        plesk={"php_version": "8.3.0", "php_handler": "fpm", "extensions": ["wp-toolkit", "PrivateCustomerInternalPlugin"],
               "secret": "NeverSendThisValue947512", "php_fpm_socket": "/var/www/vhosts/client-secret.example/run/php.sock"},
        wordpress={"core_version": "6.8.3", "debug_mode": True, "multisite": False,
                   "users": [{"user_login": "jan-secret-login", "display_name": "Jan Kowalski", "email": "jan@client-secret.example"}],
                   "DB_PASSWORD": "NeverSendThisDatabasePassword"},
        events=[Event(id="error-private-id", pattern="PHP_FATAL", source="php", count=2, plugin="private-plugin-jaroslaw",
                      message="Jan Kowalski at jan@client-secret.example from 192.0.2.11 password=NeverSendThisValue947512")],
        observations={"phone": "+48 501 234 567", "ip": "2001:db8::beef"})


def success():
    return {"choices": [{"message": {"content": json.dumps({"summary": "Check the technical facts", "rules": {"rules": []}})}}]}


def config(**kwargs):
    return LLMConfig(profiles={"fast": ["openrouter/test/model-one", "openrouter/test/model-two"]}, **kwargs)


def test_strict_minimizes_all_unstructured_personal_data(private_snapshot):
    payload, boundary = private_payload(private_snapshot, [], [], config())
    text = json.dumps(payload, ensure_ascii=False)
    for raw in ["client-secret.example", "private-customer-9274", "private-sub-731", "Jan Kowalski", "jan-secret-login",
                "NeverSendThisValue947512", "NeverSendThisDatabasePassword", "192.0.2.11", "2001:db8::beef",
                "PrivateCustomerInternalPlugin", "private-plugin-jaroslaw"]:
        assert raw not in text
    assert payload["wordpress"]["core_version"] == "6.8.3"
    assert payload["events"][0]["pattern"] == "PHP_FATAL"
    assert "sample" not in payload["events"][0]
    assert boundary.report("strict")["mapping_persisted"] is False


def test_strict_ignores_log_optin(private_snapshot):
    payload, _ = private_payload(private_snapshot, [], [], config(include_log_samples=True))
    assert "sample" not in payload["events"][0]


def test_strict_does_not_trust_values_under_technical_keys(private_snapshot):
    private_snapshot.wordpress["core_version"] = "8.0 Jan Kowalski jan@example.test"
    private_snapshot.wordpress["debug_mode"] = "secret=true"
    private_snapshot.plesk["php_handler"] = "private-host-and-user"
    payload, _ = private_payload(private_snapshot, [], [], config())
    assert "core_version" not in payload["wordpress"] and "debug_mode" not in payload["wordpress"]
    assert "php_handler" not in payload["plesk"]


def test_strict_discards_finding_prose_and_document_bodies(private_snapshot):
    ref = next(iter(source_map()))
    finding = Finding(rule_id="customer-private-rule", title="Jan Kowalski", description="raw account info", severity="warning", docs_refs=[ref, "private-source"])
    payload, _ = private_payload(private_snapshot, [finding], [{"id": ref, "text": "Secret full document text", "title": "Jan"}], config())
    assert "description" not in payload["findings"][0]
    assert "text" not in payload["fetched_documents"][0]
    assert payload["source_refs"] == [ref]
    assert "customer-private-rule" not in json.dumps(payload)


def test_tokens_request_scoped_not_globally_correlatable():
    first, second = OutboundPrivacy(), OutboundPrivacy()
    assert first.token("abc", "domain") == first.token("abc", "domain")
    assert first.token("abc", "domain") != second.token("abc", "domain")
    assert first.token("abc", "domain") != first.token("abc", "tenant")
    assert "abc" not in json.dumps(first.report("strict"))


@pytest.mark.parametrize("raw", [
    "test@example.test", "203.0.113.24", "2001:db8::abcd", "/home/alice/public_html/private.php",
    "C:\\Users\\Alice\\secret.txt", "https://username:pwd@private.test/path?token=123456789abc",
    "+48 501 234 567", "password='a complicated private value'",
    "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANsecret\n-----END PRIVATE KEY-----",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signatureexample",
    "https%3A%2F%2Fprivate.test%2Freset%3Ftoken%3Dsecret-value-here",
])
def test_redacted_text_removes_common_sensitive_patterns(raw):
    scrubbed = OutboundPrivacy().text(raw)
    assert scrubbed != raw
    assert "private.test" not in scrubbed and "secret-value-here" not in scrubbed


def test_known_full_name_removed_in_optin_text(private_snapshot):
    cfg = config(privacy_mode="redacted", include_log_samples=True)
    payload, _ = private_payload(private_snapshot, [], [], cfg)
    text = json.dumps(payload)
    assert "Jan Kowalski" not in text and "jan@" not in text


def test_redacted_mode_explicitly_documents_heuristic_limit():
    boundary = OutboundPrivacy()
    # A name without structured context cannot reliably be identified by regex.
    assert "An Arbitrary Person" in boundary.text("An Arbitrary Person")
    assert "heurystyczny" in boundary.report("redacted")["limitation"]


def test_cannot_disable_privacy_or_zdr():
    with pytest.raises(ValidationError):
        LLMConfig(privacy_mode="off")
    with pytest.raises(ValidationError):
        LLMConfig(require_zdr=False)


def test_final_guard_fail_closed(private_snapshot):
    boundary = OutboundPrivacy(private_snapshot)
    with pytest.raises(PrivacyError):
        boundary.assert_safe({"raw": private_snapshot.domain})


def test_no_remote_without_explicit_consent(private_snapshot):
    calls = []
    with pytest.raises(AuthorizationError):
        LLMEngine(config(), completion=lambda **kw: calls.append(kw)).analyze(private_snapshot, [])
    assert not calls


def test_fallback_uses_same_private_messages_and_no_raw_exception(private_snapshot):
    calls = []
    def completion(**kw):
        calls.append(kw)
        if len(calls) == 1:
            raise RuntimeError("NeverSendThisValue947512")
        return success()
    result = LLMEngine(config(), completion=completion).analyze(private_snapshot, [], allow_remote=True)
    assert calls[0]["messages"] == calls[1]["messages"]
    assert "client-secret.example" not in json.dumps(calls)
    assert "NeverSendThisValue947512" not in json.dumps(result)
    assert result["privacy"]["mode"] == "strict"


def test_privacy_failure_never_calls_any_model(private_snapshot, monkeypatch):
    import fixplesk.llm as module
    calls = []
    def fail(*args, **kwargs):
        raise PrivacyError("Denied")
    monkeypatch.setattr(module, "private_payload", fail)
    with pytest.raises(PrivacyError):
        LLMEngine(config(), completion=lambda **kw: calls.append(kw)).analyze(private_snapshot, [], allow_remote=True)
    assert not calls


@pytest.mark.parametrize("backend", ["openrouter", "litellm"])
def test_transport_policies_enforced_on_actual_backend_dispatch(private_snapshot, monkeypatch, backend):
    captured = []
    monkeypatch.setenv("OPENROUTER_API_KEY", "LAB-ONLY-PROVIDER-AUTH-KEY")
    if backend == "openrouter":
        class HTTP:
            def __init__(self, **kw): pass
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def json(self, *args, **kw):
                captured.append(kw)
                return success()
        monkeypatch.setattr("fixplesk.llm.HTTP", HTTP)
    else:
        def completion(**kw):
            captured.append(kw)
            return SimpleNamespace(model_dump=success)
        monkeypatch.setitem(sys.modules, "litellm", SimpleNamespace(completion=completion))
    LLMEngine(config(backend=backend)).analyze(private_snapshot, [], allow_remote=True)
    body = captured[0]["json"] if backend == "openrouter" else captured[0]["extra_body"]
    assert body["provider"] == {"data_collection": "deny", "zdr": True, "require_parameters": True}
    messages = body["messages"] if backend == "openrouter" else captured[0]["messages"]
    assert "Jan Kowalski" not in json.dumps(messages)
    assert "LAB-ONLY-PROVIDER-AUTH-KEY" not in json.dumps(messages)
