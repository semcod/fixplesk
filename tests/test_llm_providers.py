"""Contract tests for the script-level provider selection helper. No network."""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("llm_providers", ROOT / "scripts" / "llm_providers.py")
llm_providers = importlib.util.module_from_spec(_spec)
sys.modules.setdefault("llm_providers", llm_providers)
_spec.loader.exec_module(llm_providers)


@pytest.fixture(autouse=True)
def no_keys(monkeypatch):
    for name in ("DEEPSEEK_API_KEY", "ZAI_API_KEY", "OPENROUTER_API_KEY",
                 "LLM_PROVIDER_ORDER", "LLM_MODEL_DEEPSEEK", "LLM_MODEL_DEEPSEEK_ALT",
                 "LLM_MODEL_ZAI", "LLM_MODEL_ZAI_ALT", "LLM_MODEL_OPENROUTER",
                 "LLM_MODEL_OPENROUTER_ALT", "LLM_ZAI_PLAN"):
        monkeypatch.delenv(name, raising=False)


def test_order_and_missing_keys_skip_providers(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER_ORDER", "deepseek,zai,openrouter")
    assert llm_providers.available_providers() == []
    monkeypatch.setenv("ZAI_API_KEY", "TEST-ONLY-ZAI")
    choices = llm_providers.available_providers()
    assert [c.provider for c in choices] == ["zai"]
    assert choices[0].model == "glm-5.3" and choices[0].alternate == "glm-5.3-flash"
    assert choices[0].config.backend == "zai" and choices[0].config.zai_plan == "coding"


def test_model_env_overrides_and_plan(monkeypatch):
    monkeypatch.setenv("ZAI_API_KEY", "TEST-ONLY-ZAI")
    monkeypatch.setenv("LLM_MODEL_ZAI", "glm-5.2")
    monkeypatch.setenv("LLM_MODEL_ZAI_ALT", "glm-5.1")
    monkeypatch.setenv("LLM_ZAI_PLAN", "standard")
    choice = llm_providers.available_providers()[0]
    assert choice.model == "glm-5.2" and choice.alternate == "glm-5.1"
    assert choice.config.zai_plan == "standard"


def test_fallback_hops_to_same_provider_alternate(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER_ORDER", "zai")
    monkeypatch.setenv("ZAI_API_KEY", "TEST-ONLY-ZAI")
    attempts = []

    class FailingEngine:
        def __init__(self, config):
            self.model = config.profiles["script"][0]

        def analyze(self, snapshot, findings, *, allow_remote):
            attempts.append(self.model)
            if self.model == "glm-5.3":
                raise RuntimeError("primary down")
            return {"advisory_only": True, "model": self.model}

    monkeypatch.setattr(llm_providers, "LLMEngine", FailingEngine)
    logged = []
    outcome, hops = llm_providers.run_with_fallback("snapshot", [], log=logged.append)
    assert outcome["model"] == "glm-5.3-flash"
    assert attempts == ["glm-5.3", "glm-5.3-flash"]
    assert hops == ["zai:glm-5.3 RuntimeError: primary down", "zai:glm-5.3-flash OK"]
    assert len(logged) == 1


def test_fallback_moves_to_next_provider(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER_ORDER", "zai,deepseek")
    monkeypatch.setenv("ZAI_API_KEY", "TEST-ONLY-ZAI")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "TEST-ONLY-DEEPSEEK")

    class AlwaysDown:
        def __init__(self, config):
            self.backend = config.backend

        def analyze(self, snapshot, findings, *, allow_remote):
            raise RuntimeError(self.backend)

    monkeypatch.setattr(llm_providers, "LLMEngine", AlwaysDown)
    with pytest.raises(RuntimeError) as exc:
        llm_providers.run_with_fallback("snapshot", [])
    assert "zai" in str(exc.value) and "deepseek" in str(exc.value)


def test_no_providers_reports_clearly():
    with pytest.raises(RuntimeError):
        llm_providers.run_with_fallback("snapshot", [])
