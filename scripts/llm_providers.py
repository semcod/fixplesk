"""Explicit provider selection for demo/benchmark scripts.

The fixplesk engine never falls back between providers or models on errors.
This helper makes that choice openly at the script level: providers are tried
in LLM_PROVIDER_ORDER while their key is present; on failure a script may hop
to the same provider's alternate model before moving to the next provider.
Every hop is logged. Keys are read only from the environment.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Callable

from fixplesk.config import LLMConfig
from fixplesk.llm import LLMEngine

DEFAULT_PROVIDER_ORDER = ("deepseek", "zai", "openrouter")

PROVIDERS: dict[str, dict] = {
    "deepseek": {"backend": "deepseek", "key_env": "DEEPSEEK_API_KEY",
                 "model_env": "LLM_MODEL_DEEPSEEK", "alt_env": "LLM_MODEL_DEEPSEEK_ALT",
                 "default_model": "deepseek-flash", "default_alt": "deepseek-v4-pro"},
    "zai": {"backend": "zai", "key_env": "ZAI_API_KEY",
            "model_env": "LLM_MODEL_ZAI", "alt_env": "LLM_MODEL_ZAI_ALT",
            "default_model": "glm-5.3", "default_alt": "glm-5.3-flash"},
    "openrouter": {"backend": "openrouter", "key_env": "OPENROUTER_API_KEY",
                   "model_env": "LLM_MODEL_OPENROUTER", "alt_env": "LLM_MODEL_OPENROUTER_ALT",
                   "default_model": "openrouter/z-ai/glm-5.3",
                   "default_alt": "openrouter/deepseek/deepseek-v4.1-flash"},
}


@dataclass
class ProviderChoice:
    provider: str
    model: str
    alternate: str | None
    config: LLMConfig


def _model_for(spec: dict, primary: bool) -> str:
    env_name = spec["model_env"] if primary else spec["alt_env"]
    fallback = spec["default_model"] if primary else spec["default_alt"]
    return os.environ.get(env_name) or fallback


def _config(spec: dict, model: str) -> LLMConfig:
    if spec["backend"] in {"deepseek", "zai"}:
        extra = {"zai_plan": os.environ.get("LLM_ZAI_PLAN", "coding")} if spec["backend"] == "zai" else {}
        tokens = 32768 if spec["backend"] == "zai" else 16384
        return LLMConfig(backend=spec["backend"], api_key_env=spec["key_env"], profile="script",
                         profiles={"script": [model]}, require_zdr=False,
                         accept_provider_data_policy=True, max_output_tokens=tokens,
                         timeout=180, max_attempts=1, **extra)
    return LLMConfig(backend="openrouter", api_key_env=spec["key_env"], profile="script",
                     profiles={"script": [model]}, max_output_tokens=8192,
                     timeout=180, max_attempts=1)


def available_providers() -> list[ProviderChoice]:
    order = tuple(p.strip() for p in os.environ.get("LLM_PROVIDER_ORDER", ",".join(DEFAULT_PROVIDER_ORDER)).split(",") if p.strip())
    choices = []
    for name in order:
        spec = PROVIDERS.get(name)
        if spec is None:
            continue
        if not os.environ.get(spec["key_env"]):
            continue
        model = _model_for(spec, primary=True)
        choices.append(ProviderChoice(provider=name, model=model,
                                      alternate=_model_for(spec, primary=False),
                                      config=_config(spec, model)))
    return choices


def run_with_fallback(snapshot, findings, *, log: Callable[[str], None] = print) -> tuple[dict, list[str]]:
    """Try each available provider's model, then its alternate, then the next provider."""
    hops: list[str] = []
    for choice in available_providers():
        attempts = [(choice.model, choice.config)]
        if choice.alternate and choice.alternate != choice.model:
            attempts.append((choice.alternate, _config(PROVIDERS[choice.provider], choice.alternate)))
        for model, config in attempts:
            label = f"{choice.provider}:{model}"
            try:
                outcome = LLMEngine(config).analyze(snapshot, findings, allow_remote=True)
                hops.append(f"{label} OK")
                return outcome, hops
            except Exception as exc:
                hops.append(f"{label} {type(exc).__name__}: {str(exc)[:140]}")
                log(f"provider hop: {hops[-1]}")
    raise RuntimeError("Żaden provider/model nie odpowiedział: " + " | ".join(hops))
