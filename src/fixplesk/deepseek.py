"""Native DeepSeek Chat Completions. Fixed host, no SDK, tools or silent routing.

Contract checked against official documentation on 2026-09-16.
This adapter does not claim to enforce the provider's retention policy.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any

from .config import DEEPSEEK_MODELS, LLMConfig
from .errors import CapabilityError, TransportError
from .transport import HTTP

ENDPOINT = "https://api.deepseek.com/chat/completions"
CONTRACT_CHECKED_AT = "2026-09-16"


class DeepSeekAPIError(TransportError):
    """Sanitized HTTP status. Never preserve a remote body or credentials."""
    def __init__(self, status_code: int):
        self.status_code = status_code
        self.code = {
            400: "invalid_request", 401: "authentication", 402: "insufficient_balance",
            403: "forbidden", 404: "model_or_endpoint_unavailable", 422: "invalid_parameters",
            429: "rate_limit", 500: "server_error", 502: "gateway_error",
            503: "overloaded", 504: "gateway_timeout",
        }.get(status_code, "redirect_denied" if 300 <= status_code < 400 else "http_error")
        super().__init__(f"DeepSeek: HTTP {status_code} ({self.code}); bez automatycznego ponowienia")


def request_body(config: LLMConfig, model: str, messages: list[dict[str, str]]) -> dict[str, Any]:
    """No I/O. Revalidate nested mutable configuration before building a request."""
    config = LLMConfig.model_validate(config.model_dump())
    if config.backend != "deepseek" or model not in DEEPSEEK_MODELS:
        raise CapabilityError("Model nie pasuje do adaptera DeepSeek")
    if not messages or any(m.get("role") not in {"system", "user"} or
                           not isinstance(m.get("content"), str) for m in messages):
        raise CapabilityError("DeepSeek przyjmuje wyłącznie tekstowy kontekst system/user")
    if sum(len(m["content"]) for m in messages) > config.max_input_chars:
        raise CapabilityError("Przekroczono budżet wejścia DeepSeek")
    body: dict[str, Any] = {
        "model": model,
        "messages": [{"role": m["role"], "content": m["content"]} for m in messages],
        "response_format": {"type": "json_object"},
        "max_tokens": config.max_output_tokens,
        "thinking": {"type": config.thinking},
        "stream": False,
    }
    if config.thinking == "enabled":
        body["reasoning_effort"] = config.reasoning_effort
    # No tools, arbitrary extra_body, provider-routing fields, sampling knobs,
    # or assistant reasoning from a previous request.
    return body


def complete(config: LLMConfig, *, model: str, messages: list[dict[str, str]]) -> dict[str, Any]:
    """One POST only. Upper layers own privacy construction and explicit consent."""
    body = request_body(config, model, messages)
    key = os.getenv(config.api_key_env)
    if not key:
        raise CapabilityError(f"Brak {config.api_key_env}; klucz ustaw tylko w środowisku")
    # Reject invalid headers before a client is created. Do not echo the value.
    if not re.fullmatch(r"[!-~]{1,4096}", key):
        raise CapabilityError("Nieprawidłowy format klucza API DeepSeek")
    with HTTP(timeout=config.timeout, max_bytes=config.max_response_bytes) as http:
        status, raw, _ = http.request(
            "POST", ENDPOINT, read_only=False, attempts=1, allow_error_status=True,
            headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
            json=body,
        )
    if status != 200:
        raise DeepSeekAPIError(status)
    try:
        result = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        raise TransportError("DeepSeek nie zwrócił poprawnego JSON") from None
    if not isinstance(result, dict) or not isinstance(result.get("choices"), list) or len(result["choices"]) != 1:
        raise TransportError("Nieobsługiwana struktura odpowiedzi DeepSeek")
    choice = result["choices"][0]
    if not isinstance(choice, dict) or not isinstance(choice.get("message"), dict):
        raise TransportError("Brak wiadomości w odpowiedzi DeepSeek")
    # Deliberately drop reasoning_content, headers, IDs and all unknown metadata.
    message = choice["message"]
    clean: dict[str, Any] = {
        "choices": [{"finish_reason": choice.get("finish_reason"),
                     "message": {k: message[k] for k in ("content", "tool_calls", "function_call", "refusal") if k in message}}],
    }
    usage = result.get("usage")
    if isinstance(usage, dict):
        clean["usage"] = {k: v for k, v in usage.items() if k in {
            "prompt_tokens", "completion_tokens", "total_tokens", "prompt_cache_hit_tokens", "prompt_cache_miss_tokens"
        } and type(v) is int and v >= 0}
        details = usage.get("completion_tokens_details")
        if isinstance(details, dict) and type(details.get("reasoning_tokens")) is int and details["reasoning_tokens"] >= 0:
            clean["usage"]["reasoning_tokens"] = details["reasoning_tokens"]
    # The returned identifier is diagnostic metadata, not an attestation of weights.
    returned = result.get("model")
    if isinstance(returned, str) and re.fullmatch(r"deepseek-[a-zA-Z0-9_.-]{1,96}", returned):
        clean["model"] = returned
    return clean
