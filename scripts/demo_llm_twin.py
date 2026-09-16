"""One-command demo: synthetic Plesk/WordPress twin plus optional LLM advisory.

Runs fully offline against the deterministic twin (http(s) lab server).
With DEEPSEEK_API_KEY or OPENROUTER_API_KEY in the environment it also
requests one privacy-constrained advisory; without keys it stops at the
offline diagnosis and the payload preview (llm-preview contract).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

from fixplesk.config import LLMConfig  # noqa: E402
from fixplesk.diagnostics import diagnose  # noqa: E402
from fixplesk.llm import LLMEngine, provider_info  # noqa: E402
from fixplesk.models import Snapshot, utcnow  # noqa: E402
from lab.client import request  # noqa: E402

FAULTS = ("none", "multisite", "http_failure", "disconnect_after_write", "version_drift")


def build_snapshot(url: str, fault: str) -> Snapshot:
    request(url, "/reset", {"fault": None if fault == "none" else fault})
    state = request(url, "/state")
    site = state["sites"]["alpha.test"]
    logs = {
        "php-fpm": ["WARNING: [pool alpha] server reached pm.max_children setting (5), consider raising it"],
        "nginx": ["error] upstream timed out (110: Connection timed out) while reading response header"],
    }
    if fault == "http_failure":
        logs["nginx"].append("error] connect() failed (111: Connection refused) while connecting to upstream")
    return Snapshot(
        domain=site["domain"], tenant_id=site["tenant_id"], subscription_id=site["subscription_id"],
        collected_at=utcnow(),
        plesk={"php_version": site["php_version"], "php_handler": site["php_handler"],
               "domains": sorted(state["sites"])},
        wordpress={"core_version": "6.8.3", "multisite": site["multisite"],
                   "plugins": sorted(site["plugins"]),
                   "plugin_states": {name: meta["status"] for name, meta in site["plugins"].items()}},
        logs=logs,
        observations={"successful_sources": ["synthetic-twin"], "environment": state["environment"],
                      "socket_exists": site["socket_exists"], "service_active": site["service_active"],
                      "fault": fault},
        warnings=[])


def advisory_config() -> LLMConfig | None:
    if os.environ.get("DEEPSEEK_API_KEY"):
        return LLMConfig(backend="deepseek", api_key_env="DEEPSEEK_API_KEY", profile="demo",
                         profiles={"demo": ["deepseek-flash"]}, require_zdr=False,
                         accept_provider_data_policy=True, max_output_tokens=16384,
                         timeout=180, max_attempts=1)
    if os.environ.get("OPENROUTER_API_KEY"):
        return LLMConfig(backend="openrouter", api_key_env="OPENROUTER_API_KEY", profile="demo",
                         profiles={"demo": ["openrouter/z-ai/glm-5.3"]}, max_output_tokens=8192,
                         timeout=180, max_attempts=1)
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fault", default="http_failure", choices=FAULTS)
    parser.add_argument("--twin-url", default=os.environ.get("FIXPLESK_TWIN_URL", "http://127.0.0.1:8080"))
    args = parser.parse_args()

    health = request(args.twin_url, "/health")
    if health.get("environment") != "fixplesk-synthetic-only":
        print("Refusing non-lab server", file=sys.stderr)
        return 2
    snapshot = build_snapshot(args.twin_url, args.fault)
    report = diagnose(snapshot)
    print(f"== twin fault: {args.fault}")
    print(f"== offline diagnosis: {len(report.findings)} finding(s)")
    for finding in report.findings[:10]:
        print(f"   - [{finding.severity}] {finding.title}")
    state = request(args.twin_url, "/state")
    assert state["sites"]["beta.test"] == request(args.twin_url, "/state")["sites"]["beta.test"]

    config = advisory_config()
    if config is None:
        print("== no DEEPSEEK_API_KEY / OPENROUTER_API_KEY; stopping at offline diagnosis + preview")
        info = provider_info(LLMConfig(backend="deepseek", api_key_env="DEEPSEEK_API_KEY", profile="demo",
                                       profiles={"demo": ["deepseek-flash"]}, require_zdr=False,
                                       accept_provider_data_policy=True))
        print(json.dumps(info, indent=2, ensure_ascii=False))
        return 0
    print(f"== advisory backend: {config.backend}")
    outcome = LLMEngine(config).analyze(report.snapshot, report.findings, allow_remote=True)
    advice = outcome["advice"]
    print(f"== model: {outcome.get('returned_model') or outcome.get('model')}")
    print(f"== summary: {advice['summary']}")
    for section in ("hypotheses", "risks", "questions"):
        for item in advice.get(section, [])[:8]:
            print(f"   {section[:-1]}: {item}")
    print(f"== usage: {json.dumps(outcome.get('usage') or {})}")
    for warning in outcome.get("warnings", []):
        print(f"   warning: {warning}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
