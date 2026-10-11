"""Benchmark the fixplesk advisory pipeline across DeepSeek and z.ai models.

Scenarios are offline-diagnosed snapshots (bundled examples plus synthetic
twin state). Each engine runs the same privacy-constrained payload; only
latency, token usage, cost and advice quality proxies are recorded.
Keys are read exclusively from the environment.
"""
from __future__ import annotations

import argparse
import json
import os
import statistics
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from fixplesk.config import LLMConfig  # noqa: E402
from fixplesk.diagnostics import diagnose  # noqa: E402
from fixplesk.llm import LLMEngine, provider_info  # noqa: E402
from fixplesk.models import Snapshot, utcnow  # noqa: E402

OPENROUTER_MODELS_URL = "https://openrouter.ai/api/v1/models"

ENGINES = [
    {"label": "deepseek-v4.1-flash-direct", "backend": "deepseek", "model": "deepseek-flash",
     "key_env": "DEEPSEEK_API_KEY", "price_ref": "deepseek/deepseek-v4.1-flash"},
    {"label": "deepseek-v4-pro-direct", "backend": "deepseek", "model": "deepseek-v4-pro",
     "key_env": "DEEPSEEK_API_KEY", "price_ref": "deepseek/deepseek-v4-pro"},
    {"label": "zai-glm-5.3-openrouter", "backend": "openrouter", "model": "openrouter/z-ai/glm-5.3",
     "key_env": "OPENROUTER_API_KEY", "price_ref": "z-ai/glm-5.3"},
    {"label": "zai-glm-5.3-flash-openrouter", "backend": "openrouter", "model": "openrouter/z-ai/glm-5.3-flash",
     "key_env": "OPENROUTER_API_KEY", "price_ref": "z-ai/glm-5.3-flash"},
    {"label": "deepseek-v4.1-flash-openrouter", "backend": "openrouter", "model": "openrouter/deepseek/deepseek-v4.1-flash",
     "key_env": "OPENROUTER_API_KEY", "price_ref": "deepseek/deepseek-v4.1-flash"},
    {"label": "zai-glm-5.3-direct", "backend": "zai", "model": "glm-5.3",
     "key_env": "ZAI_API_KEY", "price_ref": "z-ai/glm-5.3"},
    {"label": "zai-glm-5.3-flash-direct", "backend": "zai", "model": "glm-5.3-flash",
     "key_env": "ZAI_API_KEY", "price_ref": "z-ai/glm-5.3-flash"},
]


def twin_scenarios() -> list[tuple[str, Snapshot]]:
    from lab.twin_server import initial_state

    scenarios = []
    for fault in (None, "multisite", "http_failure"):
        state = initial_state()
        if fault == "multisite":
            state["sites"]["alpha.test"]["multisite"] = True
        if fault == "http_failure":
            state["sites"]["alpha.test"]["force_http_failure"] = True
        site = state["sites"]["alpha.test"]
        snapshot = Snapshot(
            domain=site["domain"], tenant_id=site["tenant_id"], subscription_id=site["subscription_id"],
            collected_at=utcnow(),
            plesk={"php_version": site["php_version"], "php_handler": site["php_handler"],
                   "domains": sorted(state["sites"])},
            wordpress={"core_version": "6.8.3", "multisite": site["multisite"],
                       "plugins": sorted(site["plugins"]),
                       "plugin_states": {name: meta["status"] for name, meta in site["plugins"].items()}},
            logs={"php-fpm": ["WARNING: [pool alpha] server reached pm.max_children setting (5), consider raising it",
                              "WARNING: [pool alpha] child 411 exited on signal 15 (SIGTERM)"],
                  "nginx": ["error] upstream timed out (110: Connection timed out) while reading response header"],
                  "wordpress": ["PHP Fatal error: Maximum execution time of 30 seconds exceeded in /httpdocs/wp-includes/class-http.php"]},
            observations={"successful_sources": ["synthetic-twin"], "socket_exists": site["socket_exists"],
                          "service_active": site["service_active"], "fault": fault or "none"},
            warnings=[])
        scenarios.append((f"twin-{fault or 'healthy'}", snapshot))
    return scenarios


def file_scenarios() -> list[tuple[str, Snapshot]]:
    loaded = []
    for path in (ROOT / "examples/deepseek/snapshot.json", ROOT / "examples/offline/snapshot.json"):
        if path.exists():
            loaded.append((f"example-{path.parent.name}", Snapshot.model_validate(json.loads(path.read_text()))))
    return loaded


def engine_config(engine: dict) -> LLMConfig:
    if engine["backend"] in {"deepseek", "zai"}:
        extra = {"zai_plan": os.environ.get("LLM_ZAI_PLAN", "coding")} if engine["backend"] == "zai" else {}
        timeout = 480 if engine["backend"] == "zai" else 180
        tokens = 32768 if engine["backend"] == "zai" else 16384
        return LLMConfig(backend=engine["backend"], api_key_env=engine["key_env"], profile="bench",
                         profiles={"bench": [engine["model"]]}, require_zdr=False,
                         accept_provider_data_policy=True, max_output_tokens=tokens,
                         timeout=timeout, max_attempts=1, **extra)
    return LLMConfig(backend="openrouter", api_key_env=engine["key_env"], profile="bench",
                     profiles={"bench": [engine["model"]]}, max_output_tokens=8192,
                     timeout=180, max_attempts=1)


def stub_completion(engine: dict):
    def complete(*, model: str, messages: list[dict]) -> dict:
        return {"choices": [{"finish_reason": "stop",
                             "message": {"content": json.dumps({"summary": "Benchmark selftest bez sieci.",
                                                                "rules": {"rules": []}})}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
                "model": model}
    return complete


def openrouter_pricing() -> dict[str, tuple[float, float]]:
    try:
        app_name = os.getenv("OPENROUTER_APP_NAME", "fixplesk")
        app_url = os.getenv("OPENROUTER_APP_URL", "https://github.com/semcod/fixplesk")
        req = urllib.request.Request(
            OPENROUTER_MODELS_URL,
            headers={
                "User-Agent": f"{app_name}/bench",
                "HTTP-Referer": app_url,
                "X-OpenRouter-Title": app_name,
            },
        )
        with urllib.request.urlopen(req, timeout=15) as response:
            data = json.load(response)["data"]
        return {m["id"]: (float(m.get("pricing", {}).get("prompt", 0)),
                          float(m.get("pricing", {}).get("completion", 0))) for m in data}
    except Exception:
        return {}


def run_engine(engine: dict, scenarios: list[tuple[str, Snapshot]], repeats: int, selftest: bool) -> list[dict]:
    results = []
    config = engine_config(engine)
    completion = stub_completion(engine) if selftest else None
    total = len(scenarios) * repeats
    done = 0
    for scenario_name, snapshot in scenarios:
        report = diagnose(snapshot)
        for attempt in range(repeats):
            done += 1
            stamp = time.strftime("%H:%M:%S")
            print(f"[{stamp}] {done}/{total} {engine['label']} :: {scenario_name} "
                  f"run {attempt + 1}/{repeats} ...", flush=True)
            row = {"engine": engine["label"], "scenario": scenario_name, "run": attempt + 1}
            started = time.perf_counter()
            try:
                outcome = LLMEngine(config, completion=completion).analyze(
                    report.snapshot, report.findings, allow_remote=True)
                usage = outcome.get("usage") or {}
                advice = outcome["advice"]
                row.update(ok=True, latency_s=round(time.perf_counter() - started, 3),
                           input_chars=outcome["input_chars"], system_chars=outcome["system_chars"],
                           usage=usage, cost_usd=outcome.get("cost_usd"),
                           returned_model=outcome.get("returned_model") or outcome.get("model"),
                           advice={"summary_chars": len(advice.get("summary", "")),
                                   "hypotheses": len(advice.get("hypotheses", [])),
                                   "risks": len(advice.get("risks", [])),
                                   "questions": len(advice.get("questions", [])),
                                   "sources": len(advice.get("sources", [])),
                                   "rules": len(advice.get("rules", {}).get("rules", []))},
                           findings=len(report.findings))
                print(f"[{time.strftime('%H:%M:%S')}]   OK {row['latency_s']}s | tokens "
                      f"{usage.get('prompt_tokens', '-')}/{usage.get('completion_tokens', '-')}"
                      f" (reasoning {usage.get('reasoning_tokens', '-')}) | rules "
                      f"{row['advice']['rules']} | model {row['returned_model']}", flush=True)
            except Exception as exc:
                detail = type(exc).__name__
                if isinstance(exc, Exception) and str(exc):
                    detail = f"{type(exc).__name__}: {str(exc)[:160]}"
                row.update(ok=False, latency_s=round(time.perf_counter() - started, 3),
                           error=detail, findings=len(report.findings))
                print(f"[{time.strftime('%H:%M:%S')}]   FAIL {row['latency_s']}s | {detail}", flush=True)
            results.append(row)
    return results


def summarize(results: list[dict], pricing: dict[str, tuple[float, float]]) -> list[dict]:
    summary = []
    for engine in ENGINES:
        rows = [r for r in results if r["engine"] == engine["label"]]
        if not rows:
            continue
        ok_rows = [r for r in rows if r.get("ok")]
        latencies = sorted(r["latency_s"] for r in ok_rows) or [0.0]
        prompt = [r.get("usage", {}).get("prompt_tokens", 0) for r in ok_rows]
        completion_tokens = [r.get("usage", {}).get("completion_tokens", 0) for r in ok_rows]
        price = pricing.get(engine["price_ref"])
        estimated = None
        if price:
            estimated = round(sum(prompt) * price[0] + sum(completion_tokens) * price[1], 6)
        summary.append({"engine": engine["label"], "runs": len(rows), "ok": len(ok_rows),
                        "ok_rate": round(len(ok_rows) / len(rows), 3),
                        "latency_mean_s": round(statistics.mean(latencies), 3) if ok_rows else None,
                        "latency_max_s": latencies[-1] if ok_rows else None,
                        "prompt_tokens_total": sum(prompt), "completion_tokens_total": sum(completion_tokens),
                        "reported_cost_usd": round(sum(r["cost_usd"] for r in ok_rows if r.get("cost_usd") is not None), 6) or None,
                        "estimated_cost_usd_pricebook": estimated,
                        "price_ref": engine["price_ref"]})
    return summary


def markdown_report(results: list[dict], summary: list[dict]) -> str:
    lines = ["# LLM advisory benchmark", "",
             "| engine | runs | ok | latency mean/max [s] | prompt tok | completion tok | reported $ | est. $ |",
             "|---|---|---|---|---|---|---|---|"]
    for row in summary:
        lines.append(f"| {row['engine']} | {row['runs']} | {row['ok']} | "
                     f"{row['latency_mean_s']}/{row['latency_max_s']} | {row['prompt_tokens_total']} | "
                     f"{row['completion_tokens_total']} | {row['reported_cost_usd']} | "
                     f"{row['estimated_cost_usd_pricebook']} |")
    lines += ["", "## Single runs", "",
              "| engine | scenario | ok | latency [s] | usage | error |",
              "|---|---|---|---|---|---|"]
    for r in results:
        usage = r.get("usage") or {}
        usage_text = f"{usage.get('prompt_tokens', '-')}/{usage.get('completion_tokens', '-')}"
        lines.append(f"| {r['engine']} | {r['scenario']} | {r['ok']} | {r['latency_s']} | {usage_text} | {r.get('error', '')} |")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeats", type=int, default=2)
    parser.add_argument("--engines", default=",".join(e["label"] for e in ENGINES),
                        help="comma-separated engine labels")
    parser.add_argument("--selftest", action="store_true",
                        help="stub completions; no network, no keys, no provider cost")
    parser.add_argument("--output", default="test-results/llm-benchmark.json")
    parser.add_argument("--markdown", default="test-results/llm-benchmark.md")
    args = parser.parse_args()

    selected = [e for e in ENGINES if e["label"] in set(args.engines.split(","))]
    if not selected:
        parser.error("no matching engine labels")

    scenarios = file_scenarios() + twin_scenarios()
    results = []
    skipped = []
    for engine in selected:
        if not args.selftest and not os.environ.get(engine["key_env"]):
            skipped.append(f"{engine['label']}: missing {engine['key_env']}")
            continue
        print(f"== engine {engine['label']}: {len(scenarios)} scenariuszy x {args.repeats} "
              f"= {len(scenarios) * args.repeats} przebiegów"
              f"{' (selftest, bez sieci)' if args.selftest else ''}", flush=True)
        results += run_engine(engine, scenarios, args.repeats, args.selftest)

    pricing = {} if args.selftest else openrouter_pricing()
    summary = summarize(results, pricing)
    payload = {"generated_at": utcnow().isoformat(), "repeats": args.repeats, "selftest": args.selftest,
               "scenarios": [name for name, _ in scenarios], "skipped": skipped,
               "pricing_source": None if args.selftest else OPENROUTER_MODELS_URL,
               "summary": summary, "runs": results,
               "providers": {e["label"]: provider_info(engine_config(e)) for e in selected}}
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    markdown = Path(args.markdown)
    markdown.parent.mkdir(parents=True, exist_ok=True)
    markdown.write_text(markdown_report(results, summary), encoding="utf-8")
    print(markdown_report(results, summary))
    for line in skipped:
        print(f"SKIPPED {line}")
    if skipped and not results:
        print("No engine could run; set DEEPSEEK_API_KEY and/or OPENROUTER_API_KEY.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
