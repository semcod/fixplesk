"""Local, evidence-led differential diagnosis. No processes, network or LLM calls.

A matching log signature selects a runbook, not a repair. Boolean facts are explicit,
tenant-scoped and time-bounded. UNKNOWN is deliberately different from FALSE.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from datetime import datetime
from functools import lru_cache
from importlib.resources import files
from typing import Any, Literal

import yaml
from pydantic import Field, StrictBool, field_validator, model_validator

from .errors import AuthorizationError
from .models import Model, Plan, Snapshot, Step, Suggestion, domain_name, utcnow
from .security import redact

FactState = Literal["true", "false", "unknown", "stale", "conflict"]


class Fact(Model):
    key: str = Field(pattern=r"^[a-z][a-z0-9_.]{0,95}$")
    value: StrictBool | None = None
    source: str = Field(min_length=1, max_length=300)
    observed_at: datetime
    ttl_seconds: int = Field(default=900, ge=1, le=86400)
    error: Literal["none", "unavailable", "permission_denied", "timeout"] = "none"

    _aware = field_validator("observed_at")(Snapshot.aware.__func__)


class EvidenceBundle(Model):
    schema_version: Literal[1] = 1
    domain: str
    tenant_id: str = Field(min_length=1, max_length=128)
    subscription_id: str | None = None
    facts: list[Fact] = Field(default_factory=list, max_length=1000)

    _domain = field_validator("domain")(domain_name)


class CheckDefinition(Model):
    id: str = Field(pattern=r"^[a-z][a-z0-9_.]{0,95}$")
    question: str = Field(min_length=1, max_length=1600)
    collect: str = Field(min_length=1, max_length=2400)
    expected: str = Field(min_length=1, max_length=1600)
    cost: int = Field(default=1, ge=1, le=10)
    warning: str = ""


class ProcedureStep(Model):
    title: str
    action: str
    validates: str
    on_failure: str


class Hypothesis(Model):
    id: str = Field(pattern=r"^[a-z][a-z0-9_.]{0,95}$")
    title: str
    requires: dict[str, StrictBool] = Field(min_length=1, max_length=25)
    why: str
    repair: str
    rollback: str
    stop: str


class Runbook(Model):
    id: str = Field(pattern=r"^[a-z][a-z0-9_.]{0,95}$")
    title: str
    patterns: list[str] = Field(min_length=1, max_length=30)
    priority: int = Field(default=50, ge=1, le=100)
    summary: str
    steps: list[ProcedureStep] = Field(min_length=3, max_length=12)
    hypotheses: list[Hypothesis] = Field(min_length=1, max_length=12)
    never: list[str] = Field(min_length=1, max_length=12)
    docs_refs: list[str] = Field(min_length=1)


class RunbookCatalogue(Model):
    schema_version: Literal[1] = 1
    reviewed_on: str
    checks: list[CheckDefinition] = Field(min_length=1, max_length=200)
    runbooks: list[Runbook] = Field(min_length=1, max_length=100)

    @model_validator(mode="after")
    def valid_references(self) -> RunbookCatalogue:
        ids = [c.id for c in self.checks]
        books = [r.id for r in self.runbooks]
        if len(set(ids)) != len(ids) or len(set(books)) != len(books):
            raise ValueError("Powtórzone ID katalogu offline")
        for book in self.runbooks:
            hids = [h.id for h in book.hypotheses]
            if len(set(hids)) != len(hids):
                raise ValueError("Powtórzone ID hipotezy")
            for h in book.hypotheses:
                if set(h.requires) - set(ids):
                    raise ValueError("Hipoteza odwołuje się do nieznanej kontroli")
        return self


@lru_cache(maxsize=1)
def _bundled_catalogue() -> RunbookCatalogue:
    # Only shipped, reviewed data is cached. Never cache tenant facts or decisions.
    raw = files("fixplesk").joinpath("data/runbooks.yml").read_text(encoding="utf-8")
    return RunbookCatalogue.model_validate(yaml.safe_load(raw))


def load_runbooks() -> RunbookCatalogue:
    # Return a defensive copy: one caller cannot modify another caller's rules.
    return _bundled_catalogue().model_copy(deep=True)


def fact_state(facts: list[Fact], key: str, now: datetime) -> dict[str, Any]:
    Snapshot.aware(now)
    records = [f for f in facts if f.key == key]
    fresh = [f for f in records if 0 <= (now - f.observed_at).total_seconds() <= f.ttl_seconds]
    # A failed current observation cannot be silently discarded in favour of old success.
    invalid = [f for f in fresh if f.error != "none" or f.value is None]
    values = {f.value for f in fresh if f.error == "none" and f.value is not None}
    if len(values) > 1:
        state: FactState = "conflict"
    elif invalid:
        state = "unknown"
    elif len(values) == 1:
        state = "true" if True in values else "false"
    else:
        state = "stale" if records and not fresh else "unknown"
    return {"key": key, "state": state, "sources": sorted({redact(f.source) for f in records}),
            "records": len(records), "fresh_records": len(fresh),
            "note": "Deklaracje źródeł są dowodami wejściowymi, nie podpisanym uprawnieniem ani testem wykonanym przez analizator."}


def triage(snapshot: Snapshot, evidence: EvidenceBundle | None = None, *,
           now: datetime | None = None, catalogue: RunbookCatalogue | None = None) -> dict[str, Any]:
    """Deterministic for the same snapshot, evidence, catalogue and explicit clock."""
    from .normalizer import normalize
    normalized = normalize(snapshot)
    now = now or utcnow()
    Snapshot.aware(now)
    if evidence is not None and (evidence.domain, evidence.tenant_id, evidence.subscription_id) != (
        snapshot.domain, snapshot.tenant_id, snapshot.subscription_id
    ):
        raise AuthorizationError("Dowody offline należą do innej domeny, konta lub subskrypcji")
    facts = evidence.facts if evidence else []
    cat = catalogue or load_runbooks()
    checks = {c.id: c for c in cat.checks}
    patterns = {e.pattern for e in normalized.events}
    matching = sorted((r for r in cat.runbooks if patterns.intersection(r.patterns)),
                      key=lambda r: (-r.priority, r.id))
    missing: Counter[str] = Counter()
    missing_priority: dict[str, int] = {}
    rows = []
    for book in matching:
        hypotheses = []
        for h in book.hypotheses:
            trace = []
            for key, expected in h.requires.items():
                state = fact_state(facts, key, now)
                wanted = "true" if expected else "false"
                verdict = "matched" if state["state"] == wanted else (
                    "contradicted" if state["state"] in {"true", "false"} else "missing")
                trace.append({**state, "expected": expected, "verdict": verdict})
            blocked = any(t["verdict"] == "contradicted" for t in trace)
            unresolved = [t["key"] for t in trace if t["verdict"] == "missing"]
            matched = sum(t["verdict"] == "matched" for t in trace)
            status = "contradicted" if blocked else "needs_evidence" if unresolved else "supported_by_supplied_evidence"
            if not blocked:
                for key in unresolved:
                    missing[key] += 1
                    missing_priority[key] = max(missing_priority.get(key, 0), book.priority)
            hypotheses.append({**h.model_dump(), "status": status, "trace": trace,
                               "coverage": {"matched": matched, "required": len(trace),
                                            "not_a_probability": True}})
        hypotheses.sort(key=lambda h: (h["status"] == "contradicted",
                                       h["status"] != "supported_by_supplied_evidence",
                                       -h["coverage"]["matched"], h["id"]))
        rows.append({**book.model_dump(exclude={"hypotheses"}), "hypotheses": hypotheses,
                     "matched_patterns": sorted(patterns.intersection(book.patterns)),
                     "evidence_ids": [e.id for e in normalized.events if e.pattern in book.patterns],
                     "changes_authorized": False})
    next_checks = []
    for key in sorted(missing, key=lambda k: (-missing_priority[k], -missing[k] / checks[k].cost, k)):
        next_checks.append({**checks[key].model_dump(), "state": fact_state(facts, key, now)["state"],
                            "unblocks_hypotheses": missing[key], "priority": missing_priority[key],
                            "performed": False})
    cat_digest = hashlib.sha256(cat.model_dump_json().encode()).hexdigest()
    return {
        "schema_version": 1, "mode": "offline_triage", "domain": normalized.domain,
        "tenant_id": normalized.tenant_id, "subscription_id": normalized.subscription_id,
        "evaluated_at": now.isoformat(), "catalogue_sha256": cat_digest,
        "input_sha256": hashlib.sha256(json.dumps({"snapshot": snapshot.model_dump(mode="json"),
            "evidence": evidence.model_dump(mode="json") if evidence else None}, sort_keys=True).encode()).hexdigest(),
        "llm_used": False, "network_calls": 0, "processes_started": 0, "mutations": 0,
        "runbooks": rows, "next_checks": next_checks,
        "unmatched_patterns": sorted(patterns - {p for r in matching for p in r.patterns}),
        "notice": "Objaw wybiera procedurę, nie zmianę. Brak dowodu to UNKNOWN, nie FALSE. "
                  "SUPPORTED potwierdza warunki zadeklarowane w pliku, nie prawdę o serwerze. "
                  "Brak dopasowań nie potwierdza zdrowia. Analizator nie przyznaje uprawnień.",
        "failure_policy": {
            "missing_llm": "Kontynuuj lokalne reguły i procedury; nie obniżaj wymagań dowodowych.",
            "unknown_or_conflicting_evidence": "Zbieraj wskazane odczyty; bez napraw na podstawie przypuszczeń.",
            "write_timeout": "needs_recovery; bez retry i automatycznego rollbacku przy nieznanym wyniku.",
            "rollback_conflict": "STOP; nie nadpisuj zmian innego operatora.",
        },
    }


def advisory_plan(snapshot: Snapshot, report: dict[str, Any]) -> Plan:
    """Export explanation-only DSL. Intentionally cannot introduce a write tool."""
    if (report.get("domain"), report.get("tenant_id"), report.get("subscription_id")) != (
        snapshot.domain, snapshot.tenant_id, snapshot.subscription_id
    ):
        raise AuthorizationError("Raport offline nie pasuje do snapshotu")
    steps = []
    for book in report["runbooks"]:
        for item in book["steps"]:
            steps.append(Step(suggest=Suggestion(text=f"{item['title']}: {item['action']} "
                f"Walidacja: {item['validates']} Błąd: {item['on_failure']}", docs=book["docs_refs"]),
                rationale=book["summary"]))
    return Plan(domain=snapshot.domain, tenant_id=snapshot.tenant_id,
                subscription_id=snapshot.subscription_id, origin="rules", steps=steps[:200],
                warnings=["Plan opisowy: same sugestie, bez komend i bez zatwierdzonej naprawy. "
                          "Pełne rozgałęzienia i rollback znajdują się w raporcie triage."])


def render_triage(data: dict[str, Any]) -> str:
    def safe(value: Any) -> str:
        return re.sub(r"([\\`*_[\]<>#|])", r"\\\1", str(redact(value)))
    lines = ["# fixplesk — diagnostyka różnicowa bez LLM", "",
             f"Domena: {safe(data['domain'])}; konto: {safe(data['tenant_id'])}.",
             "Sieć: 0. Procesy: 0. Zmiany: 0. Walidacja serwera: NIE WYKONANO.", "", data["notice"], ""]
    for book in data["runbooks"]:
        lines += [f"## {book['id']} — {book['title']}", "", book["summary"],
                  "Objawy: " + ", ".join(book["matched_patterns"]), ""]
        for n, step in enumerate(book["steps"], 1):
            lines += [f"### Krok {n}: {step['title']}", step["action"],
                      "Walidacja: " + step["validates"], "Gdy nie działa: " + step["on_failure"], ""]
        for h in book["hypotheses"]:
            lines += [f"### Hipoteza: {h['title']} [{h['status']}]", "Uzasadnienie: " + h["why"]]
            for t in h["trace"]:
                lines.append(f"{t['key']}: {t['state'].upper()}; wymagane {t['expected']}; "
                             f"wynik {t['verdict']}; źródła: {safe(', '.join(t['sources']) or 'brak')}.")
            lines += ["Warunkowa naprawa (bez wykonania): " + h["repair"],
                      "Rollback: " + h["rollback"], "STOP: " + h["stop"], ""]
        lines += ["Zabronione skróty: " + "; ".join(book["never"]),
                  "Referencje katalogu: " + ", ".join(book["docs_refs"]), ""]
    lines += ["## Następne odczyty, bez dublowania", ""]
    for n, check in enumerate(data["next_checks"], 1):
        lines += [f"{n}. {check['question']} [{check['state']}]", check["collect"],
                  "Oczekiwany dowód: " + check["expected"],
                  f"Dotyczy {check['unblocks_hypotheses']} hipotez; koszt względny {check['cost']}/10."]
        if check["warning"]:
            lines.append("Uwaga: " + check["warning"])
    if data["unmatched_patterns"]:
        lines += ["", "Brak procedury dla: " + safe(", ".join(data["unmatched_patterns"]))]
    return "\n".join(lines) + "\n"
