"""A finite declarative language: no eval, Python, shell, Jinja or user regex."""
from __future__ import annotations

import json
import re
from importlib.resources import files
from pathlib import Path
from typing import Any, Callable

import yaml
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version
from pydantic import ValidationError

from .errors import RuleError
from .models import Finding, Plan, RuleSet, Snapshot, Step

MISSING = object()
ROOTS = {"domain", "config", "plesk", "wordpress", "wp", "error", "events", "observations"}
OPS = {"eq", "ne", "in", "not_in", "contains", "exists", "gt", "gte", "lt", "lte", "version"}
FIELD = re.compile(r"^[a-z][a-zA-Z0-9_]*(?:\.[a-zA-Z][a-zA-Z0-9_]*){0,7}$")
TEMPLATE = re.compile(r"{{\s*([a-zA-Z][a-zA-Z0-9_.]*)\s*}}")


class UniqueSafeLoader(yaml.SafeLoader):
    """Reject duplicate keys and aliases; no YAML object construction or alias bombs."""
    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.AliasEvent):
            raise RuleError("Aliasy YAML są niedozwolone w DSL")
        return super().compose_node(parent, index)


def _mapping(loader: UniqueSafeLoader, node: Any, deep: bool = False) -> dict[str, Any]:
    output = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if not isinstance(key, str) or key in output:
            raise RuleError("Klucze YAML muszą być unikalnymi napisami")
        output[key] = loader.construct_object(value_node, deep=deep)
    return output


UniqueSafeLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping)


def _structure(value: Any, depth: int = 0, budget: list[int] | None = None) -> None:
    budget = budget if budget is not None else [0]
    budget[0] += 1
    if depth > 24 or budget[0] > 30_000:
        raise RuleError("Przekroczona złożoność DSL")
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str):
                raise RuleError("Klucz DSL musi być napisem")
            _structure(v, depth + 1, budget)
    elif isinstance(value, list):
        for item in value:
            _structure(item, depth + 1, budget)
    elif value is not None and not isinstance(value, (str, bool, int, float)):
        raise RuleError("DSL przyjmuje wyłącznie wartości zgodne z JSON")


def _path(path: str) -> None:
    if not FIELD.fullmatch(path) or path.split(".")[0] not in ROOTS or "__" in path:
        raise RuleError(f"Niedozwolona ścieżka DSL: {path[:100]}")


def validate_condition(condition: dict[str, Any], depth: int = 0) -> None:
    if not isinstance(condition, dict) or not condition or depth > 12:
        raise RuleError("Warunek musi być niepustym obiektem o głębokości <= 12")
    for field, expected in condition.items():
        if field in {"all", "any"}:
            if not isinstance(expected, list) or not expected or len(expected) > 100:
                raise RuleError("all/any wymaga 1–100 warunków")
            for item in expected:
                validate_condition(item, depth + 1)
        elif field == "not":
            validate_condition(expected, depth + 1)
        else:
            _path(field)
            if isinstance(expected, dict):
                if not expected or set(expected) - OPS:
                    raise RuleError("Nieznany operator DSL")
                for op, value in expected.items():
                    if op in {"in", "not_in"} and not isinstance(value, list):
                        raise RuleError("in/not_in wymaga listy")
                    if op == "exists" and not isinstance(value, bool):
                        raise RuleError("exists wymaga true/false")
                    if op == "version":
                        try:
                            SpecifierSet(value)
                        except (InvalidSpecifier, TypeError) as exc:
                            raise RuleError("Niepoprawny zakres wersji") from exc


def get_path(data: Any, path: str) -> Any:
    parts = path.split(".")
    def walk(value: Any, remaining: list[str]) -> Any:
        if not remaining:
            return value
        if isinstance(value, list):
            found = [walk(item, remaining) for item in value]
            return [x for x in found if x is not MISSING]
        if not isinstance(value, dict) or remaining[0] not in value:
            return MISSING
        return walk(value[remaining[0]], remaining[1:])
    return walk(data, parts)


def _compare(actual: Any, op: str, expected: Any) -> bool:
    if op == "exists":
        return (actual is not MISSING and actual is not None) is expected
    if actual is MISSING:
        return False  # Missing data never satisfies ne/not_in by accident.
    if isinstance(actual, list) and op not in {"contains", "eq", "ne"}:
        matches = [_compare(item, op, expected) for item in actual]
        return all(matches) if op == "not_in" else any(matches)
    try:
        if op == "eq":
            return actual == expected and (not isinstance(expected, bool) or isinstance(actual, bool))
        if op == "ne":
            return not _compare(actual, "eq", expected)
        if op == "in":
            return actual in expected
        if op == "not_in":
            return actual not in expected
        if op == "contains":
            return isinstance(actual, (list, str, dict)) and expected in actual
        if op == "version":
            return Version(str(actual)) in SpecifierSet(expected)
        if op == "gt":
            return actual > expected
        if op == "gte":
            return actual >= expected
        if op == "lt":
            return actual < expected
        if op == "lte":
            return actual <= expected
    except (TypeError, ValueError, InvalidVersion):
        return False
    return False


def matches(condition: dict[str, Any], context: dict[str, Any]) -> bool:
    for field, expected in condition.items():
        if field == "all":
            value = all(matches(x, context) for x in expected)
        elif field == "any":
            value = any(matches(x, context) for x in expected)
        elif field == "not":
            value = not matches(expected, context)
        else:
            actual = get_path(context, field)
            comparisons = expected if isinstance(expected, dict) else {"eq": expected}
            value = all(_compare(actual, op, val) for op, val in comparisons.items())
        if not value:
            return False
    return True


def render(value: Any, context: dict[str, Any]) -> Any:
    if isinstance(value, list):
        return [render(x, context) for x in value]
    if isinstance(value, dict):
        return {k: render(v, context) for k, v in value.items()}
    if not isinstance(value, str):
        return value
    def resolve(path: str) -> Any:
        _path(path)
        found = get_path(context, path)
        if found is MISSING or found is None or isinstance(found, (dict, list)):
            raise RuleError(f"Brak skalarnej wartości szablonu: {path}")
        return found
    match = TEMPLATE.fullmatch(value)
    if match:
        return resolve(match.group(1))
    text = TEMPLATE.sub(lambda m: str(resolve(m.group(1))), value)
    if "{{" in text or "}}" in text or "{%" in text:
        raise RuleError("Niedozwolone wyrażenie szablonu")
    return text


def load_rules(path: Path | None = None, *, text: str | None = None,
               validate_tool: Callable[[str, dict[str, Any], bool], None] | None = None) -> RuleSet:
    if text is None:
        if path:
            if path.stat().st_size > 512_000:
                raise RuleError("Plik DSL przekracza 512 KB")
            text = path.read_text(encoding="utf-8")
        else:
            text = files("fixplesk").joinpath("data/rules.yml").read_text(encoding="utf-8")
    if len(text.encode()) > 512_000:
        raise RuleError("DSL przekracza 512 KB")
    try:
        data = yaml.load(text, Loader=UniqueSafeLoader)
        _structure(data)
        rules = RuleSet.model_validate(data)
        for rule in rules.rules:
            validate_condition(rule.when)
            for step in rule.then.steps:
                if step.call_tool and validate_tool:
                    validate_tool(step.call_tool, step.args, True)
        return rules
    except (yaml.YAMLError, ValidationError, RecursionError) as exc:
        raise RuleError(f"Nieprawidłowy dokument reguł ({type(exc).__name__})") from exc


def context_for(snapshot: Snapshot) -> dict[str, Any]:
    return {"domain": {"name": snapshot.domain, "php_fpm_socket": snapshot.plesk.get("php_fpm_socket")},
            "config": snapshot.plesk, "plesk": snapshot.plesk,
            "wordpress": snapshot.wordpress, "wp": snapshot.wordpress,
            "events": [e.model_dump() for e in snapshot.events],
            "observations": snapshot.observations}


def _uses_error(condition: Any) -> bool:
    if isinstance(condition, dict):
        return any(k.startswith("error.") or _uses_error(v) for k, v in condition.items())
    if isinstance(condition, list):
        return any(_uses_error(x) for x in condition)
    return False


class RuleEngine:
    def __init__(self, rules: RuleSet):
        self.rules = rules

    def diagnose(self, snapshot: Snapshot) -> tuple[list[Finding], list[str]]:
        context = context_for(snapshot)
        findings, warnings = [], []
        for rule in self.rules.rules:
            if not rule.enabled:
                continue
            # All error.* predicates bind to the SAME event; no accidental cross-line join.
            candidates = (snapshot.events or [None]) if _uses_error(rule.when) else [None]
            contexts = [(event, {**context, "error": event.model_dump() if event else {}})
                        for event in candidates]
            matched = [(event, ctx) for event, ctx in contexts if matches(rule.when, ctx)]
            if not matched:
                continue
            resolved_steps: list[Step] = []
            seen_steps: set[str] = set()
            for _, ctx in matched:
                try:
                    for step in rule.then.steps:
                        rendered = render(step.model_dump(exclude_none=True), ctx)
                        fingerprint = json.dumps(rendered, sort_keys=True)
                        if fingerprint not in seen_steps:
                            resolved_steps.append(Step.model_validate(rendered))
                            seen_steps.add(fingerprint)
                except (RuleError, ValidationError) as exc:
                    warnings.append(f"Reguła {rule.id}: pominięto krok bez wymaganych danych ({type(exc).__name__})")
            findings.append(Finding(rule_id=rule.id, title=rule.title, severity=rule.severity,
                                    description=rule.description, event_ids=[e.id for e, _ in matched if e],
                                    docs_refs=rule.docs_refs, steps=resolved_steps))
        priority = {"critical": 0, "error": 1, "warning": 2, "info": 3}
        findings.sort(key=lambda f: (priority[f.severity], f.rule_id))
        return findings, warnings


def build_plan(snapshot: Snapshot, findings: list[Finding], warnings: list[str] | None = None) -> Plan:
    steps: list[Step] = []
    # Preserve order, including repeated verification and maintenance transitions.
    # Deduplicating arbitrary actions across rules could break a valid sequence.
    for finding in findings:
        steps.extend(finding.steps)
    return Plan(domain=snapshot.domain, tenant_id=snapshot.tenant_id,
                subscription_id=snapshot.subscription_id, findings=findings,
                steps=steps, warnings=warnings or [])
