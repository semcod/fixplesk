from __future__ import annotations

import json

import pytest

from fixplesk.diagnostics import diagnose
from fixplesk.dsl import RuleEngine, get_path, load_rules, matches, render
from fixplesk.errors import RuleError
from fixplesk.models import Event, Snapshot
from fixplesk.tools import default_registry


def rules_for(when, steps=None):
    return load_rules(text=json.dumps({"rules": [{"id": "test_rule", "when": when,
                          "then": {"steps": steps or [{"suggest": {"text": "Sprawdź {{domain.name}}"}}]}}]}),
                      validate_tool=default_registry().validate)


@pytest.mark.parametrize("op,expected,wanted", [("eq", 4, True), ("ne", 4, False), ("in", [3, 4], True),
    ("not_in", [5], True), ("gt", 3, True), ("gte", 4, True), ("lt", 5, True), ("lte", 4, True), ("exists", True, True)])
def test_comparisons(op, expected, wanted):
    assert matches({"config.x": {op: expected}}, {"config": {"x": 4}}) is wanted


@pytest.mark.parametrize("op,expected", [("ne", 4), ("not_in", [5]), ("eq", None), ("gt", 0)])
def test_missing_does_not_match(op, expected):
    assert not matches({"config.x": {op: expected}}, {})


def test_booleans_are_not_integer():
    assert not matches({"config.x": True}, {"config": {"x": 1}})


def test_versions_projection_and_logic():
    assert matches({"config.php": {"version": ">=8.1,<8.4"}}, {"config": {"php": "8.2.3"}})
    assert get_path({"plugins": [{"name": "a"}, {"name": "b"}]}, "plugins.name") == ["a", "b"]
    assert matches({"all": [{"config.x": 1}, {"not": {"config.y": {"exists": True}}}]}, {"config": {"x": 1}})


def test_same_event_conditions():
    snapshot = Snapshot(domain="example.com", tenant_id="a", events=[
        Event(id="1", pattern="AH01075", source="a", message="x"),
        Event(id="2", pattern="HTTP_503", source="a", code="503", message="y")])
    rules = rules_for({"error.pattern": "AH01075", "error.code": "503"})
    assert RuleEngine(rules).diagnose(snapshot)[0] == []
    snapshot.events[0].code = "503"
    assert len(RuleEngine(rules).diagnose(snapshot)[0]) == 1


def test_any_without_events():
    snapshot = Snapshot(domain="example.com", tenant_id="a", wordpress={"debug_mode": True})
    rules = rules_for({"any": [{"error.pattern": "PHP_FATAL"}, {"wordpress.debug_mode": True}]})
    assert len(RuleEngine(rules).diagnose(snapshot)[0]) == 1


def test_templates():
    assert render("{{ wp.instance_id }}", {"wp": {"instance_id": 3}}) == 3
    assert render("Hej {{domain.name}}", {"domain": {"name": "example.com"}}) == "Hej example.com"
    for text in ["{{ domain.nope }}", "{{ domain.__class__ }}", "{{ 7*7 }}", "{% include 'x' %}"]:
        with pytest.raises(RuleError):
            render(text, {"domain": {}})


@pytest.mark.parametrize("text", ["!!python/object/apply:os.system ['id']", "rules: []\nrules: []", "rules: &x []\nfoo: *x", "1: a", "rules: no", "rules: ["])
def test_malformed_and_unsafe_yaml(text):
    with pytest.raises(RuleError):
        load_rules(text=text)


@pytest.mark.parametrize("when", [{}, {"x.y": 1}, {"config.__dict__": 1}, {"any": []}, {"config.x": {"regex": "x"}}, {"config.x": {"exists": "true"}}, {"config.x": {"version": "notaversion!"}}])
def test_bad_conditions(when):
    with pytest.raises(RuleError):
        rules_for(when)


def test_tool_allowlist():
    with pytest.raises(RuleError):
        rules_for({"config.x": 1}, [{"call_tool": "shell.exec", "args": {"cmd": "id"}}])
    with pytest.raises(RuleError):
        rules_for({"config.x": 1}, [{"call_tool": "wp_cli.plugin_update", "args": {"plugin": "a", "shell": "id"}}])


def test_missing_template_warns_no_action():
    snapshot = Snapshot(domain="example.com", tenant_id="a", wordpress={"debug_mode": True})
    rules = rules_for({"wordpress.debug_mode": True}, [{"verify": {"check": "socket_exists", "path": "{{domain.php_fpm_socket}}"}}])
    findings, warnings = RuleEngine(rules).diagnose(snapshot)
    assert findings[0].steps == [] and warnings


def test_shipped_rules_are_non_mutating():
    registry = default_registry()
    rules = load_rules(validate_tool=registry.validate)
    assert len(rules.rules) == 32
    for rule in rules.rules:
        for step in rule.then.steps:
            if step.call_tool:
                assert not registry.get(step.call_tool).mutating
