"""Evidence graph: relationships, not a claim of statistically established causality."""
from __future__ import annotations

import hashlib
import json
from typing import Any

from .models import DiagnosticReport


def correlation_graph(report: DiagnosticReport) -> dict[str, Any]:
    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, str]] = []

    def node(kind: str, key: str, label: str, **extra: Any) -> str:
        identifier = kind + ':' + hashlib.sha256(key.encode()).hexdigest()[:16]
        nodes[identifier] = {"id": identifier, "kind": kind, "label": label, **extra}
        return identifier

    def edge(source: str, target: str, relation: str) -> None:
        value = {"source": source, "target": target, "relation": relation}
        if value not in edges:
            edges.append(value)

    domain = node("Domain", report.snapshot.domain, report.snapshot.domain)
    wp = node("WpInstance", report.snapshot.domain, "WordPress " + str(report.snapshot.wordpress.get("core_version", "unknown")))
    edge(domain, wp, "hosts")
    for key, value in sorted(report.snapshot.plesk.items()):
        if isinstance(value, (str, int, bool, float)):
            config = node("Config", key + str(value), f"{key}={value}")
            edge(domain, config, "configured_with")
    event_ids = {}
    for event in report.snapshot.events:
        event_ids[event.id] = node("Error", event.id, event.pattern, count=event.count, severity=event.severity)
        edge(wp, event_ids[event.id], "observed")
    for finding in report.findings:
        rule = node("Rule", finding.rule_id, finding.title, severity=finding.severity)
        edge(domain, rule, "matches")
        for event_id in finding.event_ids:
            if event_id in event_ids:
                edge(event_ids[event_id], rule, "evidence_for")
        for step in finding.steps:
            if step.call_tool:
                tool = node("Tool", step.call_tool, step.call_tool)
                edge(rule, tool, "proposes")
    return {"schema_version": 1, "domain": report.snapshot.domain,
            "notice": "Relacje diagnostyczne, nie dowód przyczynowości ani lista wykonanych operacji.",
            "nodes": list(nodes.values()), "edges": edges}


def to_dot(graph: dict[str, Any]) -> str:
    q = lambda value: json.dumps(value, ensure_ascii=False)
    lines = ['digraph fixplesk {', '  rankdir=LR;']
    for node in graph["nodes"]:
        lines.append(f'  {q(node["id"])} [label={q(node["kind"] + ": " + node["label"])}];')
    for edge in graph["edges"]:
        lines.append(f'  {q(edge["source"])} -> {q(edge["target"])} [label={q(edge["relation"])}];')
    return "\n".join(lines + ['}']) + "\n"
