"""Public high-level offline diagnostic API."""
from __future__ import annotations

from pathlib import Path

from .dsl import RuleEngine, build_plan, load_rules
from .models import DiagnosticReport, RuleSet, Snapshot
from .normalizer import normalize
from .offline import triage
from .sources import for_refs
from .tools import default_registry


def diagnose(snapshot: Snapshot, rules: RuleSet | None = None, *, rules_path: Path | None = None) -> DiagnosticReport:
    """Normalize and diagnose; this function NEVER performs network/process/file writes."""
    normalized = normalize(snapshot)
    rule_set = rules or load_rules(rules_path, validate_tool=default_registry().validate)
    findings, warnings = RuleEngine(rule_set).diagnose(normalized)
    normalized.warnings.extend(warnings)
    plan = build_plan(normalized, findings, normalized.warnings)
    refs = [ref for finding in findings for ref in finding.docs_refs]
    return DiagnosticReport(snapshot=normalized, findings=findings, plan=plan, sources=for_refs(refs), offline=triage(normalized))
