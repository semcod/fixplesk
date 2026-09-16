"""Pure offline evaluation. No scanner, network, SQL, shell, LLM or Executor calls."""
from __future__ import annotations

import hashlib
import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from importlib.resources import files
from typing import Any

from .models import Policy, Runbook, SecurityBundle, freshness

AREAS = ("database", "mail", "process", "wordpress", "host", "vulnerability")
NOTICE = (
    "Analiza dostarczonych obserwacji, nie skan serwera ani dowód włamania. "
    "Walidacja schematu nie uwierzytelnia źródła. Brak dopasowań nie oznacza bezpieczeństwa. "
    "Nie wykonano komend, zapytań SQL, połączeń ani zmian."
)


def catalog() -> dict[str, Any]:
    data = json.loads(files("fixplesk").joinpath("data/security_catalog.json").read_text())
    books = [Runbook.model_validate(x) for x in data["runbooks"]]
    ids = [x.id for x in books]
    if len(ids) != len(set(ids)):
        raise ValueError("Powtórzona procedura bezpieczeństwa")
    sources = {x["id"] for x in data["sources"]}
    tools = {x["id"] for x in data["tools"]}
    for book in books:
        if set(book.source_ids) - sources or set(book.tools) - tools:
            raise ValueError("Nieznane źródło lub narzędzie procedury")
    return data


def _fid(rule: str, resource: str) -> str:
    suffix = hashlib.sha256(resource.encode()).hexdigest()[:12]
    return f"{rule}.{suffix}"


def _guidance(book: Runbook) -> dict[str, Any]:
    return {k: getattr(book, k) for k in
            ("checks", "steps", "validation", "rollback", "stop_conditions", "tools", "source_ids")}


def analyze(bundle: SecurityBundle, *, now: datetime | None = None,
            policy: Policy | None = None) -> dict[str, Any]:
    now = now or datetime.now(timezone.utc)
    if now.utcoffset() is None:
        raise ValueError("Czas oceny wymaga strefy czasowej")
    policy = policy or Policy()
    data = catalog()
    findings: list[dict[str, Any]] = []
    gaps: list[dict[str, Any]] = []
    facts: dict[tuple[str, str], list[Any]] = defaultdict(list)
    all_facts: dict[tuple[str, str], list[Any]] = defaultdict(list)
    assets = {a.id: a for a in bundle.assets}
    for obs in bundle.observations:
        all_facts[(obs.asset_ref, obs.fact)].append(obs)
        state = freshness(obs.observed_at, now, policy.observation_ttl_seconds)
        if state != "fresh" or obs.outcome in {"unknown", "error"}:
            gaps.append({"type": state if state != "fresh" else obs.outcome,
                         "evidence_id": obs.id, "asset_ref": obs.asset_ref})
        if state == "fresh":
            facts[(obs.asset_ref, obs.fact)].append(obs)
    conflicts: set[tuple[str, str]] = set()
    uncertain: set[tuple[str, str]] = set()
    for key, rows in facts.items():
        outcomes = {x.outcome for x in rows}
        if {"present", "absent"} <= outcomes:
            conflicts.add(key)
            gaps.append({"type": "conflict", "asset_ref": key[0], "fact": key[1],
                         "evidence_ids": [x.id for x in rows]})
        if outcomes & {"error", "unknown"}:
            # A current read failure must not be concealed by an earlier success.
            uncertain.add(key)
    for asset in bundle.assets:
        inv = freshness(asset.observed_at, now, policy.inventory_ttl_seconds)
        if inv != "fresh" or not asset.identity_verified:
            gaps.append({"type": "inventory_" + inv if inv != "fresh" else "identity_unverified",
                         "asset_ref": asset.id})
    for raw in data["runbooks"]:
        book = Runbook.model_validate(raw)
        for asset in bundle.assets:
            if asset.kind not in book.asset_kinds:
                continue
            rows: list[Any] = []
            missing: list[str] = []
            blocked = []
            for fact in book.required:
                key = (asset.id, fact)
                if key in conflicts or key in uncertain:
                    blocked.append(fact)
                present = [x for x in facts.get(key, []) if x.outcome == "present"]
                if not present:
                    missing.append(fact)
                rows.extend(present)
            # No indication at all: do not manufacture a finding.
            indicated = any(x.outcome == "present" for f in book.required
                            for x in all_facts.get((asset.id, f), []))
            if not indicated:
                continue
            correlation_ok = True
            if book.same_correlation:
                refs = [set(x.correlation_ref for x in rows if x.fact == f and x.correlation_ref)
                        for f in book.required]
                shared = set.intersection(*refs) if refs else set()
                correlation_ok = bool(shared)
                if shared:
                    chosen = sorted(shared)[0]
                    rows = [x for x in rows if x.correlation_ref == chosen]
            fresh_inventory = freshness(asset.observed_at, now, policy.inventory_ttl_seconds) == "fresh"
            status = ("supported_hypothesis" if not missing and not blocked and correlation_ok
                      and fresh_inventory and asset.identity_verified else "needs_evidence")
            findings.append({
                "id": _fid(book.id, asset.id), "runbook_id": book.id, "asset_ref": asset.id,
                "area": book.area, "title": book.title, "severity": book.severity,
                "status": status, "interpretation": book.interpretation,
                "evidence_ids": sorted({x.id for x in rows}), "missing_facts": missing,
                "blocked_facts": blocked, "correlation_satisfied": correlation_ok,
                "reason": "Warunki procedury spełnione w dostarczonym materiale; przyczyna wymaga kontroli."
                          if status == "supported_hypothesis" else
                          "Brak, konflikt, nieświeży odczyt, niepotwierdzona tożsamość lub brak korelacji.",
                "executable": False, **_guidance(book),
            })
    components = {c.id: c for c in bundle.components}
    vuln_groups: dict[tuple[str, str], list[Any]] = defaultdict(list)
    for v in bundle.vulnerabilities:
        vuln_groups[(v.component_ref, v.advisory_id)].append(v)
    for (component_id, advisory_id), group in vuln_groups.items():
        c = components[component_id]
        asset = assets[c.asset_ref]
        current = []
        reasons = []
        for v in group:
            if v.assessed_version != c.version:
                reasons.append("version_mismatch")
                continue
            if freshness(v.observed_at, now, policy.inventory_ttl_seconds) != "fresh":
                reasons.append("assessment_not_fresh")
                continue
            current.append(v)
        states = {v.assessment for v in current}
        negative = bool(states & {"not_affected", "fixed"})
        positive = "affected" in states
        # Do not silently override disagreeing sources, even with a vendor label.
        conflict = positive and negative
        inv_ok = (c.identity_verified and asset.identity_verified
                  and freshness(c.observed_at, now, policy.inventory_ttl_seconds) == "fresh"
                  and freshness(asset.observed_at, now, policy.inventory_ttl_seconds) == "fresh")
        feed_ok = bool(current) and all(freshness(v.feed_updated_at, now, policy.feed_ttl_seconds)
                                       == "fresh" for v in current)
        if not inv_ok:
            reasons.append("identity_or_inventory_not_verified")
        if not feed_ok:
            reasons.append("feed_missing_stale_or_future")
        if conflict:
            status = "conflict"
            reasons.append("conflicting_assessments")
        elif not current or not inv_ok or not feed_ok or "under_investigation" in states or reasons:
            status = "needs_verification"
        elif positive:
            status = "reported_affected"
        elif negative:
            status = "reported_not_affected"
        else:
            status = "needs_verification"
        risk = [v for v in current if v.assessment == "affected"]
        kev = any(v.kev is True for v in risk)
        epss = [v.epss for v in risk if v.epss is not None
                and freshness(v.epss_at, now, policy.feed_ttl_seconds) == "fresh"]
        severity = max((v.severity for v in group), key=lambda x: {
            "unknown": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}[x])
        findings.append({
            "id": _fid("VULN", component_id + ":" + advisory_id), "runbook_id": "VULN",
            "asset_ref": c.asset_ref, "component_ref": component_id, "area": "vulnerability",
            "title": "Ocena podatności składnika (nie dowód wykorzystania)",
            "advisory_id": advisory_id, "component_name": c.name, "installed_version": c.version,
            "status": status, "severity": severity, "reasons": sorted(set(reasons)),
            "evidence_ids": [v.id for v in group], "executable": False,
            "priority": "verify_urgently" if kev and status != "reported_affected" else
                        "urgent_patch_review" if kev else "review",
            "kev_reported": kev, "epss_current_max": max(epss) if epss else None,
            "fixed_versions_reported": sorted({x for v in current for x in v.fixed_versions}),
            "checks": ["Potwierdź dokładny pakiet, pochodzenie, wersję i runtime; nie wnioskuj tylko z bannera.",
                       "Sprawdź advisory producenta, backport, warunki podatności, status VEX i świeżość feedu."],
            "steps": ["Wybierz zgodną poprawioną wersję i przetestuj na kopii; nie aktualizuj wszystkich pakietów.",
                      "Dla aktywnego incydentu najpierw zachowaj dowody i ogranicz skutki w zatwierdzonym zakresie."],
            "validation": ["Ponownie zeskanuj zweryfikowany składnik; potwierdź runtime i odtwórz scenariusz użytkownika."],
            "rollback": ["Przygotuj sprawdzone odtworzenie; rollback wersji może przywrócić lukę i wymaga oceny ryzyka."],
            "stop_conditions": ["Konflikt źródeł, nieznana wersja, brak backupu lub przekroczenie tenant scope: STOP."],
            "tools": ["grype", "trivy", "wp-toolkit"], "source_ids": ["S03", "S05", "S07", "S08"],
        })
    coverage = {x.area: x for x in bundle.coverage}
    for area in AREAS:
        row = coverage.get(area)
        if row is None or row.status != "complete" or freshness(row.observed_at, now, policy.observation_ttl_seconds) != "fresh":
            gaps.append({"type": "coverage_gap", "area": area,
                         "status": row.status if row else "not_declared"})
    findings.sort(key=lambda x: (x["area"], x["id"]))
    return {"kind": "security_analysis", "schema_version": 1, "case_ref": bundle.case_ref,
            "evaluated_at": now.isoformat(), "synthetic": bundle.synthetic,
            "offline": True, "llm_used": False, "executed": False, "notice": NOTICE,
            "findings": findings, "gaps": gaps,
            "policy": policy.model_dump(), "source_authenticity_verified": False,
            "clean_server_claim": False}


def advisory_plan(report: dict[str, Any], selected: list[str]) -> dict[str, Any]:
    if not selected or len(set(selected)) != len(selected):
        raise ValueError("Wybierz unikalne identyfikatory problemów")
    found = {f["id"]: f for f in report["findings"]}
    if set(selected) - found.keys():
        raise ValueError("Nieznany identyfikator problemu")
    chosen = [found[x] for x in selected]
    return {
        "kind": "security_advisory_only", "case_ref": report["case_ref"],
        "executable": False, "authorized": False, "selected": chosen,
        "not_selected": [x for x in found if x not in selected],
        "before_any_change": ["Potwierdź tożsamość celu i świeżość dowodów niezależnie od pliku wejściowego.",
                              "Zachowaj dowody przed zmianą i zaakceptuj zakres, wpływ oraz procedurę odzyskiwania.",
                              "Dla hipotez niepotwierdzonych wykonaj tylko dodatkowe zatwierdzone odczyty."],
        "on_unknown_write_result": "needs_recovery: nie ponawiaj i nie cofaj w ciemno; uzgodnij stan i dziennik.",
        "security_rollback_boundary": "Nie przywracaj przejętych haseł, podejrzanych plików ani niezweryfikowanej kolejki.",
        "notice": "To nie jest model Plan i nie może zostać przekazany do fixplesk apply.",
    }


def safe_summary(report: dict[str, Any]) -> dict[str, Any]:
    """Fixed-key, aggregate export; no raw strings, identities, paths or SQL."""
    counts = Counter(f["area"] for f in report["findings"] if f["area"] in AREAS)
    statuses = Counter(f["status"] for f in report["findings"])
    allowed = ("supported_hypothesis", "needs_evidence", "conflict", "needs_verification",
               "reported_affected", "reported_not_affected")
    return {"kind": "security_aggregate_only", "sent": False,
            "area_counts": {k: counts[k] for k in AREAS},
            "status_counts": {k: statuses[k] for k in allowed}, "gap_count": len(report["gaps"]),
            "notice": "Eksport minimalny; nawet statystyki mogą ujawniać charakter incydentu. Brak wysyłki do LLM."}


def render(report: dict[str, Any]) -> str:
    def plain(value: Any) -> str:
        # In Markdown output untrusted values never become HTML or terminal escape sequences.
        text = str(value)
        text = "".join(c for c in text if c.isprintable())
        return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("`", "'").replace("[", "(").replace("]", ")")
    lines = ["# fixplesk — analiza bezpieczeństwa i baz danych", "", NOTICE, "",
             f"Dane syntetyczne: {report['synthetic']}. Liczba luk pokrycia: {len(report['gaps'])}.", ""]
    for f in report["findings"]:
        lines += [f"## {f['id']} — {plain(f['title'])}", "",
                  f"Obszar: {f['area']}; status: **{f['status']}**; poziom: {f['severity']}.", ""]
        if "advisory_id" in f:
            lines += [f"Advisory: {plain(f['advisory_id'])}. Wersja: {plain(f['installed_version'])}.", ""]
        if "interpretation" in f:
            lines += [f["interpretation"], ""]
        lines += ["Dowody: " + ", ".join(plain(x) for x in f["evidence_ids"]), ""]
        for field, title in (("checks", "Co zweryfikować"), ("steps", "Proponowana procedura"),
                             ("validation", "Kryteria wyniku"), ("rollback", "Odzyskiwanie / cofnięcie"),
                             ("stop_conditions", "Warunki STOP")):
            lines += [f"### {title}", ""]
            lines += [f"{i}. {plain(step)}" for i, step in enumerate(f[field], 1)] + [""]
        lines += ["Źródła: " + ", ".join(f["source_ids"]) + " (katalog security-research/SOURCES.md).", ""]
    if not report["findings"]:
        lines += ["Nie dopasowano procedury. To nie oznacza braku problemów.", ""]
    lines += ["## Luki i niepewność", ""]
    lines += [f"- {plain(g)}" for g in report["gaps"]]
    return "\n".join(lines) + "\n"
