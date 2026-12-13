"""Deterministic explanations, local validation evidence, and honest live-test gaps."""
from __future__ import annotations

import json
from typing import Any

from .config import Config
from .errors import FixpleskError
from .models import Plan, utcnow
from .recovery import SUPPORTED, inventory_digest
from .security import redact


def explain_plan(config: Config, plan: Plan, executor=None) -> dict[str, Any]:
    if executor is None:
        from .executor import Executor
        executor = Executor(config)
    rows, validations, blockers = [], [], []
    def check(name, passed, detail):
        validations.append({"check": name, "status": "passed" if passed else "blocked", "detail": detail, "scope": "static"})
        if not passed:
            blockers.append(detail)
    try:
        target = config.target(plan.domain)
    except FixpleskError as exc:
        return {"mode": "dry_run", "static_valid": False, "blockers": [redact(str(exc))],
                "steps": [], "server_checks_performed": False}
    check("tenant_and_subscription", (target.tenant_id, target.subscription_id) == (plan.tenant_id, plan.subscription_id),
          "Powiązanie planu z tenantem i subskrypcją zaufanego inventory")
    age = (utcnow() - plan.created_at).total_seconds()
    check("plan_age", -60 <= age <= config.plan_max_age_seconds, "Wiek planu względem limitu konfiguracji")
    for i, step in enumerate(plan.steps):
        try:
            p = executor._prepare_step(target, step)
            for read in step.preconditions + step.postconditions:
                executor._prepare_check(target, read)
        except (FixpleskError, ValueError) as exc:
            check(f"step_{i+1}_registry_scope", False, redact(str(exc)))
            rows.append({"number": i+1, "tool": step.call_tool or "verify", "blocked": True,
                         "reason": redact(str(exc))})
            continue
        check(f"step_{i+1}_registry_scope", True, "Narzędzie, argumenty, rola i cel zaakceptowane przez rejestr")
        related = [f for f in plan.findings if any(s.call_tool == step.call_tool and s.args == step.args and s.verify == step.verify for s in f.steps)]
        mutating = bool(p.spec and p.spec.mutating)
        supported = p.name in SUPPORTED
        evidence = sorted({e for f in related for e in f.event_ids})
        reason = step.rationale or "; ".join(f.description or f.title for f in related)
        if not reason:
            reason = ("Odczyt pozwala sprawdzić konkretny warunek; nie jest dowodem przyczyny awarii."
                      if not mutating else "Ręcznie wybrana zmiana. Brak powiązanego dowodu przyczyny: operator musi uzasadnić wybór.")
        risk = []
        if mutating:
            check(f"step_{i+1}_mutation_enabled", target.allow_mutations, "Cel musi mieć allow_mutations=true")
            check(f"step_{i+1}_inventory_binding", plan.inventory_digest == inventory_digest(config, target),
                  "Plan zmian musi być związany SHA-256 z aktualnym inventory, rolą i transportem")
            check(f"step_{i+1}_postcondition", supported or bool(step.postconditions),
                  "Zmiana wymaga mierzalnego postcondition albo wbudowanej weryfikacji flagi")
            check(f"step_{i+1}_recovery_defined", supported or bool(step.manual_recovery.strip()),
                  "Brak automatycznego rollbacku wymaga jawnej procedury manual_recovery w planie")
            check(f"step_{i+1}_policy_supported", supported or plan.failure_policy == "stop",
                  "rollback_verified dopuszcza wyłącznie zaimplementowane kompensacje")
            risk.append("Kod WordPress i hooki mogą mieć efekty poza obserwowaną flagą; to nie transakcja bazy danych.")
        if p.spec and p.spec.server_wide:
            risk.append("Współdzielona usługa: wpływ może objąć inne domeny; wymagana osobna zgoda --allow-server-wide.")
        if p.spec and p.spec.wordpress_code:
            risk.append("Odczyt WP-CLI może uruchomić bootstrap i mu-plugins mimo --skip-plugins.")
        rollback = ({"kind": "state_compensation", "available": True,
                     "procedure": "Przed zapisem odczytaj stan i wersję, zapisz preimage w trwałym dzienniku. "
                                  "Po błędzie cofaj w odwrotnej kolejności, tylko gdy wersja i stan nadal pasują. "
                                  "Po cofnięciu ponownie odczytaj i porównaj preimage.",
                     "scope": "Flaga active/inactive wtyczki lub maintenance; bez cofania plików, DB i hooków.",
                     "preimage_captured": False}
                    if supported else {"kind": "manual" if mutating else "not_needed", "available": not mutating,
                                       "procedure": step.manual_recovery or ("Brak uniwersalnego rollbacku." if mutating else "Odczyt nie ma planowanej zmiany do cofnięcia.")})
        rows.append({"number": i+1, "tool": p.name, "command": redact(p.argv), "mutating": mutating,
                     "impact_class": p.spec.impact_class() if p.spec else "read_only",
                     "verification_path": "Bieżąca flaga i wersja po zapisie" if supported else ("jawne postconditions" if step.postconditions else "brak zmiany"),
                     "rollback_path": rollback["procedure"],
                     "why": reason, "evidence_ids": evidence,
                     "confidence": "evidence_linked_hypothesis" if evidence else "operator_review_required" if mutating else "diagnostic_check",
                     "expected_effect": p.step.suggest.text if p.step.suggest else p.spec.description if p.spec else "Sprawdzenie",
                     "preconditions": [c.model_dump(mode="json") for c in step.preconditions],
                     "postconditions": [c.model_dump(mode="json") for c in step.postconditions],
                     "automatic_verification": "Bieżąca flaga i wersja po zapisie" if supported else None,
                     "live_checks_status": "not_run", "rollback": rollback, "risks": risk,
                     "failure_behavior": "Zatrzymaj kolejne kroki. Nie ponawiaj zapisu. "
                         + ("Przy znanym wyniku spróbuj zweryfikowanej kompensacji." if plan.failure_policy == "rollback_verified" else "Wymagaj kontroli stanu i procedury odzyskiwania.")})
    return {"mode": "dry_run", "plan_digest": plan.digest, "domain": plan.domain,
            "failure_policy": plan.failure_policy, "static_valid": not blockers,
            "blockers": list(dict.fromkeys(blockers)), "validations": validations, "steps": rows,
            "server_checks_performed": False, "processes_started": 0, "state_written": False,
            "approval_required": plan.digest,
            "not_validated": ["Rzeczywista tożsamość WP Toolkit i stan multisite", "Dostępność procesu/SSH/API i efektywne uprawnienia",
                              "Stan przed zmianą, zgodność wersji i warunki wstępne", "Integralność i spójność kopii aplikacji",
                              "Rezultat zmiany i kondycja witryny po rollbacku"],
            "failure_matrix": {
                "precondition_failed": "Brak bieżącego zapisu; przerwij dalsze kroki.",
                "known_failure": "Przerwij; stop albo kompensacja zgodnie z zatwierdzoną polityką.",
                "timeout_or_connection_loss": "needs_recovery; wynik zapisu nieznany, bez retry i bez rollbacku mogącego ścigać wciąż działające polecenie.",
                "rollback_conflict_or_error": "rollback_failed; nie nadpisuj obcego stanu, zatrzymaj również starsze kompensacje.",
                "sigint_sigterm": "Przerwij i utrwal interrupted; nie rozpoczynaj kolejnych zapisów.",
                "sigkill_or_power_loss": "Pozostaje running/started w SQLite; kolejny plan tej domeny zostanie zablokowany do ręcznego uzgodnienia.",
                "llm_failure": "Nie wykonuj propozycji. Diagnoza reguł i wyjaśnienie planu nie wymagają LLM."},
            "notice": "PASSED oznacza tylko wymienioną kontrolę statyczną, nie test zdrowia serwera. "
                      "Polityka i procedura rollbacku są objęte SHA-256 planu."}


def render_explanation(data: dict[str, Any], format: str = "text") -> str:
    if format == "json":
        return json.dumps(data, ensure_ascii=False, indent=2)
    lines = ["# fixplesk — plan krok po kroku (dry-run)", "", f"Domena: {data.get('domain', '?')}",
             f"SHA-256: {data.get('plan_digest', '?')}",
             f"Polityka awarii: {data.get('failure_policy', '?')}",
             "Wykonanie: NIE. Połączenia z serwerem: NIE. Zapis stanu: NIE.",
             f"Kontrole statyczne: {'ZALICZONE' if data.get('static_valid') else 'BLOKADA'}", ""]
    for v in data.get("validations", []):
        lines.append(f"[{v['status'].upper()}] {v['check']}: {v['detail']}")
    for s in data.get("steps", []):
        lines += ["", f"## Krok {s['number']}: {s['tool']}"]
        if s.get("blocked"):
            lines.append("BLOKADA: " + s["reason"])
            continue
        lines += ["Dlaczego: " + s["why"], "Dowody: " + (", ".join(s["evidence_ids"]) or "brak powiązanych identyfikatorów zdarzeń"),
                  "Efekt: " + s["expected_effect"], "Argumenty procesu (bez shell): " + json.dumps(s["command"], ensure_ascii=False),
                  "Przed: " + json.dumps(s["preconditions"], ensure_ascii=False),
                  "Po: " + json.dumps(s["postconditions"], ensure_ascii=False),
                  "Weryfikacja automatyczna: " + (s["automatic_verification"] or "tylko jawne postconditions"),
                  "Testy live: NIE WYKONANO.", "Rollback: " + s["rollback"]["procedure"],
                  "Zakres cofnięcia: " + s["rollback"].get("scope", "Zobacz procedurę; bez obietnicy pełnego odtworzenia aplikacji."),
                  "Błąd: " + s["failure_behavior"]]
        lines += ["Ryzyko: " + risk for risk in s["risks"]]
    lines += ["", "## Czego jeszcze nie zweryfikowano"]
    lines += ["NIE SPRAWDZONO: " + item for item in data.get("not_validated", [])]
    lines += ["", "## Zachowanie w przypadku przerwania"]
    lines += [f"{key}: {value}" for key, value in data.get("failure_matrix", {}).items()]
    lines += ["", data.get("notice", "")]
    return "\n".join(lines) + "\n"
