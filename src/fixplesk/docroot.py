"""Capability-gated, offline docroot proposal. Never executes Plesk or reads a host.

Input facts are operator/collector assertions, not authority. This module intentionally
has no apply method. A lexical path check is not advertised as a live realpath check.
"""
from __future__ import annotations

import hashlib
import json
import re
import shlex
from datetime import datetime
from pathlib import PurePosixPath
from typing import Any, Literal

from pydantic import Field, StrictBool, field_validator, model_validator

from .models import Model, Snapshot, domain_name, utcnow
from .security import redact

_MARKERS = {"index.php", "wp-load.php", "wp-settings.php", "wp-admin", "wp-includes/version.php"}


def absolute_posix(value: str) -> str:
    if not value.startswith("/") or value.startswith("//") or ".." in value.split("/"):
        raise ValueError("Wymagana ścieżka absolutna POSIX bez '..' i podwójnego prefiksu")
    if any(ord(c) < 32 or ord(c) == 127 for c in value) or "\\" in value or len(value) > 4096:
        raise ValueError("Nieprawidłowa ścieżka POSIX")
    return str(PurePosixPath(value))


def relative_root(root: str, path: str) -> str:
    """Component-aware containment, not startswith. Does NOT query the filesystem."""
    base, candidate = PurePosixPath(absolute_posix(root)), PurePosixPath(absolute_posix(path))
    try:
        relative = candidate.relative_to(base).as_posix()
    except ValueError as exc:
        raise ValueError("Ścieżka poza zatwierdzoną subskrypcją") from exc
    if relative == "." or relative.startswith("-"):
        raise ValueError("Root subskrypcji nie jest dopuszczalnym publicznym docroot tej procedury")
    return relative


class CapabilityCapture(Model):
    utility: Literal["site", "subdomain"]
    stdout: str = Field(max_length=200_000)
    returncode: int = Field(default=0, ge=0, le=255)
    captured_at: datetime
    source: str = Field(min_length=1, max_length=300)

    _aware = field_validator("captured_at")(Snapshot.aware.__func__)


def parse_capabilities(capture: CapabilityCapture) -> dict[str, Any]:
    # Only option-definition lines, never a mention in error text or prose.
    tokens = set()
    for line in capture.stdout.splitlines():
        match = re.match(r"^\s*(?:\|\s*)?(-{1,2}[a-zA-Z][a-zA-Z0-9_-]*)(?=\s|[|,=]|$)", line)
        if match:
            tokens.add(match.group(1))
    needed = {"-www-root"} | ({"-domain"} if capture.utility == "subdomain" else set())
    update_token = "--update" if "--update" in tokens else "-u" if "-u" in tokens else None
    update = update_token is not None
    return {"utility": capture.utility, "returncode": capture.returncode,
            "documented_tokens": sorted(tokens), "www_root_supported": capture.returncode == 0 and "-www-root" in tokens,
            "update_supported": capture.returncode == 0 and update,
            "update_token": update_token if capture.returncode == 0 else None,
            "docroot_recipe_supported": capture.returncode == 0 and update and needed <= tokens,
            "help_sha256": hashlib.sha256(capture.stdout.encode()).hexdigest(),
            "source": redact(capture.source), "captured_at": capture.captured_at.isoformat(),
            "notice": "Analiza zapisanej pomocy, nie potwierdzenie wersji ani uprawnień serwera. Nie zgaduje aliasów opcji."}


class PathObservation(Model):
    path: str
    realpath: str | None = None
    is_directory: StrictBool | None = None
    readable_by_site_user: StrictBool | None = None
    owner_matches: StrictBool | None = None
    matches_instance: StrictBool | None = None
    entries: list[str] = Field(default_factory=list, max_length=200)
    config_location: Literal["root", "parent", "other", "unknown"] = "unknown"
    observed_at: datetime
    source: str = Field(min_length=1, max_length=300)

    _path = field_validator("path")(absolute_posix)
    _aware = field_validator("observed_at")(Snapshot.aware.__func__)

    @field_validator("realpath")
    @classmethod
    def real(cls, value: str | None) -> str | None:
        return absolute_posix(value) if value is not None else None

    @field_validator("entries")
    @classmethod
    def names(cls, values: list[str]) -> list[str]:
        for v in values:
            if v.startswith("/") or ".." in v.split("/") or any(ord(c) < 32 for c in v) or len(v) > 500:
                raise ValueError("Nieprawidłowa nazwa wpisu katalogu")
        return sorted(set(values))


class DocrootInvestigation(Model):
    schema_version: Literal[1] = 1
    domain: str
    tenant_id: str = Field(min_length=1, max_length=128)
    subscription_id: str = Field(min_length=1, max_length=128)
    kind: Literal["site", "subdomain", "unknown"] = "unknown"
    parent_domain: str | None = None
    subdomain_name: str | None = None
    identity_confirmed: StrictBool = False
    identity_source: str = Field(default="", max_length=300)
    observed_at: datetime
    subscription_root: str
    current_document_root: str
    current_value_confirmed: StrictBool = False
    mount_healthy: StrictBool | None = None
    candidates: list[PathObservation] = Field(default_factory=list, max_length=50)
    capabilities: list[CapabilityCapture] = Field(default_factory=list, max_length=4)
    max_age_seconds: int = Field(default=900, ge=30, le=3600)

    _domain = field_validator("domain")(domain_name)
    _aware = field_validator("observed_at")(Snapshot.aware.__func__)
    _root = field_validator("subscription_root", "current_document_root")(absolute_posix)

    @field_validator("parent_domain")
    @classmethod
    def parent(cls, value: str | None) -> str | None:
        return domain_name(value) if value is not None else None

    @model_validator(mode="after")
    def consistency(self) -> DocrootInvestigation:
        if self.kind == "subdomain":
            if not self.parent_domain or not self.subdomain_name:
                raise ValueError("Subdomena wymaga potwierdzonego parent i nazwy względnej")
            if domain_name(self.subdomain_name + "." + self.parent_domain) != self.domain:
                raise ValueError("Nazwa subdomeny i parent nie tworzą domeny celu")
        elif self.parent_domain is not None or self.subdomain_name is not None:
            raise ValueError("parent/nazwa względna dostępne tylko dla subdomain")
        if self.identity_confirmed and (self.kind == "unknown" or not self.identity_source.strip()):
            raise ValueError("Potwierdzona tożsamość wymaga typu i źródła")
        if len({p.path for p in self.candidates}) != len(self.candidates):
            raise ValueError("Powtórzeni kandydaci nie mogą ukrywać sprzecznych odczytów")
        if len({p.utility for p in self.capabilities}) != len(self.capabilities):
            raise ValueError("Powtórzone odczyty pomocy wymagają uzgodnienia przed planowaniem")
        return self


def propose_docroot(investigation: DocrootInvestigation, *, now: datetime | None = None,
                    backend: Literal["builtin", "z3"] = "builtin") -> dict[str, Any]:
    """Return a reviewed-command proposal only after every static evidence gate passes."""
    from .local_analysis import constraint_audit
    i = investigation
    now = now or utcnow()
    Snapshot.aware(now)
    def fresh(time: datetime) -> bool:
        return 0 <= (now - time).total_seconds() <= i.max_age_seconds
    gates = {
        "identity_confirmed": i.identity_confirmed,
        "identity_fresh": fresh(i.observed_at),
        "current_value_confirmed": i.current_value_confirmed,
        "mount_healthy": i.mount_healthy is True,
        "object_type_supported": i.kind in {"site", "subdomain"},
    }
    messages = {
        "identity_confirmed": "Brak pozytywnego potwierdzenia typu/właściciela/subskrypcji.",
        "identity_fresh": "Dowody tożsamości są stare lub z przyszłości.",
        "current_value_confirmed": "Brak wiarygodnej poprzedniej wartości do cofnięcia.",
        "mount_healthy": "Stan mountu jest nieznany lub nieprawidłowy.",
        "object_type_supported": "Typ obiektu nieustalony; nie wnioskuj go z błędu innej komendy.",
        "previous_root_in_scope": "Poprzedni docroot poza bezpiecznym zakresem; nie da się przygotować rollbacku.",
        "capability_verified": "Brak świeżej, poprawnej pomocy z --update, -www-root i wymaganym -domain.",
        "unique_candidate": "Brak dokładnie jednego kandydata spełniającego wszystkie wymagania.",
    }
    old_relative = None
    try:
        old_relative = relative_root(i.subscription_root, i.current_document_root)
        gates["previous_root_in_scope"] = True
    except ValueError:
        gates["previous_root_in_scope"] = False
    captures = [c for c in i.capabilities if c.utility == i.kind]
    cap = parse_capabilities(captures[0]) if captures else None
    gates["capability_verified"] = bool(cap and cap["docroot_recipe_supported"] and fresh(captures[0].captured_at))
    rows = []
    for p in i.candidates:
        reasons = []
        rel = None
        try:
            rel = relative_root(i.subscription_root, p.path)
        except ValueError:
            reasons.append("path_outside_subscription")
        if p.realpath is None:
            reasons.append("realpath_unknown")
        else:
            try:
                relative_root(i.subscription_root, p.realpath)
            except ValueError:
                reasons.append("realpath_outside_subscription")
            if p.realpath != p.path:
                # Even an in-scope symlink needs a deployment-aware review/TOCTOU check.
                reasons.append("symlink_or_noncanonical_path_manual_review")
        if not fresh(p.observed_at):
            reasons.append("stale_or_future_path_observation")
        for name in ("is_directory", "readable_by_site_user", "owner_matches", "matches_instance"):
            if getattr(p, name) is not True:
                reasons.append(name + "_not_confirmed")
        missing = sorted(_MARKERS - set(p.entries))
        if missing:
            reasons.append("nonstandard_or_incomplete_layout_requires_manual_review")
        rows.append({"path": p.path, "relative_root": rel, "eligible": not reasons,
                     "reasons": reasons, "missing_markers": missing, "config_location": p.config_location,
                     "source": redact(p.source), "live_verified_by_fixplesk": False})
    eligible = [r for r in rows if r["eligible"]]
    gates["unique_candidate"] = len(eligible) == 1 and all(
        row["eligible"] or (p.matches_instance is False and fresh(p.observed_at))
        for p, row in zip(i.candidates, rows)
    )
    audit = constraint_audit(gates, backend=backend)
    command = inverse = None
    selected = eligible[0] if len(eligible) == 1 else None
    no_change = bool(audit["all_satisfied"] and selected["path"] == i.current_document_root)
    if audit["all_satisfied"] and not no_change:
        prefix = ["plesk", "bin", i.kind, cap["update_token"]]
        if i.kind == "subdomain":
            prefix += [i.subdomain_name, "-domain", i.parent_domain]
        else:
            prefix.append(i.domain)
        command = prefix + ["-www-root", selected["relative_root"]]
        inverse = prefix + ["-www-root", old_relative]
    input_hash = hashlib.sha256(i.model_dump_json().encode()).hexdigest()
    return {
        "schema_version": 1, "mode": "offline_docroot_proposal", "domain": i.domain,
        "tenant_id": i.tenant_id, "subscription_id": i.subscription_id,
        "status": "no_change" if no_change else "proposal_only" if audit["all_satisfied"] else "blocked",
        "evaluated_at": now.isoformat(), "input_sha256": input_hash,
        "checks": [{"id": key, "status": "passed_supplied_evidence" if value else "blocked",
                    "detail": "Spójne zadeklarowane dane; test live niewykonany." if value else messages[key]} for key, value in gates.items()],
        "blockers": [messages[key] for key, value in gates.items() if not value],
        "candidate_analysis": rows, "capability": cap, "constraint_audit": audit,
        "command_proposal": command, "command_display": shlex.join(command) if command else None,
        "rollback": {"kind": "manual_parameter_compensation", "automatic": False,
                     "inverse_command_proposal": inverse,
                     "precondition": "Proces zakończony; pozytywna tożsamość i właściciel bez zmian; "
                                     "świeży odczyt docroot nadal równy planowanej wartości, bez obcej zmiany.",
                     "verify": "Odczytaj odtworzony parametr i osobno oceń zdrowie HTTPS/WordPress. "
                               "Poprzedni stan mógł być uszkodzony; odtworzenie parametru nie oznacza zdrowia.",
                     "scope": "Wyłącznie parametr docroot; bez przenoszenia/usuwania plików i bez restore DB. "
                              "Nie usuwa ewentualnych katalogów utworzonych przez Plesk."},
        "why": "Minimalna zmiana mapowania jednej witryny do jednoznacznie wskazanej instalacji. "
               "Nie wymaga zgadywania wersji PHP, zmiany plików ani restartowania wspólnego FPM.",
        "not_validated": ["Autentyczność deklaracji wejściowych i uprawnienia serwera",
                          "Stan realpath i plików w chwili przyszłego wykonania (TOCTOU)",
                          "Właściwy executable/transport, blokada, backup i zatwierdzenie operatora",
                          "Składnia wygenerowanego vhosta oraz wynik testu HTTPS i aplikacji"],
        "next_steps": ["Zachowaj przed zmianą poprzedni docroot, własne dyrektywy, metadane i odpowiednią kopię.",
                       "Ponów odczyty live w zatwierdzonym zakresie; w razie zmiany danych wygeneruj nowy plan.",
                       "Operator ocenia i ręcznie wykonuje tylko przedstawioną komendę, nie całe znalezione instrukcje.",
                       "Odczytaj docroot i aktywny vhost; sprawdź HTTPS, właściwą witrynę, wp-admin i nowe logi.",
                       "Nie restartuj PHP-FPM tylko dlatego, że zmieniono docroot. Przy rozbieżnym vhoście "
                       "rozważ osobny plan diagnostyczny/regeneracji konkretnej domeny."],
        "on_failure": {"precondition": "STOP przed zapisem.",
                       "known_bad_result": "Po zakończeniu procesu i odczycie porównawczym rozważ ręczną kompensację parametru.",
                       "timeout_or_disconnect": "needs_recovery; wynik nieznany, brak ponowienia i brak cofania w ciemno.",
                       "rollback_conflict": "STOP, nie nadpisuj nowszego stanu. Zachowaj oba odczyty."},
        "llm_used": False, "network_calls": 0, "processes_started": 0, "changes_authorized": False,
        "notice": "To nie jest wykonywalny Plan fixplesk. Propozycja i odwrotna komenda są tekstem do przeglądu, "
                  "nie instrukcją automatycznego apply. Dowody wejściowe nie zastępują autoryzacji ani odczytów live.",
    }


def render_docroot(report: dict[str, Any]) -> str:
    # Dynamic data goes in JSON-escaped text to avoid command interpolation.
    pretty = lambda value: json.dumps(redact(value), ensure_ascii=False, indent=2)
    lines = ["# fixplesk — docroot: plan bez LLM i bez wykonania", "",
             f"Status: {report['status']}", report["notice"], "", "## Co zwalidowano statycznie"]
    lines += [f"{c['id']}: {c['status']}. {c['detail']}" for c in report["checks"]]
    lines += ["", "## Kandydaci", "```json", pretty(report["candidate_analysis"]), "```",
              "", "## Dlaczego", report["why"], "", "## Propozycja argv (NIE wykonano)",
              "```json", pretty(report["command_proposal"]), "```", "", "## Kroki operatora"]
    lines += [f"{n}. {step}" for n, step in enumerate(report["next_steps"], 1)]
    lines += ["", "## Plan rollbacku", "```json", pretty(report["rollback"]), "```",
              "", "## Brakujące walidacje live"]
    lines += report["not_validated"]
    lines += ["", "## Zachowanie przy awarii"]
    lines += [f"{key}: {text}" for key, text in report["on_failure"].items()]
    return "\n".join(lines) + "\n"
