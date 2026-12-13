"""Review-bound execution with durable intent, explicit checks and fail-stop recovery.

No remote mutation retries. A lost acknowledgement is NOT treated as a failed write.
"""
from __future__ import annotations

import contextlib
import json
import signal
import threading
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from .backup import verify_backup
from .config import Config, Target
from .errors import (
    AuthorizationError,
    CapabilityError,
    ExecutionError,
    FixpleskError,
    TransportError,
)
from .models import ActionResult, ExecutionReport, Plan, ReadCheck, Step
from .providers.plesk import WPToolkit
from .providers.wordpress import WordPressCLI
from .recovery import SUPPORTED, Compensator, inventory_digest
from .security import redact
from .store import Store
from .tools import BoundArgs, CloneArgs, ToolRegistry, ToolSpec, default_registry
from .transport import HTTP, Runner, make_runner


@dataclass
class Prepared:
    step: Step
    name: str
    spec: ToolSpec | None
    args: BoundArgs | None
    argv: list[str] | None


@contextlib.contextmanager
def termination_guard():
    """Turn SIGTERM into a handled interruption on the controlling main thread."""
    previous = None
    if threading.current_thread() is threading.main_thread():
        previous = signal.getsignal(signal.SIGTERM)
        def terminate(signum, frame):
            raise KeyboardInterrupt("SIGTERM")
        signal.signal(signal.SIGTERM, terminate)
    try:
        yield
    finally:
        if previous is not None:
            signal.signal(signal.SIGTERM, previous)


class Executor:
    def __init__(self, config: Config, registry: ToolRegistry | None = None,
                 runner: Runner | None = None, store: Store | None = None):
        self.config = config
        self.registry = registry or default_registry()
        self.runner = runner or make_runner(config)
        self.store = store

    def _prepare_step(self, target: Target, step: Step) -> Prepared:
        if step.suggest:
            return Prepared(step, "suggest", None, None, None)
        if step.verify:
            v = step.verify
            name = {"socket_exists": "checks.php_fpm_socket", "path_exists": "checks.document_root",
                    "service_active": "checks.php_fpm_active", "http_status": "checks.http_status"}[v.check]
            allowed = target.php_fpm_socket if v.check == "socket_exists" else target.document_root
            if v.path is not None and str(allowed) != v.path:
                raise AuthorizationError("Ścieżka verify nie zgadza się z inventory")
            args = {"expected": v.expected} if v.expected is not None and v.check == "http_status" else {}
        else:
            name, args = step.call_tool or "", step.args
        spec, values, argv = self.registry.prepare(self.config, target, name, args)
        return Prepared(step, name, spec, values, argv)

    def _prepare_check(self, target: Target, check: ReadCheck) -> Prepared:
        p = self._prepare_step(target, Step(call_tool=check.call_tool, args=check.args))
        if p.spec is None or p.spec.mutating:
            raise AuthorizationError("Warunki pre/post mogą używać wyłącznie narzędzi oznaczonych jako odczyt")
        return p

    def _check(self, target: Target, check: ReadCheck) -> dict[str, Any]:
        p = self._prepare_check(target, check)
        if p.name == "checks.http_status":
            action = self._execute_one(target, p, -1)
            code = 0 if action.status == "succeeded" else 1
            stdout = action.detail
        else:
            result = self.runner.run(p.argv)
            code, stdout = result.returncode, result.stdout.strip()
        passed = code == check.expected_returncode
        if check.stdout_equals is not None:
            passed = passed and stdout == check.stdout_equals
        if check.json_contains is not None:
            try:
                data = json.loads(stdout)
            except (ValueError, TypeError):
                data = None
            passed = passed and isinstance(data, dict) and all(data.get(k) == v for k, v in check.json_contains.items())
        return {"check": check.call_tool, "status": "passed" if passed else "failed", "scope": "live",
                "returncode": code, "expected_returncode": check.expected_returncode,
                "output_compared": check.stdout_equals is not None or check.json_contains is not None}

    def preflight(self, plan: Plan) -> dict[str, Any]:
        """Explicit read-only probes; never capture approval or create a run in SQLite."""
        target = self.config.target(plan.domain)
        if (plan.tenant_id, plan.subscription_id) != (target.tenant_id, target.subscription_id):
            raise AuthorizationError("Zakres planu nie pasuje do inventory")
        prepared = [self._prepare_step(target, s) for s in plan.steps]
        for s in plan.steps:
            for c in s.preconditions + s.postconditions:
                self._prepare_check(target, c)
        records: list[dict[str, Any]] = []
        self._runtime_identity(target, prepared, records)
        for index, p in enumerate(prepared):
            for check in p.step.preconditions:
                records.append({"step": index + 1, **self._check(target, check)})
            if p.spec and not p.spec.mutating:
                result = self._execute_one(target, p, index)
                records.append({"step": index+1, "check": p.name, "status": "passed" if result.status == "succeeded" else "failed", "scope": "live"})
        return {"mode": "live_preflight", "plan_digest": plan.digest, "mutations_dispatched": 0,
                "validations": records, "passed": all(r["status"] == "passed" for r in records),
                "notice": "Odczyty WP mogą uruchomić bootstrap/mu-plugins. Postconditions nie zostały wykonane przed zmianą."}

    def _runtime_identity(self, target: Target, prepared: list[Prepared], records: list) -> None:
        requires_wpt = any(p.name.startswith("wp_toolkit.") and p.name != "wp_toolkit.install"
                           or p.spec and p.spec.wordpress_code and target.wp_backend == "wp_toolkit" for p in prepared)
        if requires_wpt:
            WPToolkit(self.config, self.runner).verify_identity(target)
            records.append({"check": "wp_toolkit_identity", "status": "passed", "scope": "live"})
        if any(p.spec and p.spec.wordpress_code and p.spec.mutating for p in prepared):
            wp = WordPressCLI(self.config, self.runner, "wp_toolkit" if requires_wpt else target.wp_backend)
            # Compensation knows only a single site's active_plugins/maintenance
            # projection, never network activation or shared multisite files.
            strict_target = target.model_copy(update={"allow_multisite_changes": False}) if any(p.name in SUPPORTED for p in prepared) else target
            wp.ensure_single_site(strict_target)
            # The configured docroot is not by itself proof that this is the intended WP.
            site = wp.run(target, ["option", "get", "siteurl"]).checked().stdout.strip()
            if urlsplit(site).hostname != target.domain:
                raise AuthorizationError("Live siteurl nie odpowiada domenie planu")
            records += [{"check": "multisite_scope", "status": "passed", "scope": "live"},
                        {"check": "wordpress_domain_identity", "status": "passed", "scope": "live"}]

    def run(self, plan: Plan, *, execute: bool = False, approve: str | None = None,
            backup_ref: str | None = None, allow_server_wide: bool = False,
            approve_llm: bool = False, accept_manual_recovery: bool = False,
            approve_destructive: bool = False) -> ExecutionReport:
        from .explain import explain_plan
        target = self.config.target(plan.domain)
        if (plan.tenant_id, plan.subscription_id) != (target.tenant_id, target.subscription_id):
            raise AuthorizationError("Plan wskazuje inne konto/subskrypcję niż inventory")
        prepared = [self._prepare_step(target, s) for s in plan.steps]
        for p in prepared:
            for check in p.step.preconditions + p.step.postconditions:
                self._prepare_check(target, check)
        explanation = explain_plan(self.config, plan, self)
        report = ExecutionReport(plan_digest=plan.digest, domain=plan.domain,
                                 dry_run=not execute, status="succeeded" if execute else "dry_run",
                                 explanation=explanation)
        if not execute:
            report.actions = [ActionResult(index=i, tool=p.name, status="dry_run", command=redact(p.argv),
                                           detail=p.step.suggest.text if p.step.suggest else p.spec.description if p.spec else "")
                              for i, p in enumerate(prepared)]
            return report
        if approve != plan.digest:
            raise AuthorizationError("Wykonanie wymaga pełnego SHA-256 aktualnego planu w --approve")
        if not explanation["static_valid"]:
            raise AuthorizationError("Plan zablokowany: " + "; ".join(explanation["blockers"]))
        if plan.origin == "llm" and not approve_llm:
            raise AuthorizationError("Plan LLM wymaga --approve-llm i przeglądu człowieka")
        specs = [p.spec for p in prepared if p.spec]
        if any(s.destructive for s in specs) and not approve_destructive:
            raise AuthorizationError(
                "Operacja destrukcyjna wymaga osobnej autoryzacji (--approve-destructive)",
                error_code="FIXPLESK-AUTH-DESTRUCTIVE",
            )
        server_wide = any(s.server_wide for s in specs)
        if server_wide and not allow_server_wide:
            raise AuthorizationError("Operacja współdzielona wymaga --allow-server-wide")
        unsupported = [p for p in prepared if p.spec and p.spec.mutating and p.name not in SUPPORTED]
        if unsupported and not accept_manual_recovery:
            raise AuthorizationError("Brak pełnego automatycznego rollbacku: wymagany przegląd manual_recovery i --accept-manual-recovery")
        if any(s.backup_required for s in specs):
            if not backup_ref:
                raise AuthorizationError("Wymagany --backup-manifest (lub --backup-ref) wskazujący manifest JSON kopii, nie sam opis")
            report.validations.append(verify_backup(backup_ref, target))
        if any(p.name == "wp_cli.search_replace" and not p.args.dry_run for p in prepared if p.args) and target.allow_multisite_changes:
            raise AuthorizationError("Search-replace multisite jest tylko dry-run")
        if any(p.name == "wp_cli.cache_flush" for p in prepared) and not target.dedicated_object_cache:
            raise AuthorizationError("cache_flush wymaga dedicated_object_cache=true")
        if (self.config.state_dir / "STOP").exists():
            raise AuthorizationError("Aktywny kill switch: plik STOP w katalogu stanu")
        domains = [target.domain] + [p.args.target_domain for p in prepared if isinstance(p.args, CloneArgs)]
        store = self.store or Store(self.config.state_dir)
        compensation = Compensator(self.config, target, self.runner, self.registry)
        completed: list[dict] = []
        current: dict | None = None
        dispatched = False
        with store.locks(domains, server_wide=server_wide), termination_guard():
            store.claim(plan.digest, plan.tenant_id, plan.domain, domains=domains, server_wide=server_wide)
            store.save_context(plan, inventory_digest(self.config, target))
            store.audit(plan.tenant_id, "plan.started", {"domain": plan.domain, "digest": plan.digest,
                                                        "failure_policy": plan.failure_policy})
            try:
                self._runtime_identity(target, prepared, report.validations)
                for i, p in enumerate(prepared):
                    current = {"index": i, "tool": p.name, "args": p.step.args,
                               "mutating": bool(p.spec and p.spec.mutating), "dispatched": False}
                    if (self.config.state_dir / "STOP").exists():
                        report.stop_reason = "kill_switch"
                        report.status = "needs_recovery" if any(x["dispatched"] for x in completed) else "failed"
                        break
                    if plan.inventory_digest and plan.inventory_digest != inventory_digest(self.config, target):
                        raise AuthorizationError("Inventory zmieniło się podczas wykonania")
                    checks_ok = True
                    for c in p.step.preconditions:
                        result = {"step": i+1, "phase": "precondition", **self._check(target, c)}
                        report.validations.append(result)
                        if result["status"] != "passed":
                            checks_ok = False
                            break
                    if not checks_ok:
                        report.actions.append(ActionResult(index=i, tool=p.name, status="failed", detail="Warunek wstępny nie został spełniony; bieżący zapis nie wystartował"))
                        report.status, report.stop_reason = "failed", "precondition_failed"
                        break
                    if p.name in SUPPORTED:
                        current["before"] = compensation.capture(p.name, p.step.args)
                        current["after"] = compensation.expected(p.name, current["before"])
                        report.validations.append({"step": i+1, "check": "preimage_captured", "status": "passed", "scope": "live"})
                    store.journal(plan.digest, i, "prepared", current)
                    store.audit(plan.tenant_id, "step.started", {"digest": plan.digest, "index": i, "tool": p.name})
                    noop = p.name in SUPPORTED and current["before"] == current["after"]
                    if current["mutating"] and not noop:
                        current["dispatched"] = True
                        # Intent is committed before invoking the process. A crash here is ambiguous.
                        store.journal(plan.digest, i, "started", current)
                        dispatched = True
                    if noop:
                        action = ActionResult(index=i, tool=p.name, status="succeeded", detail="Stan już zgodny; nie wykonano zapisu")
                    else:
                        action = self._execute_one(target, p, i)
                    if current["mutating"] and action.returncode == 255:
                        raise TransportError("Nieznany wynik zapisu (exit 255)")
                    report.actions.append(action)
                    current["returncode"] = action.returncode
                    if p.name in SUPPORTED:
                        actual = compensation.capture(p.name, p.step.args)
                        ok = actual == current["after"]
                        report.validations.append({"step": i+1, "check": "expected_state", "scope": "live", "status": "passed" if ok else "failed"})
                        if not ok:
                            action.status = "failed"
                            action.detail = "Stan po zmianie nie zgadza się z oczekiwanym"
                    if action.status == "succeeded":
                        for c in p.step.postconditions:
                            checked = {"step": i+1, "phase": "postcondition", **self._check(target, c)}
                            report.validations.append(checked)
                            if checked["status"] != "passed":
                                action.status = "failed"
                                action.detail = "Postcondition nie potwierdził oczekiwanego rezultatu"
                                break
                    completed.append(current)
                    store.journal(plan.digest, i, "verified" if action.status == "succeeded" else "failed", current)
                    store.audit(plan.tenant_id, "step.finished", {"digest": plan.digest, **action.model_dump(mode="json")})
                    if action.status == "failed":
                        report.status, report.stop_reason = "failed", "step_or_postcondition_failed"
                        break
                if report.status == "failed":
                    dirty = [x for x in completed if x["mutating"] and x["dispatched"]]
                    if dirty and plan.failure_policy == "rollback_verified":
                        self._rollback(plan, dirty, compensation, store, report)
                    elif dirty:
                        report.status = "needs_recovery"
            except (KeyboardInterrupt, SystemExit) as exc:
                report.status, report.stop_reason = "interrupted", type(exc).__name__
                if current:
                    store.journal(plan.digest, current["index"], "unknown" if current["dispatched"] else "interrupted", current)
            except Exception as exc:
                # Treat even unexpected adapter errors after dispatch conservatively.
                report.status = "needs_recovery" if dispatched else "failed"
                report.stop_reason = type(exc).__name__
                if current:
                    store.journal(plan.digest, current["index"], "unknown" if dispatched else "failed", current)
                    if not any(a.index == current["index"] for a in report.actions):
                        report.actions.append(ActionResult(index=current["index"], tool=current["tool"],
                                                          status="unknown" if dispatched else "failed",
                                                          detail="Przerwano; szczegóły wyjątku nie są kopiowane do raportu"))
                else:
                    store.finish(plan.digest, report.status)
                    store.audit(plan.tenant_id, "plan.preflight_failed", {"digest": plan.digest, "error_type": type(exc).__name__})
                    if isinstance(exc, FixpleskError):
                        raise
                    raise ExecutionError("Błąd preflight; żaden zapis nie został rozpoczęty") from exc
            if report.status != "succeeded":
                done = {a.index for a in report.actions}
                for i, p in enumerate(prepared):
                    if i not in done:
                        report.actions.append(ActionResult(index=i, tool=p.name, status="skipped", detail="Plan wstrzymany; bez automatycznego ponowienia"))
                report.actions.sort(key=lambda a: a.index)
                report.recovery_hint = f"fixplesk recovery status --digest {plan.digest}; sprawdź zdalny proces i stan przed nowym planem"
            store.finish(plan.digest, report.status)
            store.audit(plan.tenant_id, "plan.finished", {"digest": plan.digest, "status": report.status, "stop_reason": report.stop_reason})
        return report

    def _rollback(self, plan: Plan, dirty: list[dict], compensator: Compensator, store: Store, report: ExecutionReport) -> None:
        for entry in reversed(dirty):
            i = entry["index"]
            if (self.config.state_dir / "STOP").exists():
                report.status, report.stop_reason = "needs_recovery", "kill_switch_during_rollback"
                return
            try:
                if entry["tool"] not in SUPPORTED or "before" not in entry:
                    raise ExecutionError("Brak preimage/kompensacji; wymagane odtworzenie ręczne")
                outcome = compensator.compensate(entry["tool"], entry["args"], entry["before"], entry["after"],
                    before_write=lambda: store.journal(plan.digest, i, "rollback_started", entry))
                store.journal(plan.digest, i, "compensated", entry)
                report.rollback_actions.append({"index": i, **outcome})
                store.audit(plan.tenant_id, "step.compensated", {"digest": plan.digest, "index": i, **outcome})
            except Exception as exc:
                store.journal(plan.digest, i, "rollback_failed", entry)
                report.rollback_actions.append({"index": i, "status": "failed", "error_type": type(exc).__name__,
                                                "detail": "Rollback zatrzymany; możliwy konflikt wersji/stanu lub niedostępność transportu"})
                report.status, report.stop_reason = "rollback_failed", "rollback_conflict_or_failure"
                return
        report.status = "compensated"
    def _execute_one(self, target: Target, prepared: Prepared, index: int) -> ActionResult:
        if prepared.step.suggest:
            return ActionResult(index=index, tool="suggest", status="succeeded", detail=prepared.step.suggest.text)
        if prepared.name == "checks.http_status":
            if not target.probe_url:
                raise CapabilityError("Brak probe_url")
            with HTTP(ca_bundle=self.config.plesk.ca_bundle) as http:
                status, _, _ = http.request("HEAD", target.probe_url, attempts=1, allow_error_status=True)
            expected = getattr(prepared.args, "expected", 200)
            return ActionResult(index=index, tool=prepared.name, status="succeeded" if status == expected else "failed",
                                detail=f"HTTP {status}, oczekiwano {expected}")
        if prepared.argv is None:
            raise CapabilityError("Brak implementacji wykonania narzędzia")
        result = self.runner.run(prepared.argv)
        return ActionResult(index=index, tool=prepared.name, status="succeeded" if result.returncode == 0 else "failed",
                            command=redact(prepared.argv), returncode=result.returncode,
                            detail=redact(result.stdout + ("\n" + result.stderr if result.stderr else ""))[:8000])
