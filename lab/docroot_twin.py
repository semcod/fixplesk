"""In-memory Plesk-like docroot lab. NOT a Plesk emulator or production executor.

The protocol is exercised against a mutable model, with revision-checked parameter
compensation. No processes, filesystem mutations, network, WP/PHP or Plesk commands.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Literal

from fixplesk.docroot import DocrootInvestigation, propose_docroot, relative_root
from fixplesk.errors import AuthorizationError
from fixplesk.workflow import transition

Fault = Literal["none", "before_write", "after_write", "timeout_after_write", "unhealthy", "foreign_change", "rollback_failure"]


@dataclass
class ModelSite:
    domain: str
    tenant_id: str
    subscription_id: str
    root: str
    document_root: str
    revision: int = 0


@dataclass
class DocrootTwin:
    sites: dict[str, ModelSite]
    mutations: list[dict] = field(default_factory=list)
    journal: list[dict] = field(default_factory=list)

    def _set_parameter(self, site: ModelSite, argv: list[str], expected_revision: int) -> None:
        if site.revision != expected_revision:
            raise RuntimeError("revision_conflict")
        if argv[:2] != ["plesk", "bin"] or len(argv) < 7 or argv[3] not in {"--update", "-u"}:
            raise ValueError("unsupported_command")
        if argv[2] == "site" and len(argv) == 7:
            domain = argv[4]
        elif argv[2] == "subdomain" and len(argv) == 9 and argv[5] == "-domain":
            domain = argv[4] + "." + argv[6]
        else:
            raise ValueError("unsupported_utility_or_arity")
        if domain != site.domain or argv[-2] != "-www-root" or argv[-1].startswith("/"):
            raise ValueError("wrong_scope_or_docroot_syntax")
        value = site.root + "/" + argv[-1]
        relative_root(site.root, value)
        old = site.document_root
        site.document_root = value
        site.revision += 1
        self.mutations.append({"domain":site.domain, "before":old, "after":value, "revision":site.revision})

    def run(self, investigation: DocrootInvestigation, *, now: datetime, fault: Fault = "none",
            execute: bool = False, expected_tenant: str, expected_subscription: str) -> dict:
        if fault not in {"none","before_write","after_write","timeout_after_write","unhealthy","foreign_change","rollback_failure"}:
            raise ValueError("Unknown synthetic fault")
        i = investigation
        site = self.sites.get(i.domain)
        if site is None or (expected_tenant, expected_subscription) != (i.tenant_id, i.subscription_id) or (
            site.tenant_id, site.subscription_id) != (expected_tenant, expected_subscription):
            raise AuthorizationError("Twin scope mismatch")
        if any(row["state"] in {"needs_recovery","rollback_failed"} and row["domain"] == site.domain
               for row in self.journal):
            raise RuntimeError("unresolved_scope_in_model")
        proposal = propose_docroot(i, now=now)
        result = {"synthetic":True, "production_executor_used":False, "state":"draft",
                  "proposal_status":proposal["status"], "mutations_before":len(self.mutations),
                  "network_calls":0, "processes_started":0, "trace":[],
                  "journal_persistence":"in_memory_only", "application_health_restored":False}
        def step(event: str) -> None:
            before = result["state"]
            result["state"] = transition(before,event)
            result["trace"].append({"before":before,"event":event,"after":result["state"]})
        def finish() -> dict:
            result["mutations_this_run"] = len(self.mutations) - result["mutations_before"]
            result["final_docroot"] = site.document_root
            result["final_revision"] = site.revision
            self.journal.append({"domain":site.domain,"state":result["state"]})
            return result
        if proposal["status"] != "proposal_only":
            step("checks_fail")
            return finish()
        step("checks_pass")
        if not execute:
            # Static plan only. No approval, parameter changes or live calls.
            return finish()
        step("approve")  # Only this test harness treats execute=True as synthetic approval.
        if site.document_root != i.current_document_root or site.root != i.subscription_root:
            step("drift")
            return finish()
        revision = site.revision
        old = site.document_root
        step("start_write")
        self.journal.append({"domain":site.domain,"state":"intent","expected_revision":revision})
        if fault == "before_write":
            step("known_no_effect_failure")
            return finish()
        self._set_parameter(site,proposal["command_proposal"],revision)
        if fault == "timeout_after_write":
            step("timeout")
            return finish()
        if fault == "after_write":
            step("known_partial_failure")
        else:
            step("write_ack")
            if fault == "none":
                step("health_ok")
                result["application_health_restored"] = True  # ONLY synthetic predicate, not HTTP.
                return finish()
            step("health_failed")
        if fault == "foreign_change":
            site.document_root = site.root + "/operator-change/httpdocs"
            site.revision += 1
        if site.revision != revision+1 or site.document_root != site.root + "/" + proposal["command_proposal"][-1]:
            step("conflict")
            return finish()
        if fault == "rollback_failure":
            step("known_failure")
            return finish()
        self._set_parameter(site,proposal["rollback"]["inverse_command_proposal"],revision+1)
        assert site.document_root == old
        step("preimage_restored")
        return finish()
