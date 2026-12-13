"""Versioned, hash-pinned remediation recipes and deterministic no-LLM execution (FIX-015)."""
from __future__ import annotations

import hashlib
import json
from typing import Any, Callable, Literal

from pydantic import ConfigDict, Field

from .allowlist import reject_llm_command
from .errors import AuthorizationError, ConfigurationError
from .models import Model


class RecipeStep(Model):
    model_config = ConfigDict(extra="forbid", frozen=True)

    step_id: str
    tool: str
    args: dict[str, Any] = Field(default_factory=dict)
    mutating: bool = False


class RemediationRecipe(Model):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal[1] = 1
    recipe_id: str = Field(pattern=r"^[a-z0-9][a-z0-9_.-]{1,63}$")
    version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    title: str
    requires_llm: Literal[False] = False
    impact_class: Literal["read_only", "safe_mutation", "destructive"] = "safe_mutation"
    steps: tuple[RecipeStep, ...] = Field(min_length=1)
    rollback_steps: tuple[RecipeStep, ...] = ()
    sha256_pin: str = ""

    def canonical_body(self) -> str:
        payload = self.model_dump(mode="json", exclude={"sha256_pin"})
        return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

    def compute_pin(self) -> str:
        return hashlib.sha256(self.canonical_body().encode("utf-8")).hexdigest()


def pin_recipe(recipe: RemediationRecipe) -> RemediationRecipe:
    """Return a copy of `recipe` with its computed SHA-256 pin attached."""
    return recipe.model_copy(update={"sha256_pin": recipe.compute_pin()})


def verify_recipe_pin(recipe: RemediationRecipe) -> None:
    """Fail closed if a recipe's SHA-256 pin is missing or does not match its content."""
    expected = recipe.compute_pin()
    if not recipe.sha256_pin or recipe.sha256_pin != expected:
        raise AuthorizationError(
            f"Niezgodność podpisu/skrótu SHA-256 receptury '{recipe.recipe_id}'",
            error_code="FIXPLESK-RECIPE-001",
        )


class RecipeRegistry:
    """Offline registry of pinned deterministic recipes; LLM output can only reference known IDs."""

    def __init__(self, recipes: list[RemediationRecipe] | None = None) -> None:
        self._recipes: dict[str, RemediationRecipe] = {}
        for r in recipes or []:
            self.register(r)

    def register(self, recipe: RemediationRecipe) -> None:
        verify_recipe_pin(recipe)
        self._recipes[recipe.recipe_id] = recipe

    def get(self, recipe_id: str) -> RemediationRecipe:
        if recipe_id not in self._recipes:
            raise ConfigurationError(f"Nieznana receptura naprawcza: {recipe_id}", error_code="FIXPLESK-RECIPE-002")
        rec = self._recipes[recipe_id]
        verify_recipe_pin(rec)
        return rec

    def run_offline(
        self,
        recipe_id: str,
        step_runner: Callable[[RecipeStep], str],
        *,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        """Run a pinned recipe deterministically with zero LLM calls."""
        rec = self.get(recipe_id)
        if dry_run:
            return {
                "recipe_id": rec.recipe_id,
                "version": rec.version,
                "sha256_pin": rec.sha256_pin,
                "llm_used": False,
                "dry_run": True,
                "planned_steps": [s.model_dump(mode="json") for s in rec.steps],
            }
        results = [{"step_id": s.step_id, "output": step_runner(s)} for s in rec.steps]
        return {
            "recipe_id": rec.recipe_id,
            "version": rec.version,
            "sha256_pin": rec.sha256_pin,
            "llm_used": False,
            "dry_run": False,
            "executed_steps": results,
        }

    def list_recipes(self) -> list[RemediationRecipe]:
        """Return registered pinned recipes sorted deterministically by recipe_id."""
        return [self._recipes[rid] for rid in sorted(self._recipes)]

    def validate_llm_suggestion(self, suggestion: dict[str, Any]) -> RemediationRecipe:
        """Accept only a bounded reference to a known pinned recipe; reject raw LLM commands."""
        if "command" in suggestion or "shell" in suggestion or "script" in suggestion:
            reject_llm_command(str(suggestion.get("command") or suggestion.get("script") or "raw"))
        rid = str(suggestion.get("recipe_id") or "").strip()
        if not rid:
            raise AuthorizationError("Propozycja LLM musi wskazywać znaną recepturę recipe_id", error_code="FIXPLESK-LLM-EXEC-001")
        return self.get(rid)


def builtin_recipes() -> RecipeRegistry:
    """Return registry preloaded with SHA-256 pinned, deterministic Plesk remediation recipes."""
    definitions = [
        RemediationRecipe(
            recipe_id="plesk-server-recovery",
            version="1.0.0",
            title="Full Plesk server reachability, daemon, and psa.Configurations fail-closed recovery",
            impact_class="safe_mutation",
            steps=(
                RecipeStep(step_id="probe_external", tool="net.external_tcp_http_probe", args={"ports": [22, 80, 443, 8443]}, mutating=False),
                RecipeStep(step_id="probe_services", tool="systemd.service_status", args={"services": ["ssh", "nginx", "apache2", "sw-cp-server", "fail2ban"]}, mutating=False),
                RecipeStep(step_id="probe_psa_configs", tool="plesk.db.configurations_errors", args={"query": "status != 'ok'"}, mutating=False),
                RecipeStep(step_id="validate_web_configs", tool="web.config_test", args={"targets": ["nginx-config -t", "apache2ctl -t"]}, mutating=False),
                RecipeStep(step_id="reload_services", tool="systemd.service_reload", args={"services": ["apache2", "nginx", "sw-cp-server"]}, mutating=True),
                RecipeStep(step_id="verify_external", tool="net.external_tcp_http_probe", args={"ports": [80, 443, 8443]}, mutating=False),
            ),
            rollback_steps=(
                RecipeStep(step_id="restore_nginx_conf", tool="backup.restore_latest", args={"scope": "nginx"}, mutating=True),
            ),
        ),
        RemediationRecipe(
            recipe_id="vhost-fs-permissions",
            version="1.0.0",
            title="Dynamic WWW-Root resolution and single-domain Plesk FS permission audit/repair",
            impact_class="safe_mutation",
            steps=(
                RecipeStep(step_id="resolve_www_root", tool="plesk.bin.site_info", args={"field": "WWW-Root"}, mutating=False),
                RecipeStep(step_id="repair_fs_dry_run", tool="plesk.repair.fs", args={"flags": ["-n", "-verbose"], "single_domain": True}, mutating=False),
                RecipeStep(step_id="repair_fs_apply", tool="plesk.repair.fs", args={"flags": ["-y"], "single_domain": True}, mutating=True),
                RecipeStep(step_id="repair_fs_verify", tool="plesk.repair.fs", args={"flags": ["-n"], "single_domain": True}, mutating=False),
            ),
            rollback_steps=(),
        ),
        RemediationRecipe(
            recipe_id="nginx-ulimit-scale",
            version="1.0.0",
            title="Monotonic nginx worker_rlimit_nofile scaling via /etc/nginx/ulimit.global_params (KB 213938485)",
            impact_class="safe_mutation",
            steps=(
                RecipeStep(step_id="inspect_ulimit", tool="nginx.ulimit.inspect", args={"file": "/etc/nginx/ulimit.global_params"}, mutating=False),
                RecipeStep(step_id="raise_ulimit_monotonic", tool="nginx.ulimit.set_monotonic", args={"file": "/etc/nginx/ulimit.global_params", "kb": "213938485"}, mutating=True),
                RecipeStep(step_id="test_and_reload_nginx", tool="nginx.config_test_and_reload", args={}, mutating=True),
                RecipeStep(step_id="verify_ulimit", tool="nginx.ulimit.inspect", args={"file": "/etc/nginx/ulimit.global_params"}, mutating=False),
            ),
            rollback_steps=(
                RecipeStep(step_id="restore_ulimit", tool="backup.restore_latest", args={"target": "/etc/nginx/ulimit.global_params"}, mutating=True),
            ),
        ),
        RemediationRecipe(
            recipe_id="vhost-nginx-reconfigure",
            version="1.0.0",
            title="Fail-closed vhost nginx/Apache validation, duplicate location guard, and httpdmng reconfigure",
            impact_class="safe_mutation",
            steps=(
                RecipeStep(step_id="check_duplicate_location", tool="nginx.vhost_conf.check_duplicate_location", args={}, mutating=False),
                RecipeStep(step_id="reconfigure_domain", tool="plesk.httpdmng.reconfigure_domain", args={"fail_closed": True}, mutating=True),
                RecipeStep(step_id="test_and_reload_web", tool="web.test_and_reload_both", args={"services": ["apache2", "nginx"]}, mutating=True),
                RecipeStep(step_id="verify_psa_configs", tool="plesk.db.configurations_errors", args={"expected_count": 0}, mutating=False),
            ),
            rollback_steps=(
                RecipeStep(step_id="restore_vhost_nginx", tool="backup.restore_latest", args={"scope": "vhost_nginx"}, mutating=True),
            ),
        ),
    ]
    return RecipeRegistry([pin_recipe(r) for r in definitions])
