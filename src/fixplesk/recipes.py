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

    def validate_llm_suggestion(self, suggestion: dict[str, Any]) -> RemediationRecipe:
        """Accept only a bounded reference to a known pinned recipe; reject raw LLM commands."""
        if "command" in suggestion or "shell" in suggestion or "script" in suggestion:
            reject_llm_command(str(suggestion.get("command") or suggestion.get("script") or "raw"))
        rid = str(suggestion.get("recipe_id") or "").strip()
        if not rid:
            raise AuthorizationError("Propozycja LLM musi wskazywać znaną recepturę recipe_id", error_code="FIXPLESK-LLM-EXEC-001")
        return self.get(rid)
