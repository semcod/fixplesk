"""Small, explicit compensations. No generic inverse command generation.

Only a captured, version-bound state projection is restored. Plugin hooks may have
other effects: a compensation is never advertised as a full transactional restore.
"""
from __future__ import annotations

from typing import Any

from .config import Config, Target
from .errors import ExecutionError
from .providers.wordpress import WordPressCLI
from .tools import ToolRegistry
from .transport import Runner

SUPPORTED = {"wp_cli.plugin_activate", "wp_cli.plugin_deactivate",
             "wp_cli.maintenance_activate", "wp_cli.maintenance_deactivate"}


def inventory_digest(config: Config, target: Target) -> str:
    from .security import canonical_hash
    return canonical_hash({"target": target.model_dump(mode="json"),
                           "principal": config.principal.model_dump(mode="json"),
                           "inventory_targets": [t.model_dump(mode="json") for t in sorted(config.targets, key=lambda t: t.domain)],
                           "commands": config.commands.model_dump(mode="json"),
                           "ssh": config.ssh.model_dump(mode="json") if config.ssh else None,
                           "plesk": config.plesk.model_dump(mode="json")})


class Compensator:
    def __init__(self, config: Config, target: Target, runner: Runner, registry: ToolRegistry):
        self.config, self.target, self.runner, self.registry = config, target, runner, registry
        self.wp = WordPressCLI(config, runner)

    def capture(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name not in SUPPORTED:
            raise ExecutionError("Brak automatycznej kompensacji tej operacji")
        if "plugin_" in name:
            spec, values, argv = self.registry.prepare(self.config, self.target,
                                                       "wp_cli.plugin_info", {"plugin": args["plugin"]})
            data = self.runner.run(argv).json()
            if (not isinstance(data, dict) or data.get("name") != args["plugin"]
                    or data.get("status") not in {"active", "inactive"}
                    or not isinstance(data.get("version"), str) or not data["version"]):
                raise ExecutionError("Nieznana tożsamość/wersja/stan wtyczki; brak zapisu")
            return {"kind": "plugin_flag", "plugin": args["plugin"],
                    "version": data["version"], "status": data["status"]}
        self.wp.run(self.target, ["core", "is-installed"]).checked()
        result = self.wp.run(self.target, ["maintenance-mode", "is-active"])
        if result.returncode not in {0, 1} or result.stderr.strip():
            raise ExecutionError("Nieznany stan maintenance; błąd bootstrap nie jest stanem inactive")
        return {"kind": "maintenance_flag", "active": result.returncode == 0}

    @staticmethod
    def expected(name: str, before: dict[str, Any]) -> dict[str, Any]:
        after = dict(before)
        if before["kind"] == "plugin_flag":
            after["status"] = "active" if name == "wp_cli.plugin_activate" else "inactive"
        else:
            after["active"] = name == "wp_cli.maintenance_activate"
        return after

    def compensate(self, name: str, args: dict, before: dict, after: dict, before_write=None) -> dict:
        current = self.capture(name, args)
        if current == before:
            return {"status": "compensated", "changed": False, "verification": "preimage_matches"}
        if current != after:
            raise ExecutionError("Konflikt wersji/stanu: rollback nie nadpisze równoległej zmiany")
        if before["kind"] == "plugin_flag":
            inverse = "wp_cli.plugin_activate" if before["status"] == "active" else "wp_cli.plugin_deactivate"
            inverse_args = {"plugin": before["plugin"]}
        else:
            inverse = "wp_cli.maintenance_activate" if before["active"] else "wp_cli.maintenance_deactivate"
            inverse_args = {}
        _, _, argv = self.registry.prepare(self.config, self.target, inverse, inverse_args)
        if before_write:
            before_write()
        self.runner.run(argv).checked()
        if self.capture(name, args) != before:
            raise ExecutionError("Weryfikacja po rollbacku nie potwierdziła stanu początkowego")
        return {"status": "compensated", "changed": True, "tool": inverse,
                "verification": "preimage_matches", "scope": before["kind"]}
