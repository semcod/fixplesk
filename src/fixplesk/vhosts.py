"""Plesk vhosts and docroot repair matrix with config validation and rollback (FIX-006)."""
from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import ConfigDict, Field

from .capabilities import CapabilityInventory, require_supported
from .errors import ExecutionError
from .models import Model
from .transactions import ConfigTransaction, RollbackReceipt
from .transport import CommandResult, Runner


class VhostRepairSpec(Model):
    model_config = ConfigDict(extra="forbid")

    domain: str
    utility: Literal["site", "subdomain"] = "site"
    subdomain_name: str | None = None
    parent_domain: str | None = None
    current_docroot: str
    desired_docroot: str
    config_path: Path
    new_config_content: str
    webserver: Literal["nginx", "apache"] = "nginx"


class VhostRepairResult(Model):
    model_config = ConfigDict(extra="forbid")

    status: Literal["no_change", "applied", "rolled_back", "rollback_failed"]
    command_argv: list[str] = Field(default_factory=list)
    config_validated: bool = False
    reloaded: bool = False
    receipt: RollbackReceipt | None = None


def build_versioned_docroot_argv(
    inventory: CapabilityInventory,
    spec: VhostRepairSpec,
) -> list[str]:
    """Select version-specific supported CLI flags (--update vs -u) from CapabilityInventory."""
    cap = require_supported(inventory, spec.utility, options=["-www-root"])
    update_opt = "--update" if "--update" in cap.supported_options else "-u" if "-u" in cap.supported_options else None
    if update_opt is None:
        cap = require_supported(inventory, spec.utility, options=["--update"])
        update_opt = "--update"

    argv = [cap.binary, "bin", spec.utility, update_opt]
    if spec.utility == "subdomain":
        require_supported(inventory, spec.utility, options=["-domain"])
        if not spec.subdomain_name or not spec.parent_domain:
            raise ExecutionError("Subdomena wymaga subdomain_name i parent_domain", error_code="FIXPLESK-EXEC-001")
        argv.extend([spec.subdomain_name, "-domain", spec.parent_domain])
    else:
        argv.append(spec.domain)
    argv.extend(["-www-root", spec.desired_docroot])
    return argv


def validate_webserver_config(
    webserver: Literal["nginx", "apache"],
    inventory: CapabilityInventory,
    runner: Runner,
) -> CommandResult:
    """Validate nginx/Apache syntax BEFORE reload using supported capability binary."""
    util = "nginx" if webserver == "nginx" else "apachectl"
    cap = require_supported(inventory, util, options=["-t"])
    res = runner.run([cap.binary, "-t"])
    if res.returncode != 0:
        raise ExecutionError(
            f"Walidacja konfiguracji {webserver} nie powiodła się (rc={res.returncode})",
            error_code="FIXPLESK-EXEC-001",
        )
    return res


def apply_vhost_repair(
    inventory: CapabilityInventory,
    spec: VhostRepairSpec,
    runner: Runner,
    backup_dir: Path,
) -> VhostRepairResult:
    """Apply vhost/docroot repair only when needed, validate nginx/Apache before reload, and rollback on failure."""
    argv = build_versioned_docroot_argv(inventory, spec)

    existing_text = spec.config_path.read_text(encoding="utf-8") if spec.config_path.exists() else ""
    if spec.current_docroot == spec.desired_docroot and existing_text == spec.new_config_content:
        return VhostRepairResult(status="no_change", command_argv=argv, config_validated=True, reloaded=False)

    tx = ConfigTransaction(backup_dir, transaction_id=f"vhost-{spec.domain}")

    def _write_cfg() -> None:
        spec.config_path.parent.mkdir(parents=True, exist_ok=True)
        spec.config_path.write_text(spec.new_config_content, encoding="utf-8")

    def _validate_and_reload() -> None:
        validate_webserver_config(spec.webserver, inventory, runner)
        if spec.webserver == "nginx":
            cap = require_supported(inventory, "nginx", options=["-s"])
            res = runner.run([cap.binary, "-s", "reload"])
        else:
            cap = require_supported(inventory, "apachectl", options=["-t"])
            res = runner.run([cap.binary, "-k", "graceful"])
        if res.returncode != 0:
            raise ExecutionError(f"Przeładowanie {spec.webserver} nie powiodło się", error_code="FIXPLESK-EXEC-001")

    receipt = tx.apply_steps([
        ("write_vhost_config", spec.config_path, _write_cfg),
        ("validate_and_reload_webserver", spec.config_path, _validate_and_reload),
    ])
    if receipt.status == "committed":
        return VhostRepairResult(
            status="applied",
            command_argv=argv,
            config_validated=True,
            reloaded=True,
            receipt=receipt,
        )
    return VhostRepairResult(
        status="rolled_back" if receipt.status == "rolled_back" else "rollback_failed",
        command_argv=argv,
        config_validated=False,
        reloaded=False,
        receipt=receipt,
    )
