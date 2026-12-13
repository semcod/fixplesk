"""Ephemeral isolated digital twin repair sandbox (FIX-011)."""
from __future__ import annotations

import hashlib
import shutil
import tempfile
from pathlib import Path
from typing import Any, Literal

from pydantic import ConfigDict, Field

from .capabilities import discover_capabilities
from .errors import AuthorizationError
from .models import Model
from .transport import CommandResult
from .vhosts import VhostRepairSpec, apply_vhost_repair


class SandboxScenario(Model):
    model_config = ConfigDict(extra="forbid")

    scenario_id: str
    domain: str
    capability_profile: dict[str, Any]
    initial_files: dict[str, str] = Field(default_factory=dict)
    vhost_target_relpath: str = "etc/nginx/conf.d/site.conf"
    current_docroot: str = "/var/www/vhosts/example.com/broken"
    desired_docroot: str = "/var/www/vhosts/example.com/httpdocs"
    proposed_config_content: str = "server { root /var/www/vhosts/example.com/httpdocs; }\n"
    simulate_nginx_failure: bool = False


class SandboxResult(Model):
    model_config = ConfigDict(extra="forbid")

    scenario_id: str
    production_contact_blocked: Literal[True] = True
    repair_status: str
    pre_sha256: dict[str, str] = Field(default_factory=dict)
    post_sha256: dict[str, str] = Field(default_factory=dict)
    rollback_verified: bool = False
    receipt: dict[str, Any] | None = None


class _SandboxRunner:
    """Isolated command simulator that never contacts production hosts or SSH."""

    def __init__(self, *, fail_nginx_test: bool = False) -> None:
        self.fail_nginx_test = fail_nginx_test
        self.invoked_argvs: list[list[str]] = []

    def run(self, argv: list[str]) -> CommandResult:
        joined = " ".join(argv)
        if "ssh" in argv[0] or "https://" in joined:
            raise AuthorizationError("Piaskownica digital twin nigdy nie łączy się z produkcją", error_code="FIXPLESK-TWIN-001")
        self.invoked_argvs.append(list(argv))
        if argv[0].endswith("nginx") and "-t" in argv and self.fail_nginx_test:
            return CommandResult(tuple(argv), 1, "", "nginx: [emerg] invalid directive in simulated vhost")
        return CommandResult(tuple(argv), 0, "ok", "")


def _sha256_path(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_twin_sandbox(scenario: SandboxScenario) -> SandboxResult:
    """Replay evidence and proposed config changes inside an ephemeral simulated environment."""
    temp_root = Path(tempfile.mkdtemp(prefix="fixplesk-twin-"))
    try:
        fs_root = temp_root / "rootfs"
        backup_dir = temp_root / "backups"
        fs_root.mkdir(parents=True, exist_ok=True)

        pre_hashes: dict[str, str] = {}
        for rel, content in scenario.initial_files.items():
            target = (fs_root / rel).resolve()
            target.relative_to(fs_root.resolve())
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
            pre_hashes[rel] = _sha256_path(target)

        cap_inv = discover_capabilities(scenario.capability_profile)
        cfg_file = (fs_root / scenario.vhost_target_relpath).resolve()
        cfg_file.relative_to(fs_root.resolve())
        if scenario.vhost_target_relpath not in pre_hashes and cfg_file.exists():
            pre_hashes[scenario.vhost_target_relpath] = _sha256_path(cfg_file)

        spec = VhostRepairSpec(
            domain=scenario.domain,
            utility="site",
            current_docroot=scenario.current_docroot,
            desired_docroot=scenario.desired_docroot,
            config_path=cfg_file,
            new_config_content=scenario.proposed_config_content,
            webserver="nginx",
        )
        runner = _SandboxRunner(fail_nginx_test=scenario.simulate_nginx_failure)
        res = apply_vhost_repair(cap_inv, spec, runner, backup_dir)

        post_hashes: dict[str, str] = {}
        for rel in set(pre_hashes) | {scenario.vhost_target_relpath}:
            p = (fs_root / rel).resolve()
            if p.exists():
                post_hashes[rel] = _sha256_path(p)

        rollback_verified = False
        if res.status == "rolled_back" and res.receipt is not None:
            rollback_verified = all(res.receipt.verification.values()) and (
                pre_hashes.get(scenario.vhost_target_relpath) == post_hashes.get(scenario.vhost_target_relpath)
            )

        return SandboxResult(
            scenario_id=scenario.scenario_id,
            repair_status=res.status,
            pre_sha256=pre_hashes,
            post_sha256=post_hashes,
            rollback_verified=rollback_verified,
            receipt=res.receipt.model_dump(mode="json") if res.receipt else None,
        )
    finally:
        shutil.rmtree(temp_root, ignore_errors=True)
