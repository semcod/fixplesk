"""Version-aware Plesk, OS, extension, and CLI capability discovery (FIX-001)."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import Any, Literal

from pydantic import ConfigDict, Field, field_validator

from .errors import CapabilityError
from .models import Model, Snapshot, utcnow
from .security import redact


class OSProfile(Model):
    model_config = ConfigDict(extra="forbid", frozen=True)

    distro: str = Field(min_length=1, max_length=64)
    version: str = Field(min_length=1, max_length=64)
    arch: str = Field(default="x86_64", min_length=1, max_length=32)


class PleskProfile(Model):
    model_config = ConfigDict(extra="forbid", frozen=True)

    version: str = Field(min_length=1, max_length=64)
    edition: str = Field(default="Obsidian", min_length=1, max_length=64)
    panel_port: int = Field(default=8443, ge=1, le=65535)


class ExtensionInfo(Model):
    model_config = ConfigDict(extra="forbid", frozen=True)

    slug: str = Field(min_length=1, max_length=128)
    version: str = Field(min_length=1, max_length=64)
    enabled: bool = True


class CommandCapability(Model):
    model_config = ConfigDict(extra="forbid", frozen=True)

    utility: str = Field(min_length=1, max_length=64)
    binary: str = Field(min_length=1, max_length=256)
    supported_options: tuple[str, ...] = ()
    supported_subcommands: tuple[str, ...] = ()


class CapabilityInventory(Model):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal[1] = 1
    captured_at: datetime = Field(default_factory=utcnow)
    os_profile: OSProfile
    plesk_profile: PleskProfile
    extensions: tuple[ExtensionInfo, ...] = ()
    commands: dict[str, CommandCapability] = Field(default_factory=dict)
    inventory_sha256: str = ""

    _aware = field_validator("captured_at")(Snapshot.aware.__func__)


def discover_capabilities(profile_data: dict[str, Any]) -> CapabilityInventory:
    """Build an immutable, secret-free CapabilityInventory from observed profile data."""
    safe_data = redact(profile_data)
    os_prof = OSProfile.model_validate(safe_data["os"])
    plesk_prof = PleskProfile.model_validate(safe_data["plesk"])
    extensions = tuple(
        ExtensionInfo.model_validate(ext)
        for ext in sorted(safe_data.get("extensions", []), key=lambda x: str(x.get("slug", "")))
    )
    commands: dict[str, CommandCapability] = {}
    for util, cmd_data in sorted((safe_data.get("commands") or {}).items()):
        commands[util] = CommandCapability.model_validate({"utility": util, **cmd_data})

    raw_for_hash = {
        "os": os_prof.model_dump(mode="json"),
        "plesk": plesk_prof.model_dump(mode="json"),
        "extensions": [e.model_dump(mode="json") for e in extensions],
        "commands": {k: v.model_dump(mode="json") for k, v in commands.items()},
    }
    digest = hashlib.sha256(json.dumps(raw_for_hash, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()

    captured = safe_data.get("captured_at") or utcnow()
    return CapabilityInventory(
        captured_at=captured,
        os_profile=os_prof,
        plesk_profile=plesk_prof,
        extensions=extensions,
        commands=commands,
        inventory_sha256=digest,
    )


def require_supported(
    inventory: CapabilityInventory,
    utility: str,
    *,
    options: list[str] | tuple[str, ...] = (),
    subcommand: str | None = None,
) -> CommandCapability:
    """Fail closed if `utility`, `subcommand`, or any option is absent from `inventory`."""
    cap = inventory.commands.get(utility)
    if cap is None:
        raise CapabilityError(f"Nieznane lub nieobsługiwane narzędzie CLI: {utility}", error_code="FIXPLESK-CAP-001")
    if subcommand is not None and subcommand not in cap.supported_subcommands:
        raise CapabilityError(
            f"Nieobsługiwana podkomenda '{subcommand}' dla {utility} ({inventory.plesk_profile.version})",
            error_code="FIXPLESK-CAP-001",
        )
    for opt in options:
        if opt not in cap.supported_options:
            raise CapabilityError(
                f"Nieobsługiwana opcja '{opt}' dla {utility} ({inventory.plesk_profile.version})",
                error_code="FIXPLESK-CAP-001",
            )
    return cap
