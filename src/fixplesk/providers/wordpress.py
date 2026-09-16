"""WP-CLI, the WP Toolkit WP-CLI wrapper and the authenticated read-only agent."""
from __future__ import annotations

import os
import pwd
from typing import Any
from urllib.parse import urlsplit

import httpx

from ..config import Config, Target
from ..errors import AuthorizationError, CapabilityError, TransportError
from ..security import redact
from ..transport import HTTP, CommandResult, Runner
from .plesk import require_env


def wp_argv(config: Config, target: Target, args: list[str], *, backend: str | None = None) -> list[str]:
    """Bind target from trusted inventory, not arguments returned by a rule/LLM."""
    config.authorize(target)
    backend = backend or target.wp_backend
    if backend == "wp_toolkit":
        config.authorize(target, admin=True)
        if target.instance_id is None:
            raise CapabilityError("WP Toolkit wymaga instance_id w inventory")
        return [config.commands.plesk, "ext", "wp-toolkit", "--wp-cli", "-instance-id",
                str(target.instance_id), "--", *args, "--skip-plugins", "--skip-themes"]
    if not target.document_root:
        raise CapabilityError("WP-CLI wymaga document_root w inventory")
    if not target.unix_user:
        raise CapabilityError("WP-CLI wymaga unix_user w inventory")
    prefix: list[str] = []
    if config.ssh:
        if config.ssh.user != target.unix_user:
            prefix = [config.commands.sudo, "-n", "-u", target.unix_user, "--"]
    else:
        try:
            owner = pwd.getpwnam(target.unix_user)
        except KeyError as exc:
            raise CapabilityError("Konto systemowe WP nie istnieje") from exc
        if owner.pw_uid == 0:
            raise AuthorizationError("Uruchamianie WordPress jako UID 0 jest zabronione")
        if os.geteuid() == 0:
            prefix = [config.commands.runuser, "--user", target.unix_user, "--"]
        elif os.geteuid() != owner.pw_uid:
            raise AuthorizationError("Uruchom WP-CLI jako właściciel instalacji")
    return [*prefix, config.commands.wp, f"--path={target.document_root}",
            "--skip-plugins", "--skip-themes", *args]


class WordPressCLI:
    def __init__(self, config: Config, runner: Runner, backend: str | None = None):
        self.config, self.runner, self.backend = config, runner, backend

    def run(self, target: Target, args: list[str]) -> CommandResult:
        return self.runner.run(wp_argv(self.config, target, args, backend=self.backend))

    def collect(self, target: Target) -> tuple[dict[str, Any], list[str]]:
        data: dict[str, Any] = {}
        warnings = []
        queries = {
            "core_version": (["core", "version"], False),
            "plugins": (["plugin", "list", "--format=json"], True),
            "themes": (["theme", "list", "--format=json"], True),
            "site_url": (["option", "get", "siteurl"], False),
            "home_url": (["option", "get", "home"], False),
            "table_prefix": (["config", "get", "table_prefix", "--type=variable"], False),
        }
        for key, (command, as_json) in queries.items():
            try:
                result = self.run(target, command)
                value = result.json() if as_json else result.checked().stdout.strip()
                if as_json and not isinstance(value, list):
                    raise TransportError("Lista WP-CLI ma niepoprawny format")
                data[key] = redact(value)
            except (TransportError, CapabilityError, AuthorizationError) as exc:
                warnings.append(f"wp_cli/{key}: {redact(str(exc))}")
        for constant, key in (("WP_DEBUG", "debug_mode"), ("WP_DEBUG_DISPLAY", "debug_display"),
                              ("MULTISITE", "multisite")):
            try:
                result = self.run(target, ["config", "get", constant, "--type=constant"])
                if result.returncode == 0:
                    val = result.stdout.strip().lower()
                    if val in {"true", "1", "false", "0", ""}:
                        data[key] = val in {"true", "1"}
                    else:
                        warnings.append(f"Nie można zinterpretować stałej {constant}")
                elif "is not defined" in result.stderr and constant in result.stderr:
                    data[key] = False
                else:
                    warnings.append(f"wp_cli/{constant}: odczyt niedostępny (exit {result.returncode})")
            except (TransportError, CapabilityError, AuthorizationError) as exc:
                warnings.append(f"wp_cli/{constant}: {redact(str(exc))}")
        return data, warnings

    def ensure_single_site(self, target: Target) -> None:
        """Recheck live configuration before mutations; unknown is not false."""
        if target.allow_multisite_changes:
            return
        result = self.run(target, ["config", "get", "MULTISITE", "--type=constant"])
        if result.returncode == 0 and result.stdout.strip().lower() in {"false", "0", ""}:
            return
        if (result.returncode != 0 and "is not defined" in result.stderr
                and "MULTISITE" in result.stderr):
            return
        raise AuthorizationError("Multisite lub nieznany stan: operacja wstrzymana; sprawdź zakres sieci")


class WordPressAgent:
    def __init__(self, config: Config, http: HTTP):
        self.config, self.http = config, http

    def collect(self, target: Target) -> dict[str, Any]:
        self.config.authorize(target)
        if not target.agent_url:
            raise CapabilityError("Brak agent_url; zainstaluj dołączoną wtyczkę i ustaw HTTPS")
        auth = httpx.BasicAuth(require_env(target.agent_user_env), require_env(target.agent_password_env))
        result = self.http.json("GET", target.agent_url.rstrip("/") + "/wp-json/fixplesk/v1/snapshot",
                                read_only=True, auth=auth)
        if not isinstance(result, dict) or result.get("schema_version") != 1:
            raise TransportError("Niepoprawna wersja odpowiedzi agenta")
        data = result.get("wordpress")
        if not isinstance(data, dict):
            raise TransportError("Agent nie zwrócił danych WordPress")
        try:
            reported = urlsplit(str(data.get("site_url", ""))).hostname
        except ValueError as exc:
            raise AuthorizationError("Agent zwrócił nieprawidłową tożsamość domeny") from exc
        if not reported or reported.lower() != target.domain:
            raise AuthorizationError("Agent nie potwierdził domeny zgodnej z inventory")
        allowed = {"core_version", "php_version", "plugins", "themes", "site_url", "home_url",
                   "debug_mode", "debug_display", "multisite", "table_prefix", "memory_limit",
                   "db_version", "wp_cache", "auto_update_core", "blog_id", "inventory_truncated"}
        return redact({k: v for k, v in data.items() if k in allowed})
