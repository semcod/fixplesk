"""Closed registry of named operations. Rules never supply a command or executable."""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any, Callable, Literal

from pydantic import Field, ValidationError, field_validator

from .config import Config, Target
from .errors import AuthorizationError, CapabilityError, RuleError
from .models import Model, domain_name
from .providers.wordpress import wp_argv


class BoundArgs(Model):
    domain: str | None = None
    instance_id: int | None = Field(default=None, gt=0, strict=True)


class PluginArgs(BoundArgs):
    plugin: str = Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")


class ThemeArgs(BoundArgs):
    theme: str = Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")


class VersionArgs(BoundArgs):
    version: str = Field(pattern=r"^\d+\.\d+(?:\.\d+)?(?:-[a-zA-Z0-9.]+)?$")


class SearchReplaceArgs(BoundArgs):
    old: str = Field(min_length=1, max_length=2000)
    new: str = Field(max_length=2000)
    dry_run: bool = True

    @field_validator("old", "new")
    @classmethod
    def positional(cls, value: str) -> str:
        if value.startswith("-") or any(c in value for c in "\x00\r\n"):
            raise ValueError("Nieprawidłowy argument pozycyjny")
        return value


class PHPArgs(BoundArgs):
    handler_id: str = Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")


class WAFArgs(BoundArgs):
    mode: Literal["on", "detection-only", "off"]


class WAFRuleArgs(WAFArgs):
    rule_id: int = Field(gt=0, le=999_999_999, strict=True)


class HTTPArgs(BoundArgs):
    expected: int = Field(default=200, ge=100, le=599, strict=True)


class CloneArgs(BoundArgs):
    target_domain: str
    target_path: str = Field(min_length=1, max_length=255)

    _domain = field_validator("target_domain")(domain_name)

    @field_validator("target_path")
    @classmethod
    def relative(cls, value: str) -> str:
        p = PurePosixPath(value)
        if p.is_absolute() or ".." in p.parts or value in {".", ""} or not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_./-]*", value):
            raise ValueError("Klonowanie wymaga niepustej względnej ścieżki staging bez '..'")
        return value


class InstallArgs(BoundArgs):
    # Installation uses the domain default document root, no arbitrary server path.
    pass


Builder = Callable[[Config, Target, Any], list[str] | None]


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    params: type[BoundArgs]
    builder: Builder
    mutating: bool = False
    backup_required: bool = False
    admin_only: bool = False
    server_wide: bool = False
    wordpress_code: bool = False
    destructive: bool = False
    available: bool = True
    unavailable_reason: str = ""

    def impact_class(self) -> Literal["read_only", "safe_mutation", "destructive"]:
        if self.destructive:
            return "destructive"
        if self.mutating:
            return "safe_mutation"
        return "read_only"

    def metadata(self) -> dict[str, Any]:
        return {"name": self.name, "description": self.description,
                "mutating": self.mutating, "backup_required": self.backup_required,
                "admin_only": self.admin_only, "server_wide": self.server_wide,
                "wordpress_code": self.wordpress_code, "destructive": self.destructive,
                "impact_class": self.impact_class(),
                "available": self.available,
                "unavailable_reason": self.unavailable_reason,
                "parameters": self.params.model_json_schema()}


class ToolRegistry:
    def __init__(self):
        self._tools: dict[str, ToolSpec] = {}

    def register(self, spec: ToolSpec) -> None:
        if spec.name in self._tools:
            raise RuleError(f"Nie można nadpisać narzędzia {spec.name}")
        if not re.fullmatch(r"[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*", spec.name):
            raise RuleError("Nieprawidłowa nazwa narzędzia")
        self._tools[spec.name] = spec

    def get(self, name: str) -> ToolSpec:
        if name not in self._tools:
            raise RuleError(f"Nieznane narzędzie: {name[:100]}")
        return self._tools[name]

    def list(self) -> list[dict[str, Any]]:
        return [spec.metadata() for _, spec in sorted(self._tools.items())]

    def validate(self, name: str, args: dict[str, Any], allow_templates: bool = False) -> None:
        spec = self.get(name)
        fields = spec.params.model_fields
        if set(args) - set(fields):
            raise RuleError(f"Nieznane argumenty narzędzia {name}")
        required = {key for key, info in fields.items() if info.is_required()}
        if required - set(args):
            raise RuleError(f"Brak wymaganych argumentów narzędzia {name}")
        templated = allow_templates and any(isinstance(v, str) and "{{" in v for v in args.values())
        if not templated:
            try:
                spec.params.model_validate(args)
            except ValidationError as exc:
                raise RuleError(f"Nieprawidłowe argumenty narzędzia {name}") from exc
        elif any(isinstance(v, (dict, list)) for v in args.values()):
            raise RuleError("Argumenty narzędzi muszą być skalarne")

    def prepare(self, config: Config, target: Target, name: str, args: dict[str, Any]) -> tuple[ToolSpec, BoundArgs, list[str] | None]:
        self.validate(name, args)
        spec = self.get(name)
        config.authorize(target, admin=spec.admin_only)
        values = spec.params.model_validate(args)
        if values.domain is not None and domain_name(values.domain) != target.domain:
            raise AuthorizationError("Reguła nie może zmienić domeny wykonania")
        if values.instance_id is not None and values.instance_id != target.instance_id:
            raise AuthorizationError("Reguła nie może zmienić instance_id")
        if not spec.available:
            raise CapabilityError(spec.unavailable_reason)
        return spec, values, spec.builder(config, target, values)


def _wp(command: list[str], extra: Callable[[Any], list[str]] | None = None) -> Builder:
    return lambda c, t, a: wp_argv(c, t, command + (extra(a) if extra else []))


def _wpt(command: str) -> Builder:
    def build(c: Config, t: Target, a: Any) -> list[str]:
        if t.instance_id is None:
            raise CapabilityError("Narzędzie WP Toolkit wymaga instance_id")
        return [c.commands.plesk, "ext", "wp-toolkit", command,
                "-instance-id", str(t.instance_id)]
    return build


def _service(c: Config, t: Target) -> str:
    if not t.php_fpm_service:
        raise CapabilityError("Ustaw rzeczywiste php_fpm_service; nazwa nie jest zgadywana z wersji PHP")
    return t.php_fpm_service


def _php(c: Config, t: Target, a: PHPArgs) -> list[str]:
    if a.handler_id not in t.allowed_php_handlers:
        raise AuthorizationError("Handler PHP nie znajduje się na zatwierdzonej liście celu")
    return [c.commands.plesk, "bin", "subscription", "--update", t.domain,
            "-php_handler_id", a.handler_id]


def _clone(c: Config, t: Target, a: CloneArgs) -> list[str]:
    if t.instance_id is None:
        raise CapabilityError("Klonowanie wymaga instance_id źródła")
    destination = c.target(a.target_domain)
    c.authorize(destination, admin=True)
    if not destination.allow_mutations:
        raise AuthorizationError("Cel klonowania nie zezwala na zmiany")
    if destination.domain == t.domain:
        raise AuthorizationError("Ta wersja wymaga osobnej domeny staging")
    return [c.commands.plesk, "ext", "wp-toolkit", "--clone", "-source-instance-id",
            str(t.instance_id), "-target-domain-name", destination.domain,
            "-target-path", a.target_path]  # never --force-overwrite


def default_registry() -> ToolRegistry:
    registry = ToolRegistry()
    def add(name: str, desc: str, params: type[BoundArgs], builder: Builder, **kwargs: Any) -> None:
        registry.register(ToolSpec(name, desc, params, builder, **kwargs))

    readonly = [
        ("core_version", "Wersja WordPress", ["core", "version"]),
        ("plugin_list", "Lista wtyczek", ["plugin", "list", "--format=json"]),
        ("theme_list", "Lista motywów", ["theme", "list", "--format=json"]),
        ("site_url", "Adres witryny", ["option", "get", "siteurl"]),
        ("db_check", "Sprawdzenie tabel bazy (bez naprawy)", ["db", "check"]),
        ("core_verify_checksums", "Weryfikacja sum core", ["core", "verify-checksums"]),
        ("plugin_verify_checksums", "Weryfikacja sum wtyczek z repozytorium", ["plugin", "verify-checksums", "--all"]),
        ("cron_list", "Zdarzenia WP-Cron", ["cron", "event", "list", "--format=json"]),
        ("maintenance_status", "Stan trybu maintenance", ["maintenance-mode", "status"]),
        ("cli_info", "Środowisko WP-CLI", ["cli", "info", "--format=json"]),
        ("core_check_update", "Dostępne aktualizacje core", ["core", "check-update", "--format=json"]),
    ]
    for name, desc, command in readonly:
        add(f"wp_cli.{name}", desc, BoundArgs, _wp(command), wordpress_code=True)
    add("wp_cli.plugin_info", "Odczyt stanu i wersji wskazanej wtyczki", PluginArgs,
        _wp(["plugin", "get"], lambda a: [a.plugin, "--fields=name,status,version", "--format=json"]), wordpress_code=True)
    add("wp_cli.core_is_installed", "Czy baza WordPress jest zainstalowana", BoundArgs,
        _wp(["core", "is-installed"]), wordpress_code=True)
    add("wp_cli.maintenance_is_active", "Kod 0: maintenance aktywny; kod 1 wymaga wykluczenia błędu bootstrap", BoundArgs,
        _wp(["maintenance-mode", "is-active"]), wordpress_code=True)
    mutations = [
        ("core_update", "Aktualizacja core", ["core", "update"], True),
        ("plugin_update_all", "Aktualizacja wszystkich wtyczek", ["plugin", "update", "--all"], True),
        ("theme_update_all", "Aktualizacja wszystkich motywów", ["theme", "update", "--all"], True),
        ("cache_flush", "Wyczyszczenie cache obiektowego WP", ["cache", "flush"], False),
        ("rewrite_flush", "Miękkie odświeżenie reguł permalinków (bez --hard)", ["rewrite", "flush"], True),
        ("db_repair", "Naprawa tabel bazy; nie jest gwarantowana dla każdego silnika tabel", ["db", "repair"], True),
        ("maintenance_activate", "Włączenie maintenance", ["maintenance-mode", "activate"], False),
        ("maintenance_deactivate", "Wyłączenie maintenance", ["maintenance-mode", "deactivate"], False),
        ("plugin_autoupdates_enable", "Autoaktualizacje wszystkich wtyczek", ["plugin", "auto-updates", "enable", "--all"], True),
        ("theme_autoupdates_enable", "Autoaktualizacje wszystkich motywów", ["theme", "auto-updates", "enable", "--all"], True),
    ]
    for name, desc, command, backup in mutations:
        add(f"wp_cli.{name}", desc, BoundArgs, _wp(command), mutating=True,
            backup_required=backup, wordpress_code=True)
    for name, action in (("plugin_update", "update"), ("plugin_activate", "activate"), ("plugin_deactivate", "deactivate")):
        add(f"wp_cli.{name}", f"{action}: wskazana wtyczka", PluginArgs,
            _wp(["plugin", action], lambda a: [a.plugin]), mutating=True,
            backup_required=True, wordpress_code=True)
    add("wp_cli.theme_activate", "Włączenie wybranego motywu", ThemeArgs,
        _wp(["theme", "activate"], lambda a: [a.theme]), mutating=True, backup_required=True, wordpress_code=True)
    add("wp_cli.core_reinstall", "Ponowne pobranie jawnie wskazanej wersji core bez wp-content", VersionArgs,
        _wp(["core", "download"], lambda a: [f"--version={a.version}", "--skip-content", "--force"]),
        mutating=True, backup_required=True, wordpress_code=True)
    add("wp_cli.search_replace", "Search-replace; domyślnie natywne --dry-run, bez GUID", SearchReplaceArgs,
        _wp(["search-replace"], lambda a: [a.old, a.new, "--skip-columns=guid", "--precise"] + (["--dry-run"] if a.dry_run else [])),
        mutating=True, backup_required=True, wordpress_code=True)
    add("wp_toolkit.info", "Metadane instancji WP Toolkit", BoundArgs, _wpt("--info"), admin_only=True)
    add("wp_toolkit.clear_cache", "Cache wybranej instalacji przez WP Toolkit", BoundArgs,
        _wpt("--clear-cache"), admin_only=True, mutating=True, wordpress_code=True)
    add("wp_toolkit.clone", "Klon do zatwierdzonej domeny staging, bez nadpisywania", CloneArgs,
        _clone, admin_only=True, mutating=True, backup_required=True, wordpress_code=True)
    add("wp_toolkit.install", "Instalacja WordPress w katalogu domyślnym domeny", InstallArgs,
        lambda c, t, a: [c.commands.plesk, "ext", "wp-toolkit", "--install", "-domain-name", t.domain],
        admin_only=True, mutating=True, backup_required=True)
    add("plesk.php_handler_list", "Zainstalowane handlery PHP", BoundArgs,
        lambda c, t, a: [c.commands.plesk, "bin", "php_handler", "--list"], admin_only=True)
    add("plesk.php_switch", "Zmiana handlera z zatwierdzonej listy", PHPArgs, _php,
        admin_only=True, mutating=True, backup_required=True)
    add("plesk.php_settings", "Odczyt konfiguracji PHP domeny", BoundArgs,
        lambda c, t, a: [c.commands.plesk, "bin", "subscription", "--show-php-settings", t.domain], admin_only=True)
    add("plesk.web_settings", "Odczyt konfiguracji web domeny", BoundArgs,
        lambda c, t, a: [c.commands.plesk, "bin", "subscription", "--show-web-server-settings", t.domain], admin_only=True)
    add("plesk.modsecurity_status", "Odczyt trybu WAF domeny", BoundArgs,
        lambda c, t, a: [c.commands.plesk, "bin", "subscription", "--show-web-app-firewall", t.domain], admin_only=True)
    add("plesk.modsecurity_mode", "Jawna zmiana trybu WAF; off/detection-only osłabia ochronę", WAFArgs,
        lambda c, t, a: [c.commands.plesk, "bin", "subscription", "--update-web-app-firewall", t.domain,
                         "-waf-rule-engine", a.mode], admin_only=True, mutating=True, backup_required=True)
    add("plesk.restart_php_fpm", "Restart skonfigurowanej jednostki PHP-FPM (może dotyczyć wielu witryn)", BoundArgs,
        lambda c, t, a: [c.commands.systemctl, "restart", _service(c, t)],
        admin_only=True, server_wide=True, mutating=True)
    for component in ("nginx", "apache"):
        add(f"plesk.restart_{component}", f"Restart współdzielonej usługi {component}", BoundArgs,
            lambda c, t, a, name=component: [c.commands.systemctl, "restart", getattr(c.commands, f"{name}_service")],
            admin_only=True, server_wide=True, mutating=True)
    add("plesk.extension_list", "Lista rozszerzeń Plesk", BoundArgs,
        lambda c, t, a: [c.commands.plesk, "bin", "extension", "--list"], admin_only=True)
    add("plesk.repair_web", "Plesk repair web dla jednej domeny", BoundArgs,
        lambda c, t, a: [c.commands.plesk, "repair", "web", t.domain, "-y"],
        admin_only=True, mutating=True, backup_required=True)
    add("checks.php_fpm_socket", "Czy skonfigurowana ścieżka jest socketem", BoundArgs,
        lambda c, t, a: ["/usr/bin/test", "-S", str(t.php_fpm_socket)] if t.php_fpm_socket else _missing("php_fpm_socket"))
    add("checks.document_root", "Czy skonfigurowany document_root istnieje", BoundArgs,
        lambda c, t, a: ["/usr/bin/test", "-d", str(t.document_root)] if t.document_root else _missing("document_root"))
    add("checks.php_fpm_active", "Czy jednostka PHP-FPM jest aktywna", BoundArgs,
        lambda c, t, a: [c.commands.systemctl, "is-active", "--quiet", _service(c, t)], admin_only=True)
    add("checks.http_status", "Sonda HEAD na jawnym probe_url", HTTPArgs,
        lambda c, t, a: None if t.probe_url else _missing("probe_url"))
    for name, params, reason in (
        ("plesk.modsecurity_switch_rule", WAFRuleArgs,
         "Wyłączenie WAF po ID: procedura ręczna w panelu. Nie potwierdzono uniwersalnego publicznego CLI; nie zmieniam plików vhost."),
        ("wp_toolkit.repair_instance", BoundArgs,
         "Brak potwierdzonego uniwersalnego --repair WP Toolkit. Użyj checksums/db check i procedury KB; nie edytuję SQLite Toolkitu."),
        ("wp_toolkit.security_scan", BoundArgs,
         "Security hardening/scan i Smart Updates zależą od wersji/licencji WP Toolkit; użyj panelu i testów staging."),
    ):
        add(name, reason, params, lambda c, t, a: None, admin_only=True, available=False,
            unavailable_reason=reason, mutating=True, backup_required=True)
    return registry


def _missing(name: str) -> Any:
    raise CapabilityError(f"Uzupełnij {name} w zaufanym inventory")
