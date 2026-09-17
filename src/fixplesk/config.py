"""Trusted inventory and operator configuration; secrets are environment references."""
from __future__ import annotations

import json
import os
import re
import tomllib
from pathlib import Path
from typing import Literal

from pydantic import Field, ValidationError, field_validator, model_validator

from .errors import AuthorizationError, ConfigurationError
from .models import Model, domain_name
from .security import atomic_write, check_private_file, https_url

METHODS = ("files", "wp_cli", "wp_toolkit", "plesk_cli", "plesk_rest", "plesk_xml", "agent", "journal", "http")


class Principal(Model):
    id: str = Field(min_length=1, max_length=128)
    role: Literal["admin", "user"] = "user"
    tenant_id: str = Field(min_length=1, max_length=128)
    allowed_domains: list[str] = Field(default_factory=list)
    allowed_subscriptions: list[str] = Field(default_factory=list)

    @field_validator("allowed_domains")
    @classmethod
    def valid_domains(cls, values: list[str]) -> list[str]:
        return [domain_name(v) for v in values]


class Target(Model):
    domain: str
    tenant_id: str
    subscription_id: str | None = None
    domain_id: int | None = Field(default=None, gt=0)
    plesk_client_id: int | None = Field(default=None, gt=0)
    dedicated_object_cache: bool = False
    document_root: Path | None = None
    unix_user: str | None = None
    instance_id: int | None = Field(default=None, gt=0)
    wp_backend: Literal["wp_cli", "wp_toolkit"] = "wp_cli"
    log_files: list[Path] = Field(default_factory=list, max_length=32)
    allowed_roots: list[Path] = Field(default_factory=list, max_length=32)
    php_version: str | None = None
    php_handler: str | None = None
    php_fpm_socket: Path | None = None
    php_fpm_service: str | None = None
    allowed_php_handlers: list[str] = Field(default_factory=list)
    allow_mutations: bool = False
    allow_multisite_changes: bool = False
    agent_url: str | None = None
    agent_user_env: str = "FIXPLESK_WP_USER"
    agent_password_env: str = "FIXPLESK_WP_APPLICATION_PASSWORD"
    probe_url: str | None = None

    _domain = field_validator("domain")(domain_name)

    @field_validator("unix_user")
    @classmethod
    def unix_name(cls, value: str | None) -> str | None:
        if value is not None and (value in {"root", "0"} or not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_.-]{0,63}", value)):
            raise ValueError("Nieprawidłowe konto systemowe WordPress (root zabroniony)")
        return value

    @field_validator("php_fpm_service")
    @classmethod
    def service_name(cls, value: str | None) -> str | None:
        if value is not None and not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,127}\.service", value):
            raise ValueError("Wymagana jawna nazwa jednostki *.service")
        return value

    @field_validator("document_root", "php_fpm_socket")
    @classmethod
    def absolute_path(cls, value: Path | None) -> Path | None:
        if value is not None and (not value.is_absolute() or ".." in value.parts):
            raise ValueError("Ścieżka musi być bezwzględna, bez '..'")
        return value

    @field_validator("allowed_roots", "log_files")
    @classmethod
    def absolute_paths(cls, values: list[Path]) -> list[Path]:
        for value in values:
            cls.absolute_path(value)
        return values

    @field_validator("agent_url", "probe_url")
    @classmethod
    def safe_url(cls, value: str | None) -> str | None:
        return https_url(value) if value else None

    @model_validator(mode="after")
    def same_site(self) -> Target:
        from urllib.parse import urlsplit
        for value in (self.agent_url, self.probe_url):
            if value and domain_name(urlsplit(value).hostname or "") != self.domain:
                raise ValueError("Adres agenta i sondy musi należeć do dokładnie tej domeny")
        return self


class PleskConfig(Model):
    base_url: str | None = None
    api_key_env: str = "PLESK_API_KEY"
    xml_login_env: str = "PLESK_LOGIN"
    xml_password_env: str = "PLESK_PASSWORD"
    ca_bundle: str | None = None

    @field_validator("base_url")
    @classmethod
    def validate_url(cls, value: str | None) -> str | None:
        return https_url(value, allow_path=False) if value else None


class SSHConfig(Model):
    host: str
    user: str
    port: int = Field(default=22, ge=1, le=65535)
    identity_file: Path | None = None
    known_hosts: Path | None = None

    @field_validator("host", "user")
    @classmethod
    def safe_token(cls, value: str) -> str:
        if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.:-]{0,252}", value):
            raise ValueError("Nieprawidłowy host/użytkownik SSH")
        return value


class CommandsConfig(Model):
    plesk: str = "/usr/sbin/plesk"
    wp: str = "/usr/local/bin/wp"
    systemctl: str = "/usr/bin/systemctl"
    journalctl: str = "/usr/bin/journalctl"
    runuser: str = "/usr/sbin/runuser"
    sudo: str = "/usr/bin/sudo"
    ssh: str = "/usr/bin/ssh"
    apache_service: str = "apache2.service"
    nginx_service: str = "nginx.service"
    timeout: int = Field(default=60, ge=1, le=1800)
    max_output_bytes: int = Field(default=2_000_000, ge=1024, le=16_000_000)

    @model_validator(mode="after")
    def valid(self) -> CommandsConfig:
        for field in ("plesk", "wp", "systemctl", "journalctl", "runuser", "sudo", "ssh"):
            val = getattr(self, field)
            if not Path(val).is_absolute() or "\x00" in val:
                raise ValueError("Pliki wykonywalne wymagają ścieżek bezwzględnych")
        Target.service_name(self.apache_service)
        Target.service_name(self.nginx_service)
        return self


# Audited model identifiers on 2026-09-16; aliases are not immutable weight pins.
DEEPSEEK_MODELS = ("deepseek-flash", "deepseek-v4-pro", "deepseek-v4-flash")

# Model identifiers confirmed against the live Z.ai models endpoint on 2026-09-16.
ZAI_MODELS = ("glm-5.3", "glm-5.3-flash", "glm-5.2", "glm-5.1", "glm-5", "glm-5-turbo")


class LLMConfig(Model):
    backend: Literal["litellm", "openrouter", "deepseek", "zai"] = "litellm"
    zai_plan: Literal["standard", "coding"] = "coding"
    api_key_env: str = Field(default="OPENROUTER_API_KEY", pattern=r"^[A-Z_][A-Z0-9_]{0,127}$")
    profile: str = Field(default="fast", min_length=1, max_length=64)
    profiles: dict[str, list[str]] = Field(default_factory=lambda: {"fast": [], "accurate": []})
    max_input_chars: int = Field(default=40_000, ge=2000, le=200_000)
    max_output_tokens: int = Field(default=2048, ge=128, le=65_536)
    max_attempts: int = Field(default=2, ge=1, le=5)
    timeout: int = Field(default=60, ge=1, le=600)
    include_log_samples: bool = False
    language: Literal["pl", "en"] = "pl"
    privacy_mode: Literal["strict", "redacted"] = "strict"
    require_zdr: bool = Field(default=True, strict=True)
    # Direct APIs do not inherit OpenRouter's provider-routing policy.
    accept_provider_data_policy: bool = Field(default=False, strict=True)
    thinking: Literal["enabled", "disabled"] = "enabled"
    reasoning_effort: Literal["low", "high", "max"] = "high"
    max_response_bytes: int = Field(default=1_048_576, ge=4096, le=4_194_304)

    @model_validator(mode="before")
    @classmethod
    def backend_defaults(cls, value):
        if isinstance(value, dict) and value.get("backend") == "deepseek":
            value = dict(value)
            # Only the omitted values get defaults. Never silently change consent.
            value.setdefault("api_key_env", "DEEPSEEK_API_KEY")
            value.setdefault("profiles", {"fast": ["deepseek-flash"], "accurate": ["deepseek-v4-pro"]})
            value.setdefault("max_output_tokens", 16384)
            value.setdefault("timeout", 180)
            value.setdefault("max_attempts", 1)
        if isinstance(value, dict) and value.get("backend") == "zai":
            value = dict(value)
            value.setdefault("api_key_env", "ZAI_API_KEY")
            value.setdefault("profiles", {"fast": ["glm-5.3-flash"], "accurate": ["glm-5.3"]})
            value.setdefault("max_output_tokens", 32768)
            value.setdefault("timeout", 180)
            value.setdefault("max_attempts", 1)
        return value

    @model_validator(mode="after")
    def provider_contract(self) -> LLMConfig:
        if len(self.profiles) > 32 or any(len(v) > 16 for v in self.profiles.values()):
            raise ValueError("Zbyt wiele profili/modeli LLM")
        if self.backend != "zai" and self.zai_plan != "coding":
            raise ValueError("zai_plan dotyczy wyłącznie backendu 'zai'")
        if self.backend in {"deepseek", "zai"}:
            provider = "DeepSeek" if self.backend == "deepseek" else "Z.ai"
            if self.require_zdr or not self.accept_provider_data_policy:
                raise ValueError(f"{provider} direct nie wymusza ZDR. Wymaga świadomego require_zdr=false "
                                 "i accept_provider_data_policy=true; inaczej zachowaj OpenRouter ZDR/offline.")
            if self.privacy_mode != "strict" or self.include_log_samples:
                raise ValueError(f"{provider} direct wymaga privacy_mode='strict' i include_log_samples=false")
            expected_key = "DEEPSEEK_API_KEY" if self.backend == "deepseek" else "ZAI_API_KEY"
            if self.api_key_env in {"OPENROUTER_API_KEY", "ZAI_API_KEY", "DEEPSEEK_API_KEY"} and self.api_key_env != expected_key:
                raise ValueError(f"Klucz innego dostawcy nie pasuje do backendu {self.backend}")
            allowed = DEEPSEEK_MODELS if self.backend == "deepseek" else ZAI_MODELS
            if any(m not in allowed for models in self.profiles.values() for m in models):
                raise ValueError("Nieobsługiwany model direct; sprawdź listę modeli tego backendu. "
                                 "deepseek-v4-flash to starszy alias, nie pin wersji.")
        else:
            if not self.require_zdr or self.accept_provider_data_policy:
                raise ValueError("Backend OpenRouter/LiteLLM wymaga require_zdr=true; nie zmienia polityki retencji")
            if self.api_key_env in {"DEEPSEEK_API_KEY", "ZAI_API_KEY"}:
                raise ValueError("Klucz direct wymaga dedykowanego backendu, nie OpenRouter")
            if self.max_output_tokens > 8192 or self.timeout > 180:
                raise ValueError("Dla istniejących backendów limit wynosi 8192 tokeny i 180 sekund")
        return self


class Config(Model):
    schema_version: Literal[1] = 1
    principal: Principal
    targets: list[Target] = Field(default_factory=list)
    methods: list[str] = Field(default_factory=lambda: ["files"])
    state_dir: Path = Field(default_factory=lambda: Path.home() / ".local/state/fixplesk")
    plesk: PleskConfig = Field(default_factory=PleskConfig)
    commands: CommandsConfig = Field(default_factory=CommandsConfig)
    ssh: SSHConfig | None = None
    llm: LLMConfig = Field(default_factory=LLMConfig)
    plugins: list[str] = Field(default_factory=list)
    max_log_bytes: int = Field(default=500_000, ge=1024, le=2_000_000)
    max_log_lines: int = Field(default=2000, ge=1, le=5000)
    plan_max_age_seconds: int = Field(default=3600, ge=60, le=86400)

    @field_validator("methods")
    @classmethod
    def valid_methods(cls, values: list[str]) -> list[str]:
        if not values or any(x not in METHODS for x in values):
            raise ValueError(f"Metody: {', '.join(METHODS)}")
        return list(dict.fromkeys(values))

    @model_validator(mode="after")
    def unique(self) -> Config:
        if len({x.domain for x in self.targets}) != len(self.targets):
            raise ValueError("Jedna domena może mieć tylko jeden wpis inventory")
        instance_ids = [x.instance_id for x in self.targets if x.instance_id is not None]
        if len(instance_ids) != len(set(instance_ids)):
            raise ValueError("instance_id WP Toolkit nie może wskazywać dwóch celów")
        return self

    def target(self, domain: str) -> Target:
        name = domain_name(domain)
        target = next((t for t in self.targets if t.domain == name), None)
        if target is None:
            raise AuthorizationError("Domena nie znajduje się w zatwierdzonym inventory")
        self.authorize(target)
        return target

    def authorize(self, target: Target, *, admin: bool = False) -> None:
        p = self.principal
        if admin and p.role != "admin":
            raise AuthorizationError("Operacja wymaga roli administratora")
        if p.role != "admin":
            if target.tenant_id != p.tenant_id:
                raise AuthorizationError("Nieprawidłowe konto/tenant")
            if target.domain not in p.allowed_domains:
                raise AuthorizationError("Brak domeny na liście dozwolonego dostępu")
            if p.allowed_subscriptions and target.subscription_id not in p.allowed_subscriptions:
                raise AuthorizationError("Subskrypcja poza przyznanym zakresem")

    def visible_targets(self) -> list[Target]:
        result = []
        for target in self.targets:
            try:
                self.authorize(target)
                result.append(target)
            except AuthorizationError:
                continue
        return result


def default_path() -> Path:
    return Path(os.environ.get("FIXPLESK_CONFIG", str(Path.home() / ".config/fixplesk/config.toml")))


def load_config(path: Path | None = None) -> Config:
    path = (path or default_path()).expanduser()
    if not path.exists():
        raise ConfigurationError("Brak konfiguracji. Uruchom: fixplesk init")
    check_private_file(path)
    try:
        if path.stat().st_size > 1_000_000:
            raise ConfigurationError("Konfiguracja przekracza 1 MB")
        return Config.model_validate(tomllib.loads(path.read_text(encoding="utf-8")))
    except (tomllib.TOMLDecodeError, ValidationError) as exc:
        # Pydantic errors may include input values, so do not print the whole exception.
        raise ConfigurationError(f"Nieprawidłowa konfiguracja ({type(exc).__name__}); sprawdź schemat") from exc


def init_config(path: Path, *, domain: str = "example.com", tenant: str = "local",
                root: str = "/var/www/vhosts/example.com/httpdocs", model: str = "",
                role: str = "user") -> None:
    name = domain_name(domain)
    q = lambda value: json.dumps(value, ensure_ascii=False)
    models = f"[{q(model)}]" if model else "[]"
    text = f'''# fixplesk: zaufane inventory operatora; plik 0600, nie konfiguracja od klienta HTTP.
schema_version = 1
methods = ["files"]

[principal]
id = {q(tenant)}
role = {q(role)}
tenant_id = {q(tenant)}
allowed_domains = [{q(name)}]

[[targets]]
domain = {q(name)}
tenant_id = {q(tenant)}
document_root = {q(root)}
allowed_roots = [{q(root)}]
log_files = [{q(root + "/wp-content/debug.log")}]
allow_mutations = false
# unix_user = "hosting_user"
# wp_backend = "wp_toolkit"
# instance_id = 1
# php_fpm_service = "plesk-php83-fpm.service"  # sprawdź rzeczywistą usługę

[llm]
backend = "litellm"
api_key_env = "OPENROUTER_API_KEY"
profile = "fast"
privacy_mode = "strict"
require_zdr = true
include_log_samples = false
[llm.profiles]
fast = {models}
accurate = []
'''
    Config.model_validate(tomllib.loads(text))
    atomic_write(path, text, overwrite=False)
