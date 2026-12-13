"""WordPress recovery diagnostics without requiring WP-CLI (FIX-007)."""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Literal

from pydantic import ConfigDict, Field

from .models import Model
from .security import redact

_WP_VERSION_RE = re.compile(r"\$wp_version\s*=\s*['\"]([^'\"]+)['\"]")
_WP_DEFINE_RE = re.compile(r"define\(\s*['\"]([A-Z0-9_]+)['\"]\s*,\s*['\"]([^'\"]*)['\"]\s*\)")
_WP_PREFIX_RE = re.compile(r"\$table_prefix\s*=\s*['\"]([^'\"]+)['\"]")
_SENSITIVE_WP_KEYS = frozenset({
    "DB_PASSWORD",
    "DB_USER",
    "AUTH_KEY",
    "SECURE_AUTH_KEY",
    "LOGGED_IN_KEY",
    "NONCE_KEY",
    "AUTH_SALT",
    "SECURE_AUTH_SALT",
    "LOGGED_IN_SALT",
    "NONCE_SALT",
})


class WPRecoveryAction(Model):
    model_config = ConfigDict(extra="forbid")

    action_id: str
    title: str
    explanation: str
    impact: Literal["read_only", "safe_mutation", "destructive"] = "safe_mutation"
    requires_approval: bool = True
    wp_cli_required: bool = False


class WPRecoveryDiagnosis(Model):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1] = 1
    dry_run: Literal[True] = True
    wp_cli_used: Literal[False] = False
    docroot: str
    wordpress_detected: bool
    wp_version: str | None = None
    wp_config_present: bool = False
    wp_config_defines: dict[str, str] = Field(default_factory=dict)
    table_prefix: str | None = None
    maintenance_file_present: bool = False
    plugins: list[str] = Field(default_factory=list)
    themes: list[str] = Field(default_factory=list)
    permission_warnings: list[str] = Field(default_factory=list)
    health_issues: list[str] = Field(default_factory=list)
    suggested_actions: list[WPRecoveryAction] = Field(default_factory=list)


def _safe_parse_wp_config(path: Path) -> tuple[dict[str, str], str | None]:
    text = path.read_text(encoding="utf-8", errors="replace")
    defines: dict[str, str] = {}
    for key, val in _WP_DEFINE_RE.findall(text):
        if key in _SENSITIVE_WP_KEYS or "SECRET" in key or "PASSWORD" in key or "KEY" in key or "SALT" in key:
            defines[key] = "[REDACTED]"
        else:
            defines[key] = redact(val)
    m_prefix = _WP_PREFIX_RE.search(text)
    return defines, (m_prefix.group(1) if m_prefix else None)


def diagnose_wordpress_recovery(docroot: Path) -> WPRecoveryDiagnosis:
    """Inspect a WordPress docroot statically without WP-CLI and redact wp-config secrets."""
    root = docroot.resolve()
    wp_config = root / "wp-config.php"
    version_file = root / "wp-includes" / "version.php"
    maintenance_file = root / ".maintenance"

    wp_detected = wp_config.is_file() or version_file.is_file() or (root / "wp-load.php").is_file()
    wp_version: str | None = None
    if version_file.is_file():
        m = _WP_VERSION_RE.search(version_file.read_text(encoding="utf-8", errors="replace"))
        if m:
            wp_version = m.group(1)

    defines: dict[str, str] = {}
    table_prefix: str | None = None
    health_issues: list[str] = []
    perm_warnings: list[str] = []
    actions: list[WPRecoveryAction] = []

    if wp_config.is_file():
        defines, table_prefix = _safe_parse_wp_config(wp_config)
        if os.name == "posix":
            mode = wp_config.stat().st_mode & 0o777
            if mode & 0o004:
                perm_warnings.append(f"wp-config.php jest czytelny dla other (mode={oct(mode)})")
                actions.append(WPRecoveryAction(
                    action_id="wp-restrict-config-perms",
                    title="Ogranicz uprawnienia wp-config.php do 0640/0600",
                    explanation="Plik wp-config.php ma bit odczytu dla other; ograniczenie uprawnień zmniejsza ryzyko wycieku.",
                    impact="safe_mutation",
                ))
        if defines.get("WP_DEBUG", "").lower() == "true":
            health_issues.append("WP_DEBUG jest włączone w wp-config.php")
            actions.append(WPRecoveryAction(
                action_id="wp-disable-debug",
                title="Wyłącz WP_DEBUG po zakończeniu diagnostyki",
                explanation="Pozostawione WP_DEBUG=true może ujawniać ścieżki serwera odwiedzającym.",
                impact="safe_mutation",
            ))
    elif wp_detected:
        health_issues.append("Brak pliku wp-config.php w wykrytej instalacji WordPress")
        actions.append(WPRecoveryAction(
            action_id="wp-restore-config",
            title="Zweryfikuj brakujący wp-config.php z kopii zapasowej",
            explanation="Instalacja ma pliki rdzenia WP, ale brakuje wp-config.php; odtwórz z bezpiecznej kopii.",
            impact="destructive",
        ))

    if maintenance_file.is_file():
        health_issues.append("Wykryto aktywny plik .maintenance blokujący witrynę")
        actions.append(WPRecoveryAction(
            action_id="wp-clear-maintenance",
            title="Usuń zablokowany plik .maintenance po weryfikacji aktualizacji",
            explanation="Obecność .maintenance powoduje HTTP 503; usuń go dopiero po upewnieniu się, że aktualizacja nie trwa.",
            impact="safe_mutation",
        ))

    plugins_dir = root / "wp-content" / "plugins"
    themes_dir = root / "wp-content" / "themes"
    plugins = sorted(p.name for p in plugins_dir.iterdir() if p.is_dir()) if plugins_dir.is_dir() else []
    themes = sorted(t.name for t in themes_dir.iterdir() if t.is_dir()) if themes_dir.is_dir() else []

    if os.name == "posix" and root.is_dir():
        for folder in (root, plugins_dir, themes_dir):
            if folder.is_dir() and (folder.stat().st_mode & 0o002):
                perm_warnings.append(f"Katalog {folder.name} ma prawo zapisu dla world (o+w)")
                actions.append(WPRecoveryAction(
                    action_id=f"wp-chmod-dir-{folder.name}",
                    title=f"Usuń prawo zapisu o+w z katalogu {folder.name}",
                    explanation="Zapisywalny dla wszystkich katalog umożliwia nieautoryzowaną modyfikację kodu.",
                    impact="safe_mutation",
                ))

    return WPRecoveryDiagnosis(
        docroot=str(root),
        wordpress_detected=wp_detected,
        wp_version=wp_version,
        wp_config_present=wp_config.is_file(),
        wp_config_defines=defines,
        table_prefix=table_prefix,
        maintenance_file_present=maintenance_file.is_file(),
        plugins=plugins,
        themes=themes,
        permission_warnings=perm_warnings,
        health_issues=health_issues,
        suggested_actions=actions,
    )
