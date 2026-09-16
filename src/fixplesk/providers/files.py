"""Bounded, no-follow log reads and conservative static WordPress metadata."""
from __future__ import annotations

import gzip
import os
import re
from pathlib import Path
from typing import Any

from ..config import Config, Target
from ..errors import CapabilityError, FixpleskError
from ..security import confined_file, read_bounded, redact

# Whitelist, not a blacklist: database credentials and salts never leave the file parser.
_CONSTANTS = {
    "WP_DEBUG": "debug_mode", "WP_DEBUG_DISPLAY": "debug_display",
    "MULTISITE": "multisite", "WP_CACHE": "wp_cache", "WP_MEMORY_LIMIT": "memory_limit",
    "WP_MAX_MEMORY_LIMIT": "max_memory_limit", "WP_AUTO_UPDATE_CORE": "auto_update_core",
    "DISABLE_WP_CRON": "disable_wp_cron",
}
_COMMENTS = re.compile(r"('(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\")|//[^\n]*|\#[^\n]*|/\*.*?\*/", re.S)
_LITERAL = r"(?P<value>true|false|\d+|'[^'\\]*'|\"[^\"\\$]*\")"
_DEFINE = re.compile(r"(?:^|(?<=[;\n]))\s*define\s*\(\s*['\"](?P<key>[A-Z_]+)['\"]\s*,\s*" + _LITERAL + r"\s*\)\s*;", re.I)


def php_metadata(text: str) -> dict[str, Any]:
    clean = _COMMENTS.sub(lambda m: m.group(1) or " ", text)
    result: dict[str, Any] = {}
    for match in _DEFINE.finditer(clean):
        key = match.group("key")
        if key not in _CONSTANTS:
            continue
        raw = match.group("value")
        if raw.lower() in {"true", "false"}:
            value: Any = raw.lower() == "true"
        elif raw.isdigit():
            value = int(raw)
        else:
            value = raw[1:-1]
        result[_CONSTANTS[key]] = value
    prefix = re.search(r"(?:^|[;\n])\s*\$table_prefix\s*=\s*['\"]([A-Za-z0-9_]{1,64})['\"]\s*;", clean)
    if prefix:
        result["table_prefix"] = prefix.group(1)
    # Absence is unknown: includes and computed constants are deliberately not evaluated.
    return result


def read_log(path: Path, roots: list[Path], max_bytes: int, max_lines: int) -> tuple[list[str], bool]:
    with confined_file(path, roots) as stream:
        if path.suffix == ".gz":
            with gzip.GzipFile(fileobj=stream) as compressed:
                content = compressed.read(max_bytes + 1)
            truncated = len(content) > max_bytes
            content = content[:max_bytes]
            if truncated:
                content = content.rsplit(b"\n", 1)[0]
        else:
            size = os.fstat(stream.fileno()).st_size
            truncated = size > max_bytes
            stream.seek(max(0, size - max_bytes))
            content = stream.read(max_bytes)
            if truncated:
                # Skip a potentially partial first line from a tail read.
                content = content.partition(b"\n")[2]
    all_lines = content.decode("utf-8", "replace").splitlines()
    truncated = truncated or len(all_lines) > max_lines
    return [redact(line[:16_384]) for line in all_lines[-max_lines:]], truncated


class FileCollector:
    def __init__(self, config: Config):
        self.config = config

    def collect(self, target: Target) -> dict[str, Any]:
        self.config.authorize(target)
        if self.config.ssh:
            raise CapabilityError("Metoda files jest lokalna; dla SSH uruchom zdalny CLI lub użyj agenta")
        if not target.allowed_roots:
            raise CapabilityError("Uzupełnij allowed_roots dla odczytu plików")
        payload: dict[str, Any] = {"wordpress": {}, "logs": {}, "observations": {}, "warnings": []}
        for index, path in enumerate(target.log_files):
            try:
                if re.fullmatch(r"(?:panel|wp-toolkit)\.log(?:[.-][A-Za-z0-9_.-]+)?", path.name):
                    self.config.authorize(target, admin=True)
                lines, truncated = read_log(path, target.allowed_roots, self.config.max_log_bytes,
                                             self.config.max_log_lines)
                if re.fullmatch(r"(?:panel|wp-toolkit)\.log(?:[.-][A-Za-z0-9_.-]+)?", path.name):
                    self.config.authorize(target, admin=True)
                    pattern = re.compile(r"(?<![A-Za-z0-9.-])" + re.escape(target.domain) + r"(?![A-Za-z0-9.-])")
                    lines = [line for line in lines if pattern.search(line)]
                    payload["warnings"].append("Log globalny ograniczono do wierszy zawierających domenę; nie jest to pełna korelacja")
                payload["logs"][f"files/{index}/{path.name}"] = lines
                if truncated:
                    payload["warnings"].append(f"{path.name}: odczyt ograniczony limitem; .gz czytany od początku")
            except (FixpleskError, OSError, EOFError) as exc:
                payload["warnings"].append(f"files/{path.name}: {redact(str(exc))}")
        if target.document_root:
            try:
                content = read_bounded(target.document_root / "wp-config.php", target.allowed_roots, 262_144)
                payload["wordpress"].update(php_metadata(content.decode("utf-8", "replace")))
                payload["observations"]["wp_config_read"] = True
            except FixpleskError as exc:
                payload["warnings"].append(f"wp-config.php: {redact(str(exc))}")
            try:
                content = read_bounded(target.document_root / "wp-includes/version.php", target.allowed_roots, 65_536).decode("utf-8", "replace")
                for variable, key in (("wp_version", "core_version"), ("required_php_version", "required_php_version")):
                    match = re.search(r"\$" + variable + r"\s*=\s*['\"]([\w.+-]+)['\"]", content)
                    if match:
                        payload["wordpress"][key] = match.group(1)
            except FixpleskError as exc:
                payload["warnings"].append(f"wp-includes/version.php: {redact(str(exc))}")
        if not payload["logs"] and not payload["wordpress"]:
            raise CapabilityError("Nie odczytano żadnego logu ani metadanych WP; sprawdź ścieżki i prawa")
        return payload
