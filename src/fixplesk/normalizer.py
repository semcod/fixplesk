"""Deterministic symptom extraction; an error signature is not proof of a cause."""
from __future__ import annotations

import hashlib
import re
from typing import Any

from packaging.version import InvalidVersion, Version

from .models import Event, Snapshot
from .security import redact

# Patterns are shipped code, not user-supplied regular expressions (no arbitrary ReDoS DSL).
_PATTERNS = [
    ("PLESK_CLI_UNKNOWN_OPTION", r"(?:Unknown|Unrecognized|Unrecognised|Invalid) (?:option|parameter)[:\s]+[\"']?--?(?:docroot|httpdocs|hgroup)\b", "error"),
    ("DOCROOT_NOT_FOUND", r"DocumentRoot.*(?:does not exist|not found)|document root.*(?:does not exist|not found)", "error"),
    ("FS_PATH_MISSING", r"No such file or directory|Unable to (?:chdir|open.*directory)", "warning"),
    ("OPEN_BASEDIR", r"open_basedir restriction in effect", "error"),
    ("WP_NOT_INSTALLED", r"This does not seem to be a WordPress installation|WordPress is not installed", "warning"),
    ("DNS_FAILURE", r"Could not resolve host|Name or service not known|Temporary failure in name resolution|NXDOMAIN", "error"),
    ("AH01075", r"\bAH01075\b", "error"),
    ("AH02454", r"\bAH02454\b", "error"),
    ("AH01079", r"\bAH01079\b", "error"),
    ("WAF_RESPONSE_TOO_LARGE", r"ModSecurity:.*(?:Response body too large|response body.*(?:limit|too large))", "error"),
    ("WAF_BLOCK", r"ModSecurity:.*Access denied", "warning"),
    ("PHP_FATAL", r"PHP Fatal error|Fatal error:|Uncaught (?:Error|TypeError|Exception)", "error"),
    ("PHP_PARSE", r"PHP Parse error|Parse error:.*syntax error", "error"),
    ("PHP_MEMORY", r"Allowed memory size of \d+ bytes exhausted", "critical"),
    ("PHP_TIMEOUT", r"Maximum execution time of \d+ seconds exceeded", "error"),
    ("FPM_MAX_CHILDREN", r"server reached (?:pm\.)?max_children", "warning"),
    ("DB_CONNECTION", r"Error establishing a database connection|Can't connect to (?:local )?(?:MySQL|MariaDB)|Connection refused.*(?:mysql|mariadb)", "critical"),
    ("DB_ACCESS_DENIED", r"Access denied for user .*using password", "error"),
    ("DB_TABLE_CORRUPT", r"(?:Table .*marked as crashed|table.*is crashed|Incorrect key file for table)", "critical"),
    ("DISK_FULL", r"No space left on device|Disk quota exceeded", "critical"),
    ("PERMISSION_DENIED", r"Permission denied|AH01630", "warning"),
    ("UPSTREAM_TIMEOUT", r"upstream timed out", "error"),
    ("UPSTREAM_REFUSED", r"connect\(\) failed .*while connecting to upstream", "error"),
    ("WP_MAINTENANCE", r"Briefly unavailable for scheduled maintenance", "warning"),
    ("WP_TOOLKIT_BROKEN", r"(?:WP Toolkit.*(?:BROKEN|marked as broken)|WordPress instances? marked as broken)", "error"),
    ("CHECKSUM_MISMATCH", r"(?:doesn't verify against checksum|Checksum verification failed|WordPress installation doesn't verify)", "critical"),
    ("SSL_HANDSHAKE", r"SSL_do_handshake\(\) failed|certificate verify failed", "error"),
    ("REDIRECT_LOOP", r"ERR_TOO_MANY_REDIRECTS|too many redirects|rewrite or internal redirection cycle", "error"),
    ("WHITE_SCREEN", r"white screen of death|biały ekran|white screen", "error"),
    ("CRON_FAILURE", r"WP-Cron.*(?:failed|error)|Cron reschedule event error", "warning"),
]
SIGNATURES = [(name, re.compile(pattern, re.I), severity) for name, pattern, severity in _PATTERNS]
_STATUS = re.compile(r'"(?:GET|HEAD|POST|PUT|DELETE|OPTIONS|PATCH)\s+[^"\r\n]*?\s+HTTP/\d(?:\.\d)?"\s+(\d{3})\b')
_EXPLICIT_STATUS = re.compile(r"\b(403|404|500|502|503|504)\s+(?:Service|Forbidden|Not Found|Internal Server|Bad Gateway|Gateway Timeout)", re.I)


def extract_events(logs: dict[str, list[str]]) -> list[Event]:
    grouped: dict[tuple[Any, ...], Event] = {}
    for source, lines in logs.items():
        for raw in lines:
            line = redact(raw[:16_384])
            status = _STATUS.search(line) or _EXPLICIT_STATUS.search(line)
            code = status.group(1) if status else None
            waf = re.search(r'\[id\s+["\'](\d+)["\']\]', line)
            plugin = re.search(r"wp-content/plugins/([a-zA-Z0-9_.-]+)/", line)
            matches = [(name, severity) for name, regex, severity in SIGNATURES if regex.search(line)]
            if code and int(code) >= 400:
                matches.append((f"HTTP_{code}", "error" if int(code) >= 500 else "warning"))
            for pattern, severity in matches:
                rule_id = waf.group(1) if waf else None
                slug = plugin.group(1) if plugin else None
                key = (source, pattern, code, rule_id, slug)
                if key in grouped:
                    grouped[key].count += 1
                else:
                    identifier = hashlib.sha256(repr(key).encode()).hexdigest()[:20]
                    grouped[key] = Event(id=identifier, pattern=pattern, source=source,
                                         severity=severity, code=code, message=line[:2000],
                                         rule_id=rule_id, plugin=slug)
    return list(grouped.values())


def normalize(snapshot: Snapshot) -> Snapshot:
    result = Snapshot.model_validate(redact(snapshot.model_dump(mode="json")))
    handler = result.plesk.get("php_handler")
    if isinstance(handler, str):
        result.plesk.setdefault("php_handler_id", handler)
        lower = handler.lower()
        result.plesk["php_handler"] = "fpm" if "fpm" in lower else "mod_php" if "module" in lower or "mod_php" in lower else lower
    mode = result.plesk.get("modsecurity_mode")
    if isinstance(mode, str):
        mode = mode.lower().replace("_", "-").replace(" ", "-")
        result.plesk["modsecurity_mode"] = {"detectiononly": "detection-only"}.get(mode, mode)
    for key in ("debug_mode", "debug_display", "multisite", "wp_cache", "disable_wp_cron"):
        value = result.wordpress.get(key)
        if isinstance(value, str) and value.lower() in {"true", "false", "1", "0"}:
            result.wordpress[key] = value.lower() in {"true", "1"}
    if result.logs:
        # Fresh extraction replaces events, making repeated normalization idempotent.
        result.events = extract_events(result.logs)
    status = result.observations.get("http_status")
    if isinstance(status, int) and status >= 400 and not any(e.source == "http_probe" for e in result.events):
        result.events.append(Event(id=f"http-{status}", pattern=f"HTTP_{status}", code=str(status),
                                   source="http_probe", severity="error" if status >= 500 else "warning",
                                   message=f"Sonda HEAD: HTTP {status}; brak automatycznego śledzenia przekierowań"))
    php = result.plesk.get("php_version") or result.wordpress.get("php_version")
    required = result.wordpress.get("required_php_version")
    if php and required:
        try:
            result.observations["php_below_core_requirement"] = Version(str(php)) < Version(str(required))
        except InvalidVersion:
            result.warnings.append("Nie udało się porównać wersji PHP z wymaganiem core")
    plugins = result.wordpress.get("plugins", [])
    if isinstance(plugins, list):
        result.observations["plugins_with_updates"] = [p.get("name") for p in plugins if isinstance(p, dict) and p.get("update") in {"available", "version higher than expected"}]
    result.warnings = list(dict.fromkeys(result.warnings))
    return result
