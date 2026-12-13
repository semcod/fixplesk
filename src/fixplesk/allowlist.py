"""Least-privilege subprocess allowlist and boundary checks (FIX-005)."""
from __future__ import annotations

import os
from typing import Iterable

from .errors import AuthorizationError

_SHELL_META_TOKENS = frozenset({";", "&&", "||", "|", "`", "$(", ">", "<", "\n", "\r", "\x00"})


class CommandAllowlist:
    """Strict argv allowlist enforcing absolute paths, no shell=True, and optional non-root boundary."""

    def __init__(self, allowed_commands: dict[str, set[str] | tuple[str, ...]] | None = None) -> None:
        self._allowed: dict[str, set[str]] = {
            cmd: set(opts) for cmd, opts in (allowed_commands or {
                "/usr/sbin/plesk": {
                    "bin", "site", "subdomain", "--update", "-u", "-www-root", "-domain",
                    "--version", "repair", "fs", "web", "-n", "-y", "-verbose",
                    "-domains-only", "--info", "db",
                },
                "/usr/sbin/nginx": {"-t", "-T", "-s", "reload"},
                "/usr/sbin/apachectl": {"-t", "-S", "graceful"},
                "/usr/sbin/apache2ctl": {"-t", "-S", "graceful"},
                "/opt/psa/admin/bin/httpdmng": {"--reconfigure-domain", "--reconfigure-all"},
                "/opt/psa/admin/bin/nginx-config": {"-t"},
                "/usr/bin/systemctl": {
                    "status", "is-active", "reload", "restart", "show", "-p", "--value",
                    "daemon-reload", "--no-pager",
                },
                "/usr/bin/fail2ban-client": {"status", "set", "get", "unbanip", "unban", "addignoreip"},
                "/usr/sbin/fail2ban-client": {"status", "set", "get", "unbanip", "unban", "addignoreip"},
                "/usr/bin/mysqlcheck": {"--check", "--databases", "--all-databases"},
            }).items()
        }

    def validate(self, argv: list[str] | tuple[str, ...], *, shell: bool = False, require_root: bool = False) -> list[str]:
        if shell:
            raise AuthorizationError("shell=True jest zabronione dla wykonywania poleceń", error_code="FIXPLESK-ALLOWLIST-001")
        if not argv:
            raise AuthorizationError("Puste argv jest zabronione", error_code="FIXPLESK-ALLOWLIST-001")
        exe = str(argv[0])
        if not os.path.isabs(exe):
            raise AuthorizationError(f"Wymagana bezwzględna ścieżka pliku wykonywalnego: {exe}", error_code="FIXPLESK-ALLOWLIST-001")
        if exe not in self._allowed:
            raise AuthorizationError(f"Polecenie spoza listy dozwolonych: {exe}", error_code="FIXPLESK-ALLOWLIST-001")
        if require_root and hasattr(os, "geteuid") and os.geteuid() != 0:
            raise AuthorizationError(f"Operacja '{exe}' wymaga uprawnień root (aktualnie uid={os.geteuid()})", error_code="FIXPLESK-PERM-001")

        allowed_flags = self._allowed[exe]
        for token in argv[1:]:
            s = str(token)
            if any(meta in s for meta in _SHELL_META_TOKENS):
                raise AuthorizationError("Wykryto niedozwolone metaznaki powłoki w argumencie", error_code="FIXPLESK-ALLOWLIST-001")
            if s.startswith("-") and s not in allowed_flags:
                raise AuthorizationError(f"Opcja '{s}' spoza listy dozwolonych dla {exe}", error_code="FIXPLESK-ALLOWLIST-001")
        return [str(x) for x in argv]


def reject_llm_command(raw_command: str | Iterable[str]) -> None:
    """Unconditionally block direct execution of raw LLM command strings (FIX-005 / FIX-015)."""
    raise AuthorizationError(
        f"Bezpośrednie wykonanie polecenia z wyjścia LLM jest zabronione ({type(raw_command).__name__})",
        error_code="FIXPLESK-LLM-EXEC-001",
    )
