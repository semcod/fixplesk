"""Defence-in-depth helpers. OS/API credentials remain the authority boundary."""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import stat
import tempfile
from pathlib import Path
from typing import Any, BinaryIO, Iterator
from urllib.parse import urlsplit

from .errors import AuthorizationError, ConfigurationError

_SECRET_KEY = re.compile(
    r"(?i)(password|passwd|secret|(?:^|[_-])(?:access[_-]?|refresh[_-]?|auth[_-]?)token$|api[_-]?key|authorization|cookie|"
    r"db_password|auth_key|secure_auth_key|logged_in_key|nonce_key|salt)"
)
_PATTERNS = [
    (re.compile(r"(?i)(authorization\s*[:=]\s*)(?:basic|bearer)\s+[^\s,;]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)((?:set-)?cookie\s*[:=]\s*)[^\r\n]+"), r"\1[REDACTED]"),
    (re.compile(r"\bsk-(?:or-v1-)?[A-Za-z0-9_-]{12,}\b"), "[REDACTED]"),
    (re.compile(r"(?i)([?&](?:password|passwd|token|key|api_key|secret|nonce)=)[^&\s\"']+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(\b(?:password|passwd|db_password|api[_-]?key|secret|access_token)\b[\"']?\s*[:=]\s*)[\"']?[^\s,;\"']+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(https?://)[^/@\s]+:[^/@\s]+@"), r"\1[REDACTED]@"),
    (re.compile(r"(?i)(define\s*\(\s*['\"](?:DB_PASSWORD|[A-Z_]*SALT|[A-Z_]*AUTH_KEY|NONCE_KEY)['\"]\s*,\s*)['\"][^'\"]*['\"]"), r"\1'[REDACTED]'"),
]
_ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07]*(?:\x07|\x1b\\)")


def redact(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): "[REDACTED]" if _SECRET_KEY.search(str(k)) else redact(v)
                for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(x) for x in value]
    if isinstance(value, str):
        text = _ANSI.sub("", value)
        text = "".join(c for c in text if c in "\n\t" or ord(c) >= 32 and ord(c) != 127)
        for pattern, replacement in _PATTERNS:
            text = pattern.sub(replacement, text)
        return text
    return value


def https_url(value: str, *, allow_path: bool = True) -> str:
    parts = urlsplit(value)
    if (parts.scheme != "https" or not parts.hostname or parts.username or parts.password
            or parts.query or parts.fragment or "\\" in value
            or any(ord(c) < 33 for c in value)):
        raise ValueError("Wymagany HTTPS bez danych logowania, query i fragmentu")
    if not allow_path and parts.path not in ("", "/"):
        raise ValueError("Adres serwera nie może zawierać ścieżki")
    try:
        _ = parts.port
    except ValueError as exc:
        raise ValueError("Nieprawidłowy port") from exc
    return value.rstrip("/")


def check_private_file(path: Path) -> None:
    if path.is_symlink():
        raise ConfigurationError("Konfiguracja nie może być dowiązaniem symbolicznym")
    st = path.stat()
    if not stat.S_ISREG(st.st_mode):
        raise ConfigurationError("Konfiguracja musi być zwykłym plikiem")
    if os.name == "posix":
        if st.st_mode & 0o077:
            raise ConfigurationError(f"Ustaw chmod 600 {path}")
        if st.st_uid not in {os.geteuid(), 0}:
            raise ConfigurationError("Nieprawidłowy właściciel konfiguracji")
        # A privileged CLI must never trust a caller-owned admin configuration.
        if os.geteuid() == 0 and st.st_uid != 0:
            raise ConfigurationError("Proces root wymaga konfiguracji należącej do root")
        for parent in path.absolute().parents:
            st_parent = parent.stat()
            # Sticky /tmp is safe against replacement of an owned child; other writable
            # ancestors are not an appropriate place for privileged configuration.
            if st_parent.st_mode & 0o022 and not st_parent.st_mode & stat.S_ISVTX:
                raise ConfigurationError("Katalog konfiguracji jest zapisywalny przez inne konta")


def private_dir(path: Path) -> Path:
    path = path.expanduser().absolute()
    if path.is_symlink():
        raise ConfigurationError("Katalog stanu nie może być dowiązaniem")
    path.mkdir(parents=True, mode=0o700, exist_ok=True)
    if os.name == "posix":
        st = path.stat()
        if st.st_uid != os.geteuid() or st.st_mode & 0o077:
            raise ConfigurationError(f"Katalog stanu musi należeć do bieżącego konta i mieć 700: {path}")
    return path


def atomic_write(path: Path, text: str, *, mode: int = 0o600, overwrite: bool = True) -> None:
    """Never follow the destination symlink; replace atomically in the same directory."""
    path = path.expanduser().absolute()
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    if path.is_symlink():
        raise ConfigurationError("Odmowa zapisu przez dowiązanie")
    fd, name = tempfile.mkstemp(prefix=".fixplesk-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        if overwrite:
            os.replace(name, path)
        else:
            os.link(name, path)  # atomic create-only; fails when destination exists
            os.unlink(name)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(name)


@contextlib.contextmanager
def confined_file(path: Path, roots: list[Path]) -> Iterator[BinaryIO]:
    """Open a regular file using dir_fd + O_NOFOLLOW for *every* path component.

    Roots must be trusted, absolute real directories. This rejects symlinked logs;
    configure their actual directory instead. Linux is required for live file I/O.
    """
    if os.name != "posix" or not hasattr(os, "O_NOFOLLOW"):
        raise AuthorizationError("Bezpieczny odczyt plików wymaga POSIX/O_NOFOLLOW")
    candidate = Path(os.path.abspath(path))
    chosen: tuple[Path, Path] | None = None
    for root in sorted(roots, key=lambda p: len(str(p)), reverse=True):
        root = Path(os.path.abspath(root))
        try:
            relative = candidate.relative_to(root)
            if relative.parts:
                chosen = root, relative
                break
        except ValueError:
            continue
    if chosen is None:
        raise AuthorizationError("Ścieżka poza zatwierdzonymi katalogami konta")
    root, relative = chosen
    # Open from '/' rather than only the configured root: reject symlink ancestors too.
    parts = root.parts[1:] + relative.parts
    directory = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in parts[:-1]:
            new_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            os.close(directory)
            directory = new_fd
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise AuthorizationError("Odczyt dozwolony tylko dla zwykłych plików")
            stream = os.fdopen(fd, "rb")
            fd = -1
            with stream:
                yield stream
        finally:
            if fd >= 0:
                os.close(fd)
    except OSError as exc:
        raise AuthorizationError(f"Nie można bezpiecznie otworzyć pliku ({exc.errno})") from exc
    finally:
        os.close(directory)


def read_bounded(path: Path, roots: list[Path], limit: int, *, tail: bool = False) -> bytes:
    with confined_file(path, roots) as stream:
        if tail:
            size = os.fstat(stream.fileno()).st_size
            stream.seek(max(0, size - limit))
        result = stream.read(limit + 1)
        if len(result) > limit:
            raise ConfigurationError("Plik przekracza dozwolony rozmiar")
        return result


def canonical_hash(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
