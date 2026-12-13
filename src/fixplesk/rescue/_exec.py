"""Safe command resolution and bounded read-only execution helpers."""
from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import Iterable

from ..errors import TransportError
from ..security import redact
from ..transport import CommandResult, Runner

SYSTEMCTL_CANDIDATES = ("/usr/bin/systemctl", "/bin/systemctl")
JOURNALCTL_CANDIDATES = ("/usr/bin/journalctl", "/bin/journalctl")
SS_CANDIDATES = ("/usr/bin/ss", "/bin/ss", "/usr/sbin/ss")
SSHD_CANDIDATES = ("/usr/sbin/sshd", "/sbin/sshd")


def is_live_root(root: Path) -> bool:
    """Return True when inspecting the active running system root (`/`) cleanly."""
    try:
        return root.resolve() == Path("/")
    except OSError:
        return str(root) == "/"


def resolve_bin(candidates: Iterable[str]) -> str | None:
    """Find an existing absolute executable path among standard Linux locations."""
    for candidate in candidates:
        p = Path(candidate)
        if p.is_absolute() and p.is_file() and os.access(p, os.X_OK):
            return str(p)
        name = p.name
        found = shutil.which(name)
        if found and os.path.isabs(found):
            return found
    return None


def safe_run(
    runner: Runner,
    argv: list[str],
    *,
    label: str,
    gaps: list[str],
) -> CommandResult | None:
    """Execute read-only probe command without aborting the rescue pass on failure."""
    try:
        return runner.run(argv)
    except (TransportError, OSError) as exc:
        gaps.append(f"{label}: {redact(str(exc))}")
        return None


def tail_lines_redacted(path: Path, limit: int = 40) -> list[str]:
    """Read tail lines from a local log file with secret/ANSI redaction."""
    if not path.is_file() or path.is_symlink():
        return []
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    return [str(redact(line)) for line in lines[-limit:] if line.strip()]
