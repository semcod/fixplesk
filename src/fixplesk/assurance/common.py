"""Bounded, no-follow I/O used by the new guard commands (Linux/POSIX)."""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from fixplesk.security import atomic_write, private_dir


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def age(value: str, *, clock: datetime | None = None) -> float:
    stamp = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if stamp.tzinfo is None:
        raise ValueError('Czas musi zawierać strefę')
    return ((clock or datetime.now(timezone.utc)) - stamp).total_seconds()


def fresh(value: str | None, ttl: int = 86400) -> bool:
    if value is None:
        return False
    try:
        return -60 <= age(value) <= ttl
    except (ValueError, TypeError, OverflowError):
        return False


def digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
                                     ensure_ascii=True, allow_nan=False).encode()).hexdigest()


def relative(value: str) -> str:
    if (not value or len(value) > 4096 or value.startswith('/') or '\\' in value
            or any(ord(c) < 32 or ord(c) == 127 for c in value)
            or any(p in ('', '.', '..') for p in value.split('/'))):
        raise ValueError('Wymagana jednoznaczna ścieżka względna, bez dowiązań i ..')
    return value


def open_dir(path: Path) -> int:
    """Anchor every absolute component with openat/O_NOFOLLOW; no resolve() race."""
    path = path.absolute()
    if '..' in path.parts:
        raise ValueError('Niedozwolona ścieżka katalogu')
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in path.parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


@contextlib.contextmanager
def anchored_file(root: Path, name: str, *, write: bool = False) -> Iterator[int]:
    """File descriptor remains pinned during checks/mutation. Reject all symlinks."""
    parts = relative(name).split('/')
    directory = open_dir(root)
    fd = -1
    try:
        for part in parts[:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            os.close(directory)
            directory = child
        flags = (os.O_RDWR if write else os.O_RDONLY) | os.O_NOFOLLOW | os.O_NONBLOCK
        fd = os.open(parts[-1], flags, dir_fd=directory)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError('Operacja wymaga zwykłego pliku')
        yield fd
    finally:
        if fd >= 0:
            os.close(fd)
        os.close(directory)


def read_bytes(path: Path, limit: int = 12_000_000) -> bytes:
    path = path.absolute()
    with anchored_file(path.parent, path.name) as fd:
        out = bytearray()
        while len(out) <= limit:
            part = os.read(fd, min(65536, limit + 1 - len(out)))
            if not part:
                return bytes(out)
            out.extend(part)
        raise ValueError('Przekroczono limit danych wejściowych')


def read_json(path: Path, limit: int = 12_000_000) -> Any:
    def duplicate_check(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('Powtórzony klucz JSON')
            result[key] = value
        return result
    def invalid_number(_):
        raise ValueError('JSON zawiera niestandardową liczbę')
    return json.loads(read_bytes(path, limit), object_pairs_hook=duplicate_check,
                      parse_constant=invalid_number)


def write_json(path: Path, value: Any, *, overwrite: bool = True) -> None:
    """Create private output using pinned parent FDs, without following any symlink."""
    import secrets
    path = path.absolute()
    if '..' in path.parts:
        raise ValueError('Nieprawidłowa ścieżka wyniku')
    parent = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    temp = '.fixplesk-' + secrets.token_hex(12)
    created = False
    try:
        for part in path.parts[1:-1]:
            try:
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            except FileNotFoundError:
                try:
                    os.mkdir(part, mode=0o700, dir_fd=parent)
                except FileExistsError:
                    pass
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            os.close(parent)
            parent = child
        try:
            dst = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            if not stat.S_ISREG(dst.st_mode):
                raise ValueError('Wynik nie może zastępować dowiązania ani pliku specjalnego')
        except FileNotFoundError:
            pass
        data = (json.dumps(value, ensure_ascii=True, indent=2, allow_nan=False) + '\n').encode()
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
        created = True
        try:
            position = 0
            while position < len(data):
                written = os.write(fd, data[position:position+65536])
                if written <= 0:
                    raise OSError('Niepełny zapis wyniku')
                position += written
            os.fsync(fd)
        finally:
            os.close(fd)
        if overwrite:
            os.replace(temp, path.name, src_dir_fd=parent, dst_dir_fd=parent)
            created = False
        else:
            os.link(temp, path.name, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
        os.fsync(parent)
    finally:
        if created:
            os.unlink(temp, dir_fd=parent)
        os.close(parent)


def private_directory(path: Path) -> Path:
    path = path.expanduser().absolute()
    if '..' in path.parts:
        raise ValueError('Nieprawidłowa ścieżka katalogu prywatnego')
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in path.parts[1:]:
            try:
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            except FileNotFoundError:
                try:
                    os.mkdir(part, mode=0o700, dir_fd=fd)
                except FileExistsError:
                    pass
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        st = os.fstat(fd)
        if st.st_uid != os.geteuid() or st.st_mode & 0o077:
            raise ValueError('Katalog prywatny musi należeć do bieżącego UID i mieć prawa 0700')
    finally:
        os.close(fd)
    return path


def identity(st: os.stat_result) -> dict[str, int]:
    return {'device': st.st_dev, 'inode': st.st_ino, 'uid': st.st_uid, 'gid': st.st_gid,
            'mode': stat.S_IMODE(st.st_mode), 'size': st.st_size, 'mtime_ns': st.st_mtime_ns,
            'ctime_ns': st.st_ctime_ns, 'nlink': st.st_nlink}


def file_hash(fd: int, maximum: int = 16_000_000) -> str:
    before = identity(os.fstat(fd))
    if before['size'] > maximum or before['nlink'] != 1:
        raise ValueError('Plik zbyt duży albo współdzielony hardlink')
    os.lseek(fd, 0, os.SEEK_SET)
    total = 0
    sha = hashlib.sha256()
    while True:
        chunk = os.read(fd, min(65536, maximum + 1 - total))
        if not chunk:
            break
        total += len(chunk)
        if total > maximum:
            raise ValueError('Plik rośnie podczas odczytu')
        sha.update(chunk)
    if identity(os.fstat(fd)) != before:
        raise ValueError('Plik zmienił się podczas odczytu')
    return sha.hexdigest()
