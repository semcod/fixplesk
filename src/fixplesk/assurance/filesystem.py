"""Local per-document-root audit; no payload execution, deletion or ACL guessing."""
from __future__ import annotations

import hashlib
import math
import os
import re
import stat
import time
from collections import Counter
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from .common import digest, identity, now, open_dir, relative


class ScanLimits(BaseModel):
    model_config = ConfigDict(extra='forbid')
    max_entries: int = Field(default=20000, ge=1, le=200000)
    max_depth: int = Field(default=24, ge=1, le=64)
    max_file_bytes: int = Field(default=8_000_000, ge=1024, le=64_000_000)
    max_total_bytes: int = Field(default=128_000_000, ge=1024, le=1_000_000_000)
    max_seconds: float = Field(default=60.0, ge=1, le=1800, allow_inf_nan=False)
    large_file_bytes: int = Field(default=50_000_000, ge=1024)


_SECRET = re.compile(rb'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|'
                     rb'\bAKIA[0-9A-Z]{16}\b|'
                     rb'(?i:password|passwd|api[_-]?key|secret)\s*[=:]\s*[\'\"][^\'\"\r\n]{8,}[\'\"]')
_OBFUSCATION = re.compile(rb'(?is)\b(?:eval|assert)\s*\(\s*(?:base64_decode|gzinflate|str_rot13)\s*\(')
_PHP = re.compile(rb'<\?(?:php|=|\s)', re.I)
_ENCODED = re.compile(rb'[A-Za-z0-9+/]{512,}={0,2}')
_EXEC = {'.php', '.php3', '.php4', '.php5', '.php7', '.phtml', '.phar'}
_CRITICAL = {'index.php', 'wp-config.php', 'wp-load.php', 'wp-settings.php', 'wp-login.php'}


def validate_checksums(data: dict) -> dict[str, str]:
    checksums = data.get('checksums')
    if not isinstance(checksums, dict) or not checksums or len(checksums) > 200000:
        raise ValueError('Nieprawidłowy zestaw sum WordPressa')
    for name, value in checksums.items():
        relative(name)
        if not isinstance(value, str) or not re.fullmatch(r'[a-fA-F0-9]{32}', value):
            raise ValueError('Oczekiwany pełny MD5 pliku z API WordPressa')
    return checksums


def _signals(path: str, st: os.stat_result, sample: bytes | None, full: bool) -> list[dict]:
    p = Path(path)
    suffix = p.suffix.lower()
    parts = p.parts
    result = []
    def add(code, strength, note):
        result.append({'code': code, 'strength': strength, 'note': note})
    if st.st_mode & 0o002:
        add('world_writable', 'measured', 'POSIX other ma prawo zapisu; sprawdź ACL i tożsamość usługi.')
    if st.st_mode & 0o6000:
        add('special_mode_bits', 'measured', 'Setuid/setgid wymaga oceny; nie usuwaj flag automatycznie.')
    if p.name in _CRITICAL and st.st_size == 0 and stat.S_ISREG(st.st_mode):
        add('empty_critical_file', 'measured', 'Pusty istotny plik; nie jest to dowód infekcji.')
    if p.name.startswith('.env') or '.git' in parts or suffix in {'.sql', '.bak', '.old'} or p.name.endswith(('~', '.sql.gz', '.zip', '.tar', '.tar.gz')):
        add('public_root_sensitive_candidate', 'context', 'Artefakt pod document_root. Dostęp HTTP NIE został sprawdzony.')
    if p.name.startswith('wp-config.php') and p.name != 'wp-config.php':
        add('config_backup_candidate', 'context', 'Kopia konfiguracji może zawierać sekrety; dostęp publiczny nieznany.')
    uploads = 'wp-content' in parts and 'uploads' in parts
    if uploads and suffix in _EXEC:
        add('executable_suffix_in_uploads', 'heuristic', 'Rozszerzenie wykonawcze w uploads; sprawdź politykę handlera.')
    if sample is not None:
        if _SECRET.search(sample):
            add('secret_pattern', 'heuristic', 'Wzorzec sekretu; treść i dopasowanie nie są zapisywane.')
        if uploads and suffix not in _EXEC and _PHP.search(sample):
            add('php_marker_in_upload', 'heuristic', 'Znacznik PHP w pliku uploads; marker nie dowodzi wykonania.')
        if _OBFUSCATION.search(sample):
            add('encoded_execution_pattern', 'heuristic', 'Złożony wzorzec dekodowania/wykonania; brak uruchamiania próbki.')
        if suffix in _EXEC | {'.js', '.txt'} and _ENCODED.search(sample):
            add('long_encoded_text', 'heuristic', 'Długi zakodowany ciąg może być legalny. Nie dekodujemy ani wykonujemy.')
        if len(sample) >= 4096 and suffix in _EXEC | {'.txt'}:
            counts = Counter(sample)
            entropy = -sum((n / len(sample)) * math.log2(n / len(sample)) for n in counts.values())
            if entropy > 7.4:
                add('high_entropy', 'heuristic', 'Wysoka entropia nie oznacza malware; możliwa kompresja lub zaszyfrowanie.')
    return result


def scan(root: Path, *, domain: str, tenant: str, limits: ScanLimits | None = None,
         checksums: dict | None = None, checksum_context: dict | None = None) -> dict[str, Any]:
    limits = limits or ScanLimits()
    expected = validate_checksums(checksums) if checksums is not None else {}
    context = checksum_context or {}
    if expected and not all(context.get(k) for k in ('version', 'locale', 'source_sha256')):
        raise ValueError('Sumy wymagają kontekstu wersji/locale/źródła; nie dobieramy wersji w ciemno')
    started = time.monotonic()
    report: dict[str, Any] = {
        'schema_version': 1, 'kind': 'file_audit', 'domain': domain, 'tenant': tenant,
        'root': str(root.absolute()), 'started_at': now(), 'limits': limits.model_dump(),
        'entries': [], 'gaps': [], 'bytes_read': 0, 'checksum_context': context,
        'scope': 'document_root_only', 'public_exposure_verified': False,
        'malware_verdict': 'not_determined', 'raw_content_stored': False,
        'notice': 'Skan jest odczytowy, nie atomowym snapshotem. Brak trafień nie dowodzi czystości; brak LLM.',
    }
    fd = open_dir(root)
    root_st = os.fstat(fd)
    report['root_identity'] = identity(root_st)
    entries = report['entries']
    gaps = report['gaps']
    seen = set()
    ended_early = False
    def error(exc):
        gaps.append({'reason': 'walk_error', 'errno': exc.errno})
    try:
        # fwalk pins directories and rejects symlink traversal; stay on the root filesystem.
        for parent, dirs, names, parent_fd in os.fwalk('.', dir_fd=fd, follow_symlinks=False, onerror=error):
            prefix = '' if parent == '.' else parent[2:] + '/'
            if prefix.count('/') >= limits.max_depth:
                if dirs:
                    gaps.append({'path': prefix, 'reason': 'max_depth'})
                dirs[:] = []
            dirs.sort()
            names.sort()
            all_names = [(n, True) for n in list(dirs)] + [(n, False) for n in names]
            for name, is_dir in all_names:
                if len(entries) >= limits.max_entries or time.monotonic() - started > limits.max_seconds:
                    gaps.append({'reason': 'entry_or_time_budget'})
                    ended_early = True
                    break
                path = prefix + name
                try:
                    relative(path)
                    st = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
                    kind = ('symlink' if stat.S_ISLNK(st.st_mode) else 'directory' if stat.S_ISDIR(st.st_mode)
                            else 'file' if stat.S_ISREG(st.st_mode) else 'special')
                    row = {'path': path, 'kind': kind, **identity(st), 'sha256': None,
                           'hash_complete': False, 'signals': _signals(path, st, None, False)}
                    entries.append(row)
                    seen.add(path)
                    if st.st_dev != root_st.st_dev:
                        if name in dirs:
                            dirs.remove(name)
                        gaps.append({'path': path, 'reason': 'different_filesystem'})
                        continue
                    if kind != 'file':
                        if kind in ('symlink', 'special'):
                            gaps.append({'path': path, 'reason': kind + '_not_followed'})
                        continue
                    if st.st_nlink != 1:
                        gaps.append({'path': path, 'reason': 'hardlink_not_read'})
                        continue
                    if st.st_size > limits.large_file_bytes:
                        row['signals'].append({'code': 'large_file', 'strength': 'measured', 'note': 'Rozmiar nie dowodzi nadużycia.'})
                    remaining = limits.max_total_bytes - report['bytes_read']
                    if remaining <= 0:
                        gaps.append({'path': path, 'reason': 'byte_budget'})
                        continue
                    take = min(limits.max_file_bytes, remaining)
                    child = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=parent_fd)
                    try:
                        current = os.fstat(child)
                        if not stat.S_ISREG(current.st_mode) or identity(current) != identity(st):
                            gaps.append({'path': path, 'reason': 'changed_before_read'})
                            continue
                        content = bytearray()
                        while len(content) < take:
                            part = os.read(child, min(65536, take - len(content)))
                            if not part:
                                break
                            content.extend(part)
                        report['bytes_read'] += len(content)
                        stable = identity(os.fstat(child)) == identity(st)
                        if not stable:
                            gaps.append({'path': path, 'reason': 'changed_during_read'})
                            continue
                        full = len(content) == st.st_size
                        row['hash_complete'] = full
                        if full:
                            row['sha256'] = hashlib.sha256(content).hexdigest()
                        else:
                            gaps.append({'path': path, 'reason': 'partial_content'})
                        row['signals'] = _signals(path, st, bytes(content), full) + [s for s in row['signals'] if s['code'] == 'large_file']
                        if path in expected:
                            row['official_checksum'] = ('match' if hashlib.md5(content, usedforsecurity=False).hexdigest().lower() == expected[path].lower()
                                                        else 'mismatch') if full else 'unknown'
                            if row['official_checksum'] == 'mismatch':
                                row['signals'].append({'code': 'official_checksum_mismatch', 'strength': 'measured',
                                                       'note': 'Różnica względem zadeklarowanej wersji/locale, nie dowód malware.'})
                        del content
                    finally:
                        os.close(child)
                except (OSError, ValueError) as exc:
                    if name in dirs:
                        dirs.remove(name)
                    gaps.append({'path': path if all(ord(c) >= 32 for c in path) else '[unsafe_filename]',
                                 'reason': 'read_error', 'error_type': type(exc).__name__})
            if ended_early:
                break
    finally:
        os.close(fd)
    # Absence is only asserted when directory coverage was complete.
    report['missing_expected_files'] = sorted(set(expected) - seen) if not gaps else []
    report['missing_file_assessment'] = 'complete_walk' if not gaps else 'unknown_due_to_gaps'
    report['finished_at'] = now()
    report['coverage'] = 'complete_within_declared_scope' if not gaps else 'partial'
    report['finding_count'] = sum(bool(row['signals']) for row in entries)
    report['report_digest'] = digest(report)
    return report


def compare(before: dict, after: dict) -> dict:
    for key in ('kind', 'domain', 'tenant', 'root'):
        if before.get(key) != after.get(key):
            raise ValueError('Nie można porównywać różnych zakresów')
    if before.get('kind') != 'file_audit':
        raise ValueError('Oczekiwano raportów file_audit')
    a = {r['path']: r for r in before['entries']}
    b = {r['path']: r for r in after['entries']}
    changes = []
    fields = ('kind', 'mode', 'uid', 'gid', 'size', 'sha256', 'mtime_ns', 'ctime_ns', 'inode', 'device')
    for path in sorted(a.keys() & b.keys()):
        changed = {}
        for field in fields:
            if field == 'sha256' and not (a[path].get('hash_complete') and b[path].get('hash_complete')):
                continue
            if a[path].get(field) != b[path].get(field):
                changed[field] = {'before': a[path].get(field), 'after': b[path].get(field)}
        if changed:
            changes.append({'path': path, 'changes': changed})
    return {'kind': 'file_diff', 'domain': before['domain'], 'tenant': before['tenant'],
            'before_digest': before.get('report_digest'), 'after_digest': after.get('report_digest'),
            'root_replaced': any(before.get('root_identity', {}).get(k) != after.get('root_identity', {}).get(k) for k in ('device', 'inode')),
            'newly_observed': sorted(b.keys() - a.keys()), 'no_longer_observed': sorted(a.keys() - b.keys()),
            'changes': changes, 'complete_comparison': not before['gaps'] and not after['gaps'],
            'notice': 'Zmiana nie określa sprawcy ani przyczyny. Niezaobserwowany plik przy luce pokrycia nie oznacza usuniętego.'}
