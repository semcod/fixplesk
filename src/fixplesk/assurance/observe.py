"""Bounded before/after observations; coverage is explicit, never 'all services healthy'."""
from __future__ import annotations

import hashlib
import os
import re
import time
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from pydantic import BaseModel, ConfigDict, Field, field_validator

from fixplesk.config import Config, Target
from fixplesk.security import confined_file
from fixplesk.transport import make_runner
from .common import now


class HTTPCheck(BaseModel):
    model_config = ConfigDict(extra='forbid')
    path: str = '/'
    expected_status: int = Field(default=200, ge=100, le=599)
    required_text: str | None = Field(default=None, min_length=1, max_length=512)

    @field_validator('path')
    @classmethod
    def safe_path(cls, value):
        if (not value.startswith('/') or value.startswith('//') or len(value) > 2000 or
                any(c in value for c in ('\\', '?', '#', '%')) or
                any(ord(c) <= 32 or ord(c) == 127 for c in value) or '..' in value.split('/')):
            raise ValueError('Sonda wymaga lokalnej ścieżki bez query/sekretów/przekierowanego hosta')
        return value


class ObservationPolicy(BaseModel):
    model_config = ConfigDict(extra='forbid')
    http_checks: list[HTTPCheck] = Field(min_length=1, max_length=8)
    services: list[str] = Field(default_factory=list, max_length=8)
    max_response_bytes: int = Field(default=128000, ge=1024, le=1000000)
    allow_content_drift: bool = False
    collect_log_deltas: bool = True


def validate_scope(config: Config, target: Target, policy: ObservationPolicy) -> None:
    config.authorize(target)
    if config.ssh:
        raise ValueError('Nowy guard obserwuje tylko host lokalny; SSH nie jest emulowany lokalnie')
    allowed = {config.commands.apache_service, config.commands.nginx_service, target.php_fpm_service}
    if len(set(policy.services)) != len(policy.services) or any(s not in allowed for s in policy.services):
        raise ValueError('Usługa nie jest przypisana do inventory')
    for service in policy.services:
        Target.service_name(service)


def log_cursors(target: Target) -> list[dict]:
    cursors = []
    for path in target.log_files:
        try:
            with confined_file(path, target.allowed_roots) as stream:
                st = os.fstat(stream.fileno())
                cursors.append({'path': str(path), 'device': st.st_dev, 'inode': st.st_ino,
                                'offset': st.st_size, 'observed_at': now()})
        except Exception as exc:
            cursors.append({'path': str(path), 'status': 'gap', 'error_type': type(exc).__name__})
    return cursors


def log_deltas(target: Target, cursors: list[dict], max_bytes: int = 128000) -> list[dict]:
    allowed = {str(p) for p in target.log_files}
    result = []
    for cursor in cursors:
        path = cursor['path']
        if path not in allowed or cursor.get('status') == 'gap':
            result.append({'path': path, 'status': 'gap', 'reason': 'missing_authorized_cursor'})
            continue
        try:
            with confined_file(Path(path), target.allowed_roots) as stream:
                st = os.fstat(stream.fileno())
                if (st.st_dev, st.st_ino) != (cursor['device'], cursor['inode']) or st.st_size < cursor['offset']:
                    result.append({'path': path, 'status': 'gap', 'reason': 'rotation_or_truncation'})
                    continue
                stream.seek(cursor['offset'])
                data = stream.read(max_bytes + 1)
                truncated = len(data) > max_bytes
                data = data[:max_bytes]
                # Counts only; no raw error lines, SQL, account names, URLs or secrets persisted.
                tokens = re.findall(rb'AH\d{5}|PHP Fatal error|segfault|Permission denied|SQLSTATE\[[0-9A-Z]+\]', data)
                counts = {}
                for token in tokens:
                    text = token.decode('ascii')
                    counts[text] = counts.get(text, 0) + 1
                result.append({'path': path, 'status': 'partial' if truncated else 'observed',
                               'bytes_observed': len(data), 'sha256': hashlib.sha256(data).hexdigest(),
                               'signatures': counts, 'request_correlated': False, 'raw_stored': False})
        except Exception as exc:
            result.append({'path': path, 'status': 'gap', 'error_type': type(exc).__name__})
    return result


def observe(config: Config, target: Target, policy: ObservationPolicy, *,
            allow_network: bool = False, client: httpx.Client | None = None, runner=None) -> dict:
    validate_scope(config, target, policy)
    if not allow_network:
        raise ValueError('Aktywne sondy wymagają --allow-network')
    own = client is None
    client = client or httpx.Client(timeout=httpx.Timeout(12, connect=5), trust_env=False,
                                    follow_redirects=False, verify=True)
    result = {'kind': 'observations', 'observed_at': now(), 'domain': target.domain,
              'tenant': target.tenant_id, 'http': [], 'services': [],
              'coverage': {'http_paths': [p.path for p in policy.http_checks], 'services': policy.services,
                           'excluded': ['mail_delivery', 'authenticated_flows', 'database_semantics',
                                        'other_tenants', 'background_jobs', 'browser_javascript']}}
    try:
        for check in policy.http_checks:
            # Exact inventory hostname; do not follow redirects or send cookies/auth.
            uri = 'https://' + target.domain + check.path
            item = {'path': check.path, 'expected_status': check.expected_status}
            start = time.monotonic()
            try:
                with client.stream('GET', uri, headers={'User-Agent': 'fixplesk/0.5.0'}, follow_redirects=False) as response:
                    buf = bytearray()
                    truncated = False
                    for block in response.iter_bytes(chunk_size=8192):
                        if time.monotonic() - start > 20:
                            raise TimeoutError
                        available = policy.max_response_bytes - len(buf)
                        if len(block) > available:
                            buf.extend(block[:available]); truncated = True; break
                        buf.extend(block)
                    text = bytes(buf).decode('utf-8', errors='replace')
                    marker = check.required_text is None or check.required_text in text
                    item.update({'status_code': response.status_code,
                                 'passed': response.status_code == check.expected_status and marker,
                                 'marker_passed': marker, 'content_sha256': hashlib.sha256(buf).hexdigest(),
                                 'bytes_observed': len(buf), 'body_truncated': truncated,
                                 'content_scope': 'prefix' if truncated else 'full', 'raw_body_stored': False,
                                 'elapsed_ms': round((time.monotonic() - start) * 1000)})
            except (httpx.HTTPError, TimeoutError):
                item.update({'passed': False, 'status': 'unknown_transport_failure'})
            result['http'].append(item)
    finally:
        if own:
            client.close()
    runner = runner or make_runner(config)
    for service in policy.services:
        try:
            completed = runner.run([config.commands.systemctl, 'show', service,
                                    '--property=LoadState,ActiveState,SubState,MainPID,ExecMainStatus'])
            parsed = dict(line.split('=', 1) for line in completed.stdout.splitlines() if '=' in line)
            keys = ('LoadState', 'ActiveState', 'SubState', 'MainPID', 'ExecMainStatus')
            values = {k: parsed.get(k) for k in keys}
            valid = completed.returncode == 0 and all(values.values()) and values['LoadState'] == 'loaded'
            result['services'].append({'service': service, 'values': values, 'observed': bool(valid)})
        except Exception as exc:
            result['services'].append({'service': service, 'observed': False, 'error_type': type(exc).__name__})
    result['checks_passed'] = all(i.get('passed') for i in result['http']) and all(i['observed'] for i in result['services'])
    result['notice'] = 'Sondy mogą uruchamiać kod aplikacji. Wyniki obejmują wyłącznie jawny zestaw kontroli; nie dowodzą zdrowia całego serwera.'
    return result


def compare_observations(before: dict, after: dict, policy: ObservationPolicy) -> dict:
    if before.get('domain') != after.get('domain') or before.get('tenant') != after.get('tenant'):
        raise ValueError('Niezgodny zakres obserwacji')
    changes = []
    success = bool(after.get('checks_passed'))
    b_http = {x['path']: x for x in before['http']}
    a_http = {x['path']: x for x in after['http']}
    if b_http.keys() != a_http.keys():
        success = False
        changes.append({'kind': 'http_coverage_changed'})
    for path in b_http.keys() & a_http.keys():
        for field in ('status_code', 'content_sha256', 'body_truncated'):
            if b_http[path].get(field) != a_http[path].get(field):
                changes.append({'kind': 'http', 'path': path, 'field': field,
                                'before': b_http[path].get(field), 'after': a_http[path].get(field)})
                if field == 'content_sha256' and not policy.allow_content_drift:
                    success = False
    a_s = {r['service']: r for r in after['services']}
    b_s = {r['service']: r for r in before['services']}
    if a_s.keys() != b_s.keys():
        success = False
        changes.append({'kind': 'service_coverage_changed'})
    for service in b_s.keys() & a_s.keys():
        if a_s[service].get('values') != b_s[service].get('values'):
            success = False
            changes.append({'kind': 'service', 'service': service, 'before': b_s[service], 'after': a_s[service]})
    return {'accepted': success, 'changes': changes, 'scope': before.get('coverage'),
            'content_drift_permitted': policy.allow_content_drift,
            'causation_proven': False, 'unobserved_services_healthy': 'unknown'}
