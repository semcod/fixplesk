"""Bounded offline audit of explicitly exported WP fields; never executes serialized data."""
from __future__ import annotations

import hashlib
import re
from typing import Literal
from urllib.parse import urlsplit

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StrictBool

from .common import fresh, now


class ExportRow(BaseModel):
    model_config = ConfigDict(extra='forbid')
    id: str = Field(min_length=1, max_length=128)
    area: Literal['option', 'post']
    field: str = Field(min_length=1, max_length=128)
    value: str = Field(max_length=200000)


class UserRole(BaseModel):
    model_config = ConfigDict(extra='forbid')
    account_ref: str = Field(pattern=r'^[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}$')
    roles: list[str] = Field(max_length=20)
    approved: StrictBool | None = None


class WPDataExport(BaseModel):
    model_config = ConfigDict(extra='forbid')
    schema_version: Literal[1] = 1
    domain: str = Field(max_length=253)
    tenant: str = Field(max_length=128)
    observed_at: AwareDatetime
    allowed_url_hosts: list[str] = Field(default_factory=list, max_length=100)
    rows: list[ExportRow] = Field(default_factory=list, max_length=1000)
    users: list[UserRole] = Field(default_factory=list, max_length=10000)


def inspect_wp_data(bundle: WPDataExport) -> dict:
    results = []
    for row in bundle.rows:
        signals = []
        if row.area == 'option' and row.field in ('home', 'siteurl'):
            try:
                uri = urlsplit(row.value)
                if uri.scheme not in ('http', 'https') or uri.hostname not in {bundle.domain, *bundle.allowed_url_hosts}:
                    signals.append('unexpected_site_url_host')
                if uri.username or uri.password:
                    signals.append('credentials_in_site_url')
            except ValueError:
                signals.append('malformed_site_url')
        if row.area == 'option' and row.field == 'default_role' and row.value.lower() == 'administrator':
            signals.append('privileged_default_registration_role')
        if re.search(r'<(?:script|iframe)\b', row.value, re.I):
            signals.append('active_html_requires_context')
        if re.search(r'(?i)\b(?:eval|assert)\s*\(\s*(?:base64_decode|gzinflate)\s*\(', row.value):
            signals.append('encoded_execution_pattern')
        if re.search(r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----', row.value):
            signals.append('private_key_marker_in_export')
        if signals:
            results.append({'row_ref': row.id, 'area': row.area, 'field': row.field,
                            'signals': signals, 'strength': 'heuristic_or_policy',
                            'value_bytes': len(row.value.encode()), 'raw_value_stored': False})
    for user in bundle.users:
        if 'administrator' in user.roles and user.approved is not True:
            results.append({'account_ref': user.account_ref,
                            'signals': ['admin_approval_unknown' if user.approved is None else 'unapproved_administrator'],
                            'strength': 'operator_assertion'})
    return {'kind': 'wp_data_audit', 'domain': bundle.domain, 'tenant': bundle.tenant,
            'observed_at': bundle.observed_at.isoformat(), 'analyzed_at': now(),
            'evidence_fresh': fresh(bundle.observed_at.isoformat()), 'findings': results,
            'live_database_read': False, 'password_hashes_read': False, 'serialized_values_executed': False,
            'notice': 'Analiza wybranych jawnie eksportowanych pól; skrypt/iframe może być legalny. Brak automatycznego kasowania opcji, użytkowników lub postów.'}
