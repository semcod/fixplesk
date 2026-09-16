"""Small SHA256 evidence lists in JSON/CSV. Inputs are data, not trusted verdicts."""
from __future__ import annotations

import csv
import io
from datetime import datetime
from pathlib import Path
from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from .common import fresh, read_bytes, read_json


class HashIndicator(BaseModel):
    model_config = ConfigDict(extra='forbid')
    sha256: str = Field(pattern=r'^[a-fA-F0-9]{64}$')
    verdict: Literal['malicious', 'suspicious', 'benign']
    source_ref: str = Field(pattern=r'^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$')
    observed_at: AwareDatetime


def load_indicators(path: Path) -> list[HashIndicator]:
    if path.suffix.lower() == '.csv':
        raw = read_bytes(path).decode('utf-8-sig')
        rows = list(csv.DictReader(io.StringIO(raw)))
    elif path.suffix.lower() == '.json':
        rows = read_json(path)
    else:
        raise ValueError('Wspierane są CSV i JSON wskaźników SHA-256')
    if not isinstance(rows, list) or not rows or len(rows) > 50000:
        raise ValueError('Wymagana niepusta ograniczona lista wskaźników')
    return [HashIndicator.model_validate(row) for row in rows]


def apply_indicators(report: dict, indicators: list[HashIndicator]) -> dict:
    by_hash = {}
    for item in indicators:
        by_hash.setdefault(item.sha256.lower(), []).append(item)
    matches = []
    for row in report['entries']:
        sha = row.get('sha256')
        if not row.get('hash_complete') or sha not in by_hash:
            continue
        records = by_hash[sha]
        verdicts = {r.verdict for r in records}
        matches.append({'path': row['path'], 'sha256': sha,
                        'status': 'conflict' if len(verdicts) > 1 else 'reported_' + next(iter(verdicts)),
                        'sources': [{'source_ref': r.source_ref, 'observed_at': r.observed_at.isoformat(),
                                     'fresh_30d': fresh(r.observed_at.isoformat(), 30 * 86400)} for r in records],
                        'source_authenticity_verified': False, 'action': 'manual_investigation_no_auto_delete'})
    report['hash_indicator_matches'] = matches
    from .common import digest
    report.pop('report_digest', None)
    report['report_digest'] = digest(report)
    return report
