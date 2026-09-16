import hashlib
import json
import os
from pathlib import Path

import pytest

from fixplesk.assurance.common import anchored_file, read_bytes, relative
from fixplesk.assurance.filesystem import ScanLimits, compare, scan, validate_checksums
from fixplesk.assurance.indicators import apply_indicators, load_indicators
from fixplesk.assurance.common import now


@pytest.mark.parametrize('value', ['../x', '/etc/passwd', 'a/../../b', 'a//b', 'a/./b', 'a\\b', '', 'a\nxx', 'a\x00x'])
def test_invalid_paths(value):
    with pytest.raises(ValueError):
        relative(value)


def test_signals_and_no_raw_content(tmp_path):
    root = tmp_path / 'site'; root.mkdir()
    (root / 'wp-content/uploads').mkdir(parents=True)
    (root / 'wp-content/uploads/bad.php').write_bytes(b'<?php eval(base64_decode("FIXTURE_NOT_EXECUTED"));')
    (root / 'wp-config.php').write_text('')
    (root / 'backup.sql').write_text('password="synthetic-secret-do-not-store"')
    (root / 'backup.sql').chmod(0o666)
    (root / 'opaque.php').write_text('x' * 600)
    result = scan(root, domain='example.com', tenant='a')
    codes = {s['code'] for r in result['entries'] for s in r['signals']}
    assert {'empty_critical_file', 'secret_pattern', 'world_writable', 'public_root_sensitive_candidate',
            'executable_suffix_in_uploads', 'encoded_execution_pattern', 'long_encoded_text'} <= codes
    assert 'synthetic-secret-do-not-store' not in json.dumps(result)
    assert result['public_exposure_verified'] is False


def test_symlink_hardlink_fifo_skipped(tmp_path):
    root = tmp_path / 'site'; root.mkdir()
    secret = tmp_path / 'secret'; secret.write_text('OUTSIDE')
    (root / 'link').symlink_to(secret)
    (root / 'dirlink').symlink_to(tmp_path, target_is_directory=True)
    os.link(secret, root / 'hardlink')
    os.mkfifo(root / 'pipe')
    report = scan(root, domain='x', tenant='t')
    reasons = {r['reason'] for r in report['gaps']}
    assert {'symlink_not_followed', 'hardlink_not_read', 'special_not_followed'} <= reasons
    assert report['bytes_read'] == 0


def test_symlink_ancestor_root_rejected(tmp_path):
    real = tmp_path / 'real'; real.mkdir()
    (tmp_path / 'link').symlink_to(real)
    with pytest.raises(OSError):
        scan(tmp_path / 'link', domain='x', tenant='a')


def test_budget_and_empty_file(tmp_path):
    (tmp_path / 'big.php').write_bytes(b'A' * 20000)
    (tmp_path / 'index.php').write_bytes(b'')
    report = scan(tmp_path, domain='x', tenant='a', limits=ScanLimits(max_file_bytes=1024, large_file_bytes=2048))
    big = next(r for r in report['entries'] if r['path'] == 'big.php')
    assert big['sha256'] is None and not big['hash_complete']
    assert any(s['code'] == 'large_file' for s in big['signals'])
    assert report['coverage'] == 'partial'


def test_checksum_exact_version_context(tmp_path):
    data = b'<?php /* fixture */'; (tmp_path / 'index.php').write_bytes(data)
    sums = {'checksums': {'index.php': hashlib.md5(data).hexdigest(), 'absent.php': '0' * 32}}
    with pytest.raises(ValueError):
        scan(tmp_path, domain='x', tenant='a', checksums=sums)
    report = scan(tmp_path, domain='x', tenant='a', checksums=sums,
                  checksum_context={'version': '6.8.1', 'locale': 'en_US', 'source_sha256': 'a' * 64})
    assert report['entries'][0]['official_checksum'] == 'match'
    assert report['missing_expected_files'] == ['absent.php']
    (tmp_path / 'index.php').write_bytes(b'changed')
    changed = scan(tmp_path, domain='x', tenant='a', checksums=sums,
                   checksum_context={'version': '6.8.1', 'locale': 'en_US', 'source_sha256': 'a' * 64})
    assert changed['entries'][0]['official_checksum'] == 'mismatch'


@pytest.mark.parametrize('checks', [{}, {'checksums': {}}, {'checksums': {'../x': '0' * 32}}, {'checksums': {'x': 'no'}}])
def test_bad_checksums(checks):
    with pytest.raises(ValueError): validate_checksums(checks)


def test_comparison_records_permissions_and_changes(tmp_path):
    f = tmp_path / 'x'; f.write_text('a'); f.chmod(0o666)
    a = scan(tmp_path, domain='x', tenant='a')
    f.chmod(0o640); f.write_text('bb'); (tmp_path / 'new').write_text('new')
    b = scan(tmp_path, domain='x', tenant='a')
    result = compare(a, b)
    assert result['newly_observed'] == ['new']
    assert {'mode', 'size', 'sha256'} <= result['changes'][0]['changes'].keys()
    b['domain'] = 'other'
    with pytest.raises(ValueError): compare(a, b)


def test_entry_depth_budget(tmp_path):
    (tmp_path / 'a/b/c').mkdir(parents=True)
    (tmp_path / 'a/b/c/x').write_text('x')
    for k in range(5): (tmp_path / str(k)).write_text('x')
    report = scan(tmp_path, domain='x', tenant='t', limits=ScanLimits(max_entries=2))
    assert len(report['entries']) == 2 and report['gaps']
    report = scan(tmp_path, domain='x', tenant='t', limits=ScanLimits(max_depth=1))
    assert any(g['reason'] == 'max_depth' for g in report['gaps'])


def test_read_bounded_and_no_follow(tmp_path):
    f = tmp_path / 'x'; f.write_bytes(b'a' * 500)
    with pytest.raises(ValueError): read_bytes(f, 50)
    link = tmp_path / 'l'; link.symlink_to(f)
    with pytest.raises(OSError): read_bytes(link)


def test_csv_indicators_conflict(tmp_path):
    root = tmp_path / 'site'; root.mkdir(); (root / 'x').write_text('fixture')
    sha = hashlib.sha256(b'fixture').hexdigest()
    csv = tmp_path / 'i.csv'
    csv.write_text(f'sha256,verdict,source_ref,observed_at\n{sha},malicious,demo-a,{now()}\n{sha},benign,demo-b,{now()}\n')
    report = apply_indicators(scan(root, domain='x', tenant='a'), load_indicators(csv))
    assert report['hash_indicator_matches'][0]['status'] == 'conflict'
    assert not report['hash_indicator_matches'][0]['source_authenticity_verified']
