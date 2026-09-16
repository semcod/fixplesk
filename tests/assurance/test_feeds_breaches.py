import gzip
import hashlib
import json
import os
import subprocess
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from fixplesk.assurance.breaches import (check_email_online, check_password_file, check_password_online,
                                       email_range_result, normalize_email, password_range_result)
from fixplesk.assurance.common import now
from fixplesk.assurance.feeds import (FeedCache, decode, get_bytes, in_interval, match_wordpress,
                                     numeric_version, parameters)


def wfi():
    return {'DEMO-not-a-real-vulnerability': {'id': 'DEMO-not-a-real-vulnerability', 'title': 'DEMO',
        'software': [{'type': 'plugin', 'slug': 'demo', 'affected_versions': {
            'range': {'from_version': '*', 'from_inclusive': True, 'to_version': '1.2.3', 'to_inclusive': True}},
            'patched_versions': ['1.2.4']}], 'copyrights': {'notice': 'Synthetic fixture'}, 'references': []}}


def kev():
    return json.dumps({'dateReleased': now(), 'count': 1, 'vulnerabilities': [{'cveID': 'CVE-2099-9999999'}]}).encode()


def test_valid_cache_and_corruption(tmp_path):
    cache = FeedCache(tmp_path / 'cache')
    meta = cache.save('cisa-kev', kev())
    data, loaded = cache.load('cisa-kev')
    assert loaded['fresh_for_policy'] and not loaded['signature_verified']
    assert data['count'] == 1
    (cache.root / 'cisa-kev' / (meta['sha256'] + '.data')).write_text('corruption')
    with pytest.raises(ValueError): cache.load('cisa-kev')


def test_invalid_update_preserves_current(tmp_path):
    cache = FeedCache(tmp_path / 'cache'); cache.save('cisa-kev', kev())
    pointer = (cache.root / 'cisa-kev/current.json').read_bytes()
    with pytest.raises(ValueError): cache.save('cisa-kev', b'{"count":0}')
    assert pointer == (cache.root / 'cisa-kev/current.json').read_bytes()


@pytest.mark.parametrize('status', [301, 404, 403, 429, 500])
def test_sync_no_redirect_or_silent_success(tmp_path, status):
    calls = []
    def handler(req):
        calls.append(req)
        return httpx.Response(status, headers={'Location': 'http://169.254.169.254/latest'}, text='not used')
    client = httpx.Client(transport=httpx.MockTransport(handler))
    with pytest.raises(ValueError): FeedCache(tmp_path / 'cache').sync('cisa-kev', allow_network=True, client=client)
    assert len(calls) == 1


def test_network_optin_and_wfi_key(tmp_path, monkeypatch):
    cache = FeedCache(tmp_path / 'cache')
    with pytest.raises(ValueError): cache.sync('cisa-kev')
    monkeypatch.delenv('WORDFENCE_API_KEY', raising=False)
    with pytest.raises(ValueError): cache.sync('wordfence', allow_network=True)
    monkeypatch.setenv('WORDFENCE_API_KEY', 'synthetic-api-key')
    def handler(req):
        assert req.headers['Authorization'] == 'Bearer synthetic-api-key'
        return httpx.Response(200, json=wfi())
    meta = cache.sync('wordfence', allow_network=True, client=httpx.Client(transport=httpx.MockTransport(handler)))
    assert 'synthetic-api-key' not in json.dumps(meta)


def test_epss_gzip_and_date():
    day = now()[:10]
    data = f'#model_version:v2025.03.14,score_date:{day}\ncve,epss,percentile\nCVE-2099-9999999,0.1,0.5\n'.encode()
    parsed, date, count = decode('epss', gzip.compress(data))
    assert count == 1 and parsed['CVE-2099-9999999']['epss'] == 0.1 and day in date
    with pytest.raises(ValueError): decode('epss', data.replace(b'0.1', b'nan'))


@pytest.mark.parametrize('value', ['1.2beta', '1.*', 'v1.0', '1+build', '', '1;cmd', '9' * 50, '١.٢'])
def test_reject_unmodeled_version(value):
    with pytest.raises(ValueError): numeric_version(value)


@pytest.mark.parametrize('a,b', [('1','1.0'),('1.0','1.0.0'),('1.2','1.10'),('01.2','1.2'),('6.8.1','6.8.1'),('1.2.3','1.2.2'),('0','0.0')])
def test_numeric_semantics_against_installed_php(a, b):
    import shutil
    if not shutil.which('php'): pytest.skip('PHP comparator oracle unavailable')
    expected = int(subprocess.check_output(['php', '-r', 'echo version_compare($argv[1], $argv[2]);', a, b]))
    left, right = numeric_version(a), numeric_version(b)
    assert ((left > right) - (left < right)) == expected


@pytest.mark.parametrize('version,expected', [('1.2.2', True),('1.2.3', True),('1.2.4', False),('1.2.3-beta', None)])
def test_bounds(version, expected):
    rule = wfi()['DEMO-not-a-real-vulnerability']['software'][0]['affected_versions']['range']
    assert in_interval(version, rule) is expected


def test_match_fresh_stale_identity(tmp_path):
    cache = FeedCache(tmp_path / 'cache'); cache.save('wordfence', json.dumps(wfi()).encode())
    rec, meta = cache.load('wordfence')
    component = {'id':'c1','domain':'example.com','type':'plugin','slug':'demo','version':'1.2.3',
                 'observed_at':now(),'identity_verified': True}
    result = match_wordpress([component], rec, meta)['results'][0]
    assert result['assessment'] == 'reported_affected'
    component['identity_verified'] = False
    assert match_wordpress([component], rec, meta)['results'][0]['assessment'] == 'needs_verification'
    component['identity_verified'] = True
    component['observed_at'] = (datetime.now(timezone.utc) - timedelta(days=3)).isoformat()
    assert match_wordpress([component], rec, meta)['results'][0]['assessment'] == 'needs_verification'


def test_password_k_anon_does_not_disclose_secret():
    value = 'Synthetic-demo-password-ONLY'
    hashed = hashlib.sha1(value.encode()).hexdigest().upper()
    calls = []
    def handler(req):
        calls.append(req)
        assert req.url.path.endswith(hashed[:5])
        assert req.headers['Add-Padding'] == 'true'
        assert value not in str(req.url) and hashed not in str(req.url)
        return httpx.Response(200, text=hashed[5:] + ':4\n' + 'A'*35 + ':0\n')
    report = check_password_online(value, consent=True, allow_network=True,
                                  client=httpx.Client(transport=httpx.MockTransport(handler)))
    assert report['occurrences'] == 4 and not report['email_linkage_proven']
    assert hashed not in json.dumps(report) and value not in json.dumps(report)


@pytest.mark.parametrize('response', ['', 'bad', 'a'*34+':1', 'A'*35+':-1'])
def test_malformed_password_range_unknown(response):
    with pytest.raises(ValueError): password_range_result('fixture', response)


def test_password_offline_and_partial(tmp_path):
    p = tmp_path / 'corpus.txt'; value = 'fixture-value'
    sha = hashlib.sha1(value.encode()).hexdigest().upper()
    p.write_text('A'*40 + ':1\n' + sha + ':2\n')
    assert check_password_file(value, p, corpus_date=now())['occurrences'] == 2
    assert check_password_file(value, p, corpus_date=now(), max_bytes=1)['status'] == 'unknown_incomplete_scan'
    p.write_text('mail@example.com:plaintext')
    with pytest.raises(ValueError): check_password_file(value, p, corpus_date=now())


def test_email_k_anon_discards_other_identities():
    email = 'Admin@Example.com'; sha = hashlib.sha1(email.lower().encode()).hexdigest().upper()
    records = [{'hashSuffix': sha[6:], 'websites': ['DemoBreach']},
               {'hashSuffix': 'F'*34, 'websites': ['UNRELATED-DO-NOT-STORE']}]
    def handler(req):
        assert email.lower() not in str(req.url)
        assert req.url.path.endswith(sha[:6])
        return httpx.Response(200, json=records)
    report = check_email_online(email, '0'*32, account_ref='mail-1', consent=True, allow_network=True,
                                client=httpx.Client(transport=httpx.MockTransport(handler)))
    assert report['breach_names'] == ['DemoBreach']
    assert report['current_password_exposed'] == 'unknown'
    assert 'UNRELATED' not in json.dumps(report)
    assert email.lower() not in json.dumps(report)


def test_breach_requires_consent_and_explicit_network():
    with pytest.raises(ValueError): check_password_online('x')
    with pytest.raises(ValueError): check_email_online('x@y.com','0'*32,account_ref='a')


@pytest.mark.parametrize('email', ['bad', 'a@b', 'a@x.com\nBcc:y@z.com', '\x00a@x.com'])
def test_bad_email(email):
    with pytest.raises(ValueError): normalize_email(email)
