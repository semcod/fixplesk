"""Versioned public/licensed evidence cache. Data never becomes executable code."""
from __future__ import annotations

import csv
import gzip
import hashlib
import io
import json
import math
import os
import re
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import httpx

from fixplesk.security import atomic_write
from .common import age, fresh, now, private_directory, read_bytes, read_json, write_json
from .filesystem import validate_checksums

SOURCES = {
    'cisa-kev': {
        'url': 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
        'format': 'json', 'ttl_seconds': 86400, 'max_bytes': 24_000_000,
        'purpose': 'Known exploited vulnerabilities; not a scan and not proof of local intrusion.',
        'docs': 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
    },
    'epss': {
        'url': 'https://epss.cyentia.com/epss_scores-current.csv.gz',
        'format': 'csv.gz', 'ttl_seconds': 172800, 'max_bytes': 64_000_000,
        'purpose': 'Dated exploit likelihood scores, not local compromise probabilities.',
        'docs': 'https://www.first.org/epss/data_stats',
    },
    'wordfence': {
        'url': 'https://www.wordfence.com/api/intelligence/v3/vulnerabilities/production',
        'format': 'json', 'ttl_seconds': 86400, 'max_bytes': 96_000_000,
        'api_key_env': 'WORDFENCE_API_KEY',
        'purpose': 'WP vulnerability version ranges; preserve attribution and rights.',
        'docs': 'https://www.wordfence.com/help/wordfence-intelligence/v3-accessing-and-consuming-the-vulnerability-data-feed/',
    },
    'wp-checksums': {
        'url': 'https://api.wordpress.org/core/checksums/1.0/',
        'format': 'json', 'ttl_seconds': 604800, 'max_bytes': 4_000_000,
        'purpose': 'MD5 core checksums for an exact selected version and locale, not malware verdicts.',
        'docs': 'https://developer.wordpress.org/cli/commands/core/verify-checksums/',
    },
}


def get_bytes(url: str, *, limit: int, headers: dict | None = None,
              client: httpx.Client | None = None, deadline: float = 90) -> tuple[bytes, dict]:
    """No redirects/proxy environment; bounded decoded body and wall-clock. Never echo URL errors."""
    own = client is None
    client = client or httpx.Client(timeout=httpx.Timeout(20, connect=10), verify=True,
                                    trust_env=False, follow_redirects=False)
    started = time.monotonic()
    try:
        h = {'User-Agent': 'fixplesk/0.5.0', 'Accept-Encoding': 'identity'}
        h.update(headers or {})
        with client.stream('GET', url, headers=h, follow_redirects=False) as response:
            if response.status_code != 200:
                raise ValueError(f'Źródło odpowiedziało HTTP {response.status_code}; nie oznacza to braku zagrożeń')
            output = bytearray()
            for part in response.iter_bytes(chunk_size=65536):
                if time.monotonic() - started > deadline or len(output) + len(part) > limit:
                    raise ValueError('Przekroczono budżet czasu/rozmiaru źródła')
                output.extend(part)
            meta = {k: response.headers[k] for k in ('etag', 'last-modified', 'date') if k in response.headers}
            return bytes(output), meta
    except httpx.HTTPError:
        raise ValueError('Odczyt HTTPS nieudany; szczegóły URL/klucza nie są zapisywane') from None
    finally:
        if own:
            client.close()


def parameters(source: str, version: str | None, locale: str | None) -> tuple[str, str]:
    if source not in SOURCES:
        raise ValueError('Nieznane źródło; arbitralne URL nie są dozwolone')
    if source == 'wp-checksums':
        if not version or not re.fullmatch(r'[0-9]+(?:\.[0-9]+){1,3}', version):
            raise ValueError('Sumy wymagają dokładnej stabilnej wersji WP')
        if not locale or not re.fullmatch(r'[a-z]{2,3}(?:_[A-Z]{2})?(?:_[a-z0-9]+)?', locale):
            raise ValueError('Sumy wymagają jawnego locale')
        return f'{source}-{version}-{locale}', SOURCES[source]['url'] + '?' + urlencode({'version': version, 'locale': locale})
    if version is not None or locale is not None:
        raise ValueError('Wersja/locale są parametrami tylko wp-checksums')
    return source, SOURCES[source]['url']


def decode(source: str, data: bytes) -> tuple[Any, str | None, int]:
    if source == 'epss':
        if data.startswith(b'\x1f\x8b'):
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
                data = stream.read(64_000_001)
        if len(data) > 64_000_000:
            raise ValueError('EPSS przekracza limit po dekompresji')
        text = data.decode('utf-8-sig')
        lines = text.splitlines()
        if not lines or not lines[0].startswith('#'):
            raise ValueError('EPSS wymaga metadanych daty')
        date = re.search(r'score_date:(\d{4}-\d{2}-\d{2})', lines[0])
        if not date:
            raise ValueError('Brak daty EPSS')
        issued = date[1] + 'T00:00:00+00:00'
        age(issued)
        records = {}
        for row in csv.DictReader(line for line in lines if not line.startswith('#')):
            cve = row.get('cve', '')
            if not re.fullmatch(r'CVE-\d{4}-\d{4,}', cve):
                raise ValueError('Błędny identyfikator EPSS')
            values = [float(row[k]) for k in ('epss', 'percentile')]
            if any(not math.isfinite(x) or not 0 <= x <= 1 for x in values) or cve in records:
                raise ValueError('Nieprawidłowy lub powtórzony wynik EPSS')
            records[cve] = dict(zip(('epss', 'percentile'), values))
        if not records:
            raise ValueError('Pusta baza EPSS')
        return records, issued, len(records)
    def no_duplicates(pairs):
        result = {}
        for k, v in pairs:
            if k in result:
                raise ValueError('Powtórzony klucz feedu')
            result[k] = v
        return result
    def invalid(_):
        raise ValueError('Niestandardowa liczba JSON')
    document = json.loads(data, object_pairs_hook=no_duplicates, parse_constant=invalid)
    if not isinstance(document, dict):
        raise ValueError('Feed wymaga obiektu JSON')
    if source == 'cisa-kev':
        rows = document.get('vulnerabilities')
        if not isinstance(rows, list) or not rows:
            raise ValueError('Brak rekordów KEV')
        ids = [r.get('cveID') for r in rows if isinstance(r, dict)]
        if len(ids) != len(rows) or len(set(ids)) != len(ids) or any(not isinstance(v, str) or not re.fullmatch(r'CVE-\d{4}-\d{4,}', v) for v in ids):
            raise ValueError('Nieprawidłowe rekordy KEV')
        issued = document.get('dateReleased')
        if not isinstance(issued, str):
            raise ValueError('Brak dateReleased')
        age(issued)
        if document.get('count') != len(rows):
            raise ValueError('Niezgodna liczba rekordów KEV')
        return document, issued, len(rows)
    if source == 'wp-checksums':
        return document, None, len(validate_checksums(document))
    if source == 'wordfence':
        if not document or len(document) > 200000:
            raise ValueError('Pusty lub zbyt duży feed Wordfence')
        for key, record in document.items():
            if not isinstance(record, dict) or record.get('id') != key or not isinstance(record.get('software'), list) or not record['software']:
                raise ValueError('Nieprawidłowy rekord Wordfence')
            for software in record['software']:
                if (not isinstance(software, dict) or software.get('type') not in ('core', 'plugin', 'theme')
                        or not isinstance(software.get('slug'), str)
                        or not isinstance(software.get('affected_versions'), dict)):
                    raise ValueError('Nieprawidłowa tożsamość lub zakres wersji Wordfence')
                for interval in software['affected_versions'].values():
                    if (not isinstance(interval, dict)
                            or any(not isinstance(interval.get(k), str) for k in ('from_version', 'to_version'))
                            or any(type(interval.get(k)) is not bool for k in ('from_inclusive', 'to_inclusive'))):
                        raise ValueError('Nieprawidłowy przedział Wordfence')
        # Record timestamps cannot establish freshness of the entire feed.
        return document, None, len(document)
    raise ValueError('Brak dekodera źródła')


class FeedCache:
    def __init__(self, root: Path):
        self.root = private_directory(root)

    def save(self, source: str, data: bytes, *, version: str | None = None, locale: str | None = None,
             obtained_at: str | None = None, origin: str = 'local_import', response_headers: dict | None = None) -> dict:
        key, url = parameters(source, version, locale)
        if len(data) > SOURCES[source]['max_bytes']:
            raise ValueError('Źródło przekracza limit')
        _, issued, count = decode(source, data)
        fetched = obtained_at or now()
        if age(fetched) < -60 or issued and age(issued) < -86400:
            raise ValueError('Data źródła/importu w przyszłości')
        sha = hashlib.sha256(data).hexdigest()
        # Unique observation manifest; data is immutable and content addressed.
        folder = private_directory(self.root / key)
        blob = folder / f'{sha}.data'
        if not blob.exists():
            import tempfile
            fd, tmp = tempfile.mkstemp(dir=folder, prefix='.feed-')
            try:
                with os.fdopen(fd, 'wb') as stream:
                    os.fchmod(stream.fileno(), 0o600)
                    stream.write(data)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.link(tmp, blob)
            except FileExistsError:
                pass
            finally:
                os.unlink(tmp)
        if hashlib.sha256(read_bytes(blob, SOURCES[source]['max_bytes'])).hexdigest() != sha:
            raise ValueError('Uszkodzony plik cache')
        manifest = {'source': source, 'key': key, 'url': url, 'sha256': sha, 'size_bytes': len(data),
                    'record_count': count, 'fetched_at': fetched, 'source_published_at': issued,
                    'origin': origin, 'signature_verified': False, 'transport': 'https' if origin == 'https' else 'operator_supplied',
                    'version': version, 'locale': locale, 'ttl_seconds': SOURCES[source]['ttl_seconds'],
                    'headers': response_headers or {}, 'rights': 'Preserve upstream attribution, references and per-record licenses; no password/email corpus redistribution.'}
        tag = hashlib.sha256((fetched + sha + origin).encode()).hexdigest()
        write_json(folder / f'{tag}.manifest.json', manifest)
        # Switch only after schema validation, data write, hash check and fsync.
        write_json(folder / 'current.json', {'manifest': tag + '.manifest.json'})
        return manifest

    def sync(self, source: str, *, allow_network: bool = False, version: str | None = None,
             locale: str | None = None, client: httpx.Client | None = None) -> dict:
        if not allow_network:
            raise ValueError('Pobranie wymaga --allow-network')
        _, url = parameters(source, version, locale)
        headers = {}
        env = SOURCES[source].get('api_key_env')
        if env:
            key = os.environ.get(env)
            if not key or '\n' in key or '\r' in key:
                raise ValueError('Brak poprawnego klucza źródła w środowisku')
            headers['Authorization'] = 'Bearer ' + key
        data, response = get_bytes(url, limit=SOURCES[source]['max_bytes'], headers=headers, client=client)
        return self.save(source, data, version=version, locale=locale, origin='https', response_headers=response)

    def load(self, source: str, *, version: str | None = None, locale: str | None = None) -> tuple[Any, dict]:
        key, _ = parameters(source, version, locale)
        folder = self.root / key
        pointer = read_json(folder / 'current.json')
        name = pointer.get('manifest', '')
        if not re.fullmatch(r'[0-9a-f]{64}\.manifest\.json', name):
            raise ValueError('Nieprawidłowy wskaźnik cache')
        manifest = read_json(folder / name)
        if manifest.get('source') != source or manifest.get('version') != version or manifest.get('locale') != locale:
            raise ValueError('Niezgodna tożsamość cache')
        sha = manifest.get('sha256', '')
        if not re.fullmatch(r'[a-f0-9]{64}', sha):
            raise ValueError('Nieprawidłowy hash cache')
        raw = read_bytes(folder / f'{sha}.data', SOURCES[source]['max_bytes'])
        if hashlib.sha256(raw).hexdigest() != sha:
            raise ValueError('Niezgodny SHA-256 cache')
        document, issued, _ = decode(source, raw)
        result = dict(manifest)
        ttl = SOURCES[source]['ttl_seconds']
        result['retrieval_fresh'] = fresh(manifest.get('fetched_at'), ttl)
        result['source_timestamp_fresh'] = fresh(issued, ttl) if issued else None
        result['fresh_for_policy'] = result['retrieval_fresh'] and result['source_timestamp_fresh'] is not False
        result['authenticity_notice'] = 'SHA-256 wykrywa lokalną zmianę; nie jest podpisem producenta.'
        return document, result


def numeric_version(value: str) -> tuple[int, ...]:
    if not isinstance(value, str) or not re.fullmatch(r'[0-9]{1,8}(?:\.[0-9]{1,8}){0,5}', value):
        raise ValueError('Wersja wymaga dostosowanego komparatora, nie zgadujemy semantyki')
    parts = tuple(int(p) for p in value.split('.'))
    return parts  # PHP numeric subset: 1.0 < 1.0.0; never pad trailing zeroes.


def in_interval(version: str, rule: dict) -> bool | None:
    try:
        if any(type(rule.get(k)) is not bool for k in ('from_inclusive', 'to_inclusive')):
            return None
        v = numeric_version(version)
        lo, hi = rule['from_version'], rule['to_version']
        low = None if lo == '*' else numeric_version(lo)
        high = None if hi == '*' else numeric_version(hi)
        if low is not None and high is not None and low > high:
            return None
        return ((low is None or v > low or v == low and rule['from_inclusive'])
                and (high is None or v < high or v == high and rule['to_inclusive']))
    except (KeyError, ValueError, TypeError):
        return None


def match_wordpress(components: list[dict], records: dict, metadata: dict) -> dict:
    """Explicit numeric-only subset. Vendor advisories for RPM/Plesk remain in secops import."""
    if not isinstance(components, list) or len(components) > 20000:
        raise ValueError('Nieprawidłowe inventory komponentów')
    results = []
    for item in components:
        if (not isinstance(item, dict) or set(item) - {'id', 'domain', 'type', 'slug', 'version', 'observed_at', 'identity_verified'}
                or not all(isinstance(item.get(k), str) and item[k] for k in ('id', 'domain', 'type', 'slug', 'version', 'observed_at'))
                or type(item.get('identity_verified')) is not bool
                or item['type'] not in ('core', 'plugin', 'theme')):
            raise ValueError('Komponent wymaga tożsamości, domeny, wersji i czasu')
        usable = fresh(item['observed_at']) and metadata.get('fresh_for_policy') and item['identity_verified']
        for rec in records.values():
            for sw in rec['software']:
                if (sw['type'], sw['slug']) != (item['type'], item['slug']):
                    continue
                tests = [in_interval(item['version'], r) for r in sw['affected_versions'].values()]
                state = ('reported_affected' if True in tests else 'needs_verification'
                         if not tests or None in tests else 'not_in_reported_range')
                if not usable:
                    state = 'needs_verification'
                results.append({'component_ref': item['id'], 'domain': item['domain'], 'version': item['version'],
                                'advisory_id': rec['id'], 'cve': rec.get('cve'), 'assessment': state,
                                'patched_versions': sw.get('patched_versions', []),
                                'references': rec.get('references', []) or sw.get('references', []),
                                'copyrights': rec.get('copyrights'), 'source_sha256': metadata.get('sha256'),
                                'informational': rec.get('informational'), 'installed_identity_attested': False})
    return {'kind': 'wp_vulnerability_matches', 'created_at': now(), 'results': results,
            'feed': metadata, 'active_exploitation_on_this_host': 'unknown',
            'notice': 'Dopasowania danych, nie próby exploitów. Brak wpisu nie dowodzi bezpieczeństwa. Wersje z sufiksami wymagają weryfikacji.'}


def enrich_priorities(report: dict, cache: FeedCache) -> dict:
    """Join by exact CVE ID; old/absent enrichment never claims safety."""
    kev_rows, scores, statuses = {}, {}, {}
    for source in ('cisa-kev', 'epss'):
        try:
            document, metadata = cache.load(source)
            statuses[source] = metadata
            if source == 'cisa-kev':
                kev_rows = {r['cveID']: r for r in document['vulnerabilities']}
            else:
                scores = document
        except (OSError, ValueError):
            statuses[source] = {'status': 'unavailable_or_invalid', 'fresh_for_policy': False}
    for result in report['results']:
        cve = result.get('cve')
        result['kev'] = ('listed_in_cached_catalogue' if cve in kev_rows else 'not_listed_in_cached_catalogue') if statuses['cisa-kev'].get('fresh_for_policy') else 'unknown_stale_or_absent'
        result['epss'] = scores.get(cve) if statuses['epss'].get('fresh_for_policy') else None
        result['prioritization_not_compromise_proof'] = True
    report['priority_sources'] = statuses
    return report
