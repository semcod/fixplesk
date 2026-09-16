"""Opt-in breach checks. Never crack hashes, authenticate to accounts, or expose passwords."""
from __future__ import annotations

import hashlib
import hmac
import re
import time
from pathlib import Path

import httpx

from .common import anchored_file, fresh, now
from .feeds import get_bytes


def _sha(value: str) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= 4096:
        raise ValueError('Nieprawidłowy rozmiar wartości; treść nie jest rejestrowana')
    return hashlib.sha1(value.encode('utf-8'), usedforsecurity=False).hexdigest().upper()


def password_range_result(password: str, response: str) -> dict:
    suffix = _sha(password)[5:]
    matches = []
    rows = response.splitlines()
    if not rows or len(rows) > 100000:
        raise ValueError('Nieprawidłowa odpowiedź Pwned Passwords; wynik nieznany')
    seen = set()
    for row in rows:
        match = re.fullmatch(r'([A-Fa-f0-9]{35}):(\d{1,18})', row.strip())
        if match is None or match[1].upper() in seen:
            raise ValueError('Niejednoznaczna odpowiedź Pwned Passwords; wynik nieznany')
        seen.add(match[1].upper())
        if hmac.compare_digest(match[1].upper(), suffix):
            matches.append(int(match[2]))
    count = max(matches, default=0)
    return {'kind': 'password_exposure', 'checked_at': now(),
            'status': 'found_in_password_corpus' if count else 'not_found_in_queried_corpus',
            'occurrences': count, 'account_password_verified': False, 'email_linkage_proven': False,
            'plaintext_stored': False, 'hash_stored': False,
            'notice': 'Sprawdzono podaną wartość, nie hasło konta. Trafienie nie wskazuje e-maila ani źródła wycieku; brak trafienia nie certyfikuje hasła.'}


def check_password_online(password: str, *, consent: bool = False, allow_network: bool = False,
                          client: httpx.Client | None = None) -> dict:
    if not consent or not allow_network:
        raise ValueError('Wymagana świadoma zgoda i --allow-network')
    prefix = _sha(password)[:5]
    data, _ = get_bytes('https://api.pwnedpasswords.com/range/' + prefix, limit=5_000_000,
                        headers={'Add-Padding': 'true'}, client=client)
    result = password_range_result(password, data.decode('ascii'))
    result.update({'source': 'HIBP-PwnedPasswords', 'mode': 'sha1_prefix_5_padding',
                   'network_disclosure': '5 znaków prefiksu SHA-1; nie pełne hasło ani pełny hash'})
    return result


def check_password_file(password: str, path: Path, *, corpus_date: str,
                        max_seconds: float = 60, max_bytes: int = 2_000_000_000) -> dict:
    """Streaming SHA1:count input, not email:password. A partial scan never returns clean."""
    if not fresh(corpus_date, 10 * 365 * 86400):
        raise ValueError('Podaj prawdziwą datę pochodzenia korpusu; nie datę importu')
    target = _sha(password)
    path = path.absolute()
    consumed = 0
    count = 0
    rows = 0
    started = time.monotonic()
    complete = True
    with anchored_file(path.parent, path.name) as fd:
        import os
        before = os.fstat(fd)
        with os.fdopen(os.dup(fd), 'rb') as stream:
            while True:
                if consumed >= max_bytes or time.monotonic() - started > max_seconds:
                    complete = False
                    break
                line = stream.readline(128)
                if not line:
                    break
                consumed += len(line)
                found = re.fullmatch(rb'([A-Fa-f0-9]{40}):(\d{1,18})\r?\n?', line)
                if found is None:
                    raise ValueError('Oczekiwany korpus SHA1:count, bez adresów i haseł jawnych')
                rows += 1
                if hmac.compare_digest(found[1].decode().upper(), target):
                    count = max(count, int(found[2]))
            after = os.fstat(fd)
            if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                complete = False
    if rows == 0:
        raise ValueError('Pusty korpus; nie można wnioskować o braku hasła')
    return {'kind': 'password_exposure', 'checked_at': now(), 'mode': 'offline_sha1_corpus',
            'status': 'found_in_password_corpus' if count else 'not_found_in_queried_corpus' if complete else 'unknown_incomplete_scan',
            'occurrences': count, 'complete_scan': complete, 'corpus_date': corpus_date,
            'corpus_fresh_24h': fresh(corpus_date), 'rows_scanned': rows,
            'account_password_verified': False, 'email_linkage_proven': False,
            'plaintext_stored': False, 'hash_stored': False,
            'notice': 'Wynik dotyczy tylko dostarczonego korpusu; autentyczność korpusu nie została potwierdzona.'}


def normalize_email(email: str) -> str:
    email = email.strip().lower()
    if (len(email) > 254 or not re.fullmatch(r'[^\s@\x00-\x1f]+@[^\s@\x00-\x1f]+\.[^\s@\x00-\x1f]+', email)):
        raise ValueError('Nieprawidłowy adres; wartość nie jest rejestrowana')
    return email


def email_range_result(email: str, records: list, *, account_ref: str) -> dict:
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}', account_ref):
        raise ValueError('Użyj lokalnego identyfikatora konta, bez danych osobowych')
    suffix = _sha(normalize_email(email))[6:]
    if not isinstance(records, list) or len(records) > 100000:
        raise ValueError('Nieprawidłowa odpowiedź zakresu HIBP')
    sites = []
    seen = set()
    for record in records:
        if not isinstance(record, dict) or set(record) != {'hashSuffix', 'websites'}:
            raise ValueError('Nieznany format HIBP; bez przetwarzania dodatkowych pól')
        value = record['hashSuffix']
        websites = record['websites']
        if (not isinstance(value, str) or not re.fullmatch(r'[A-Fa-f0-9]{34}', value)
                or value.upper() in seen or not isinstance(websites, list) or len(websites) > 5000
                or any(not isinstance(s, str) or len(s) > 256 or any(ord(c) < 32 for c in s) for s in websites)):
            raise ValueError('Nieprawidłowy rekord zakresu HIBP')
        seen.add(value.upper())
        if hmac.compare_digest(value.upper(), suffix):
            sites = websites
        # Other identities and their breach names are deliberately not returned/persisted.
    return {'kind': 'email_exposure', 'account_ref': account_ref, 'checked_at': now(),
            'status': 'address_reported_in_breaches' if sites else 'not_found_in_returned_breaches',
            'breach_names': sites, 'raw_email_stored': False, 'unrelated_accounts_stored': False,
            'current_password_exposed': 'unknown', 'account_taken_over': 'unknown',
            'notice': 'Adres w bazie wycieków nie dowodzi wycieku obecnego hasła ani włamania na tę skrzynkę. Zakres API nie obejmuje wszystkich wycieków.'}


def check_email_online(email: str, api_key: str, *, account_ref: str, consent: bool = False,
                       allow_network: bool = False, client: httpx.Client | None = None) -> dict:
    if not consent or not allow_network:
        raise ValueError('Wymagana zgoda na kontrolę własnego lub powierzonego konta i --allow-network')
    if not re.fullmatch(r'[a-fA-F0-9]{32}', api_key):
        raise ValueError('Brak prawidłowego HIBP_API_KEY')
    import json
    prefix = _sha(normalize_email(email))[:6]
    data, _ = get_bytes('https://haveibeenpwned.com/api/v3/breachedaccount/range/' + prefix,
                        limit=8_000_000, headers={'hibp-api-key': api_key}, client=client)
    result = email_range_result(email, json.loads(data), account_ref=account_ref)
    result.update({'source': 'HIBP', 'mode': 'email_sha1_prefix_6',
                   'network_disclosure': '6 znaków SHA-1 adresu; wymagana usługa obsługująca tę funkcję, bez fallback do jawnego adresu'})
    return result
