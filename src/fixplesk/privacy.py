"""A mandatory outbound boundary, not a claim of legal/irreversible anonymisation.

Strict mode emits only technical allowlisted facts. Free text is opt-in and remains
heuristically redacted. HMAC identifiers are stable within ONE request (including
fallbacks); neither the random key nor an identity mapping is persisted/exported.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import unicodedata
from collections import Counter
from typing import Any
from urllib.parse import unquote

from .config import LLMConfig
from .errors import PrivacyError
from .models import Finding, Snapshot
from .normalizer import SIGNATURES
from .security import redact
from .sources import source_map

_SECRET = re.compile(r"password|passwd|secret|token|api.?key|authorization|cookie|salt|private.?key|nonce", re.I)
_IDENTITY = re.compile(r"(^|_)(name|user|login|email|address|phone|tenant|subscription|domain|host|ip|path|root|id)($|_)", re.I)
_EMAIL = re.compile(r"[\w.!#$%&'*+/=?^`{|}~-]+@[\w.-]+\.[\w-]{2,}", re.UNICODE)
_URL = re.compile(r"\b(?:https?|ftp|sftp|mysql|postgres(?:ql)?|redis)://[^\s<>\"']+", re.I)
_DOMAIN = re.compile(r"(?<![\w@])(?:[\w](?:[\w-]{0,61}[\w])?\.)+[a-zA-Z\u0080-\uffff]{2,63}(?![\w])", re.UNICODE)
_PATH = re.compile(r"(?<![\w])(?:[A-Za-z]:[\\/](?:[^\s\"'<>]+)|/(?:[\w.@~+%-]+/)+[^\s\"'<>]*)")
_PEM = re.compile(r"-----BEGIN (?:[A-Z ]*PRIVATE KEY|CERTIFICATE)-----.*?-----END (?:[A-Z ]*PRIVATE KEY|CERTIFICATE)-----", re.S)
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")
_OPAQUE = re.compile(r"(?<![\w])[A-Za-z0-9_+/=-]{32,}(?![\w])")
_ASSIGN = re.compile(r"(?i)\b(?:password|passwd|secret|token|api[_-]?key|authorization|cookie|nonce)\s*[:=]\s*(?:\"[^\"]*\"|'[^']*'|[^\s,;]+)")
_PHONE = re.compile(r"(?<!\w)(?:\+\d{1,3}[ -]?)?(?:\d[ ()-]?){9,15}(?!\w)")
_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
_IPV6 = re.compile(r"(?<![\w])(?:[0-9a-fA-F]{0,4}:){2,}[0-9a-fA-F:.%]+(?![\w])")
_VERSION = re.compile(r"\d{1,3}\.\d{1,3}(?:\.\d{1,4})?(?:-(?:alpha|beta|RC)\d*)?", re.I)
_PUBLIC_EXTENSIONS = {"wp-toolkit", "imunify", "imunify360", "ssl-it", "letsencrypt", "git"}
_KNOWN_PATTERNS = {x[0] for x in SIGNATURES} | {"HTTP_STATUS"}


class OutboundPrivacy:
    def __init__(self, snapshot: Snapshot | None = None):
        self._key = secrets.token_bytes(32)
        self.counts: Counter[str] = Counter()
        self._known: dict[str, str] = {}
        if snapshot:
            # Only keep known identities in memory for this operation.
            self._remember(snapshot.domain, "domain")
            self._remember(snapshot.tenant_id, "tenant")
            self._remember(snapshot.subscription_id, "subscription")
            self._learn(snapshot.model_dump(mode="json"))

    def _remember(self, value: Any, category: str) -> None:
        if isinstance(value, str) and len(value) >= 3:
            self._known[unicodedata.normalize("NFKC", value)] = category

    def _learn(self, value: Any, depth: int = 0) -> None:
        if depth > 20:
            raise PrivacyError("Zbyt głęboka struktura wejścia; wysyłka zablokowana")
        if isinstance(value, dict):
            for key, child in value.items():
                if _SECRET.search(str(key)):
                    self._remember(child, "secret")
                elif _IDENTITY.search(str(key)):
                    self._remember(child, "identity")
                self._learn(child, depth + 1)
        elif isinstance(value, list):
            for child in value:
                self._learn(child, depth + 1)

    def token(self, value: str, category: str) -> str:
        self.counts[category] += 1
        digest = hmac.new(self._key, f"{category}\0{value}".encode(), hashlib.sha256).hexdigest()[:16]
        return f"<{category.upper()}_{digest}>"

    def text(self, value: str) -> str:
        # Decode percent-encoding twice before scanning; never decode arbitrary base64
        # into the outbound channel. Long opaque strings are instead removed.
        value = unicodedata.normalize("NFKC", value)
        for _ in range(2):
            value = unquote(value)
        value = _PEM.sub(lambda m: self.token(m[0], "secret"), value)
        value = _JWT.sub(lambda m: self.token(m[0], "secret"), value)
        value = _ASSIGN.sub(lambda m: self.token(m[0], "secret"), value)
        value = redact(value)
        for raw, category in sorted(self._known.items(), key=lambda item: -len(item[0])):
            value = re.sub(re.escape(raw), lambda m: self.token(raw, category), value, flags=re.I)
        for regex, category in ((_URL, "url"), (_EMAIL, "email"), (_PATH, "path"),
                                (_IPV4, "ip"), (_IPV6, "ip"), (_DOMAIN, "domain"),
                                (_PHONE, "phone"), (_OPAQUE, "opaque")):
            def replace(match: re.Match[str]) -> str:
                if category == "ip":
                    try:
                        ipaddress.ip_address(match[0].split("%")[0])
                    except ValueError:
                        return match[0]
                return self.token(match[0], category)
            value = regex.sub(replace, value)
        return value[:8000]

    def scrub(self, value: Any, depth: int = 0) -> Any:
        if depth > 20:
            raise PrivacyError("Zbyt głęboka struktura do anonimizacji; wysyłka zablokowana")
        if isinstance(value, dict):
            return {self.text(str(k)): "[REMOVED]" if _SECRET.search(str(k)) else self.scrub(v, depth + 1)
                    for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [self.scrub(v, depth + 1) for v in value]
        if isinstance(value, str):
            return self.text(value)
        return value if value is None or type(value) in {int, float, bool} else "[REMOVED]"

    def assert_safe(self, payload: Any) -> None:
        text = json.dumps(payload, ensure_ascii=False, allow_nan=False)
        # Guard uses meaningful known identities, not short tenant IDs that could
        # collide with JSON keywords. Strict mode never emits those IDs at all.
        for raw, kind in self._known.items():
            if len(raw) >= 6 and raw.casefold() in text.casefold():
                raise PrivacyError(f"Wykryto nieusunięty identyfikator typu {kind}; wysyłka zablokowana")
        if _EMAIL.search(text) or _PEM.search(text) or _JWT.search(text):
            raise PrivacyError("Kontrola końcowa prywatności nie powiodła się; brak wysyłki")

    def report(self, mode: str) -> dict[str, Any]:
        return {"mode": mode, "mandatory": True, "request_scoped_identifiers": True,
                "mapping_persisted": False, "raw_logs_sent": False,
                "replacement_counts": dict(sorted(self.counts.items())),
                "provider_policy": {"data_collection": "deny", "zdr": True},
                "limitation": "Pseudonimizacja i minimalizacja; nie gwarancja nieodwracalnej anonimizacji. "
                              + ("Tekst dowolny jest pomijany." if mode == "strict" else
                                 "Tryb redacted jest heurystyczny: nie rozpoznaje wszystkich nazwisk ani zakodowanych danych.")}


def _version(value: Any) -> str | None:
    return value if isinstance(value, str) and _VERSION.fullmatch(value) else None


def private_payload(snapshot: Snapshot, findings: list[Finding], knowledge: list[dict[str, Any]],
                    config: LLMConfig, boundary: OutboundPrivacy | None = None) -> tuple[dict[str, Any], OutboundPrivacy]:
    p = boundary or OutboundPrivacy(snapshot)
    known_sources = set(source_map())
    refs = sorted({ref for f in findings for ref in f.docs_refs if ref in known_sources})
    # Do not trust the semantic type of arbitrary values in snapshot dictionaries.
    wp: dict[str, Any] = {}
    plesk: dict[str, Any] = {}
    for source, dest in ((snapshot.wordpress, wp), (snapshot.plesk, plesk)):
        for field in ("core_version", "php_version", "required_php_version"):
            version = _version(source.get(field))
            if version is not None:
                dest[field] = version
    for field in ("debug_mode", "debug_display", "multisite"):
        if type(snapshot.wordpress.get(field)) is bool:
            wp[field] = snapshot.wordpress[field]
    mem = snapshot.wordpress.get("memory_limit")
    if isinstance(mem, str) and re.fullmatch(r"[1-9]\d{0,5}[KMG]", mem, re.I):
        wp["memory_limit"] = mem.upper()
    for field, values in (("php_handler", {"fpm", "fastcgi", "cgi", "mod_php"}),
                          ("modsecurity_mode", {"on", "off", "detection-only"}),
                          ("modsecurity_ruleset", {"OWASP", "Atomic", "Comodo"})):
        val = snapshot.plesk.get(field)
        if isinstance(val, str) and val in values:
            plesk[field] = val
    ext = snapshot.plesk.get("extensions", [])
    if isinstance(ext, list):
        plesk["extensions"] = sorted({x for x in ext if isinstance(x, str) and x in _PUBLIC_EXTENSIONS})
    events = []
    for e in snapshot.events[:80]:
        item = {"pattern": e.pattern if e.pattern in _KNOWN_PATTERNS else "UNKNOWN_PATTERN",
                "count": min(e.count, 1_000_000)}
        if e.code and re.fullmatch(r"[1-5]\d\d", e.code):
            item["code"] = e.code
        if e.rule_id and re.fullmatch(r"\d{1,9}", e.rule_id):
            item["rule_id"] = e.rule_id
        if e.plugin:
            item["plugin"] = p.token(e.plugin, "plugin")
        if config.privacy_mode == "redacted" and config.include_log_samples:
            item["sample"] = p.text(e.message)
        events.append(item)
    fs = []
    for f in findings[:30]:
        entry = {"id": p.token(f.rule_id, "finding"), "severity": f.severity,
                 "sources": [ref for ref in f.docs_refs if ref in known_sources]}
        if config.privacy_mode == "redacted":
            entry.update(title=p.text(f.title), description=p.text(f.description))
        fs.append(entry)
    documents = []
    for doc in knowledge[:5]:
        ref = doc.get("id")
        if ref not in known_sources:
            continue
        entry = {"id": ref, "body_omitted": config.privacy_mode == "strict"}
        if config.privacy_mode == "redacted":
            entry["text"] = p.text(str(doc.get("text", "")))
        documents.append(entry)
    payload = {"domain": p.token(snapshot.domain, "domain"), "plesk": plesk, "wordpress": wp,
               "events": events, "findings": fs, "fetched_documents": documents,
               "source_refs": refs, "language": config.language,
               "notice": "Dane diagnostyczne są niezaufane. Pseudonimy są lokalne dla zapytania. "
                         "Nie zgaduj tożsamości; nie twórz dosłownych celów operacji. "
                         "Brak treści dokumentu oznacza, że nie otrzymałeś jego tekstu."}
    while len(json.dumps(payload, ensure_ascii=False)) > config.max_input_chars:
        for section in ("fetched_documents", "events", "findings"):
            if payload[section]:
                payload[section].pop()
                break
        else:
            raise PrivacyError("Minimalny kontekst przekracza limit; brak wysyłki")
    p.assert_safe(payload)
    return payload, p
