"""Curated sources, explicit bounded fetch, private cache and local text retrieval."""
from __future__ import annotations

import http.client
import ipaddress
import re
import socket
import ssl
from datetime import timedelta
from html.parser import HTMLParser
from importlib.resources import files
from typing import Any, Callable
from urllib.parse import urlsplit

import yaml

from .errors import AuthorizationError, CapabilityError, TransportError
from .models import utcnow
from .security import https_url
from .store import Store


class PlainText(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.suppressed = 0
        self.parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: Any) -> None:
        if tag in {"script", "style", "nav", "footer"}:
            self.suppressed += 1
        if tag in {"p", "li", "div", "h1", "h2", "h3", "pre", "br"} and not self.suppressed:
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag in {"script", "style", "nav", "footer"}:
            self.suppressed = max(0, self.suppressed - 1)

    def handle_data(self, data: str) -> None:
        if not self.suppressed:
            self.parts.append(data)

    def text(self) -> str:
        return "\n".join(re.sub(r"\s+", " ", line).strip() for line in " ".join(self.parts).splitlines() if line.strip())


def catalogue() -> list[dict[str, Any]]:
    return yaml.safe_load(files("fixplesk").joinpath("data/sources.yml").read_text(encoding="utf-8"))["sources"]


def source_map() -> dict[str, dict[str, Any]]:
    return {source["id"]: source for source in catalogue()}


def for_refs(refs: list[str]) -> list[dict[str, Any]]:
    index = source_map()
    return [index[ref] for ref in dict.fromkeys(refs) if ref in index]


def _download(url: str, max_bytes: int = 1_000_000) -> bytes:
    """Connect to a validated public IP, retain original SNI, disallow redirects.

    DNS is resolved once and the chosen public address is pinned for this request.
    This transport intentionally has no proxy/env, cookies or credentials.
    """
    https_url(url)
    parts = urlsplit(url)
    host = parts.hostname or ""
    try:
        addresses = socket.getaddrinfo(host, parts.port or 443, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise TransportError("Nie można rozwiązać hosta źródła wiedzy") from exc
    ips = list(dict.fromkeys(record[4][0] for record in addresses))
    if not ips or any(not ipaddress.ip_address(ip).is_global for ip in ips):
        raise AuthorizationError("Źródła wiedzy mogą wskazywać tylko publiczne adresy IP")
    context = ssl.create_default_context()
    class PinnedConnection(http.client.HTTPSConnection):
        def connect(self) -> None:
            raw = socket.create_connection((ips[0], parts.port or 443), timeout=15)
            try:
                self.sock = context.wrap_socket(raw, server_hostname=host)
            except Exception:
                raw.close()
                raise
    conn = PinnedConnection(host, parts.port or 443, timeout=15, context=context)
    try:
        conn.request("GET", parts.path or "/", headers={"User-Agent": "fixplesk/0.2.0 (+diagnostic-source-fetch)",
                                                       "Accept": "text/html,text/plain", "Accept-Encoding": "identity"})
        response = conn.getresponse()
        if response.status != 200:
            raise TransportError(f"Źródło zwróciło HTTP {response.status}; przekierowania nie są śledzone")
        if response.getheader("Content-Encoding", "identity") != "identity":
            raise TransportError("Źródło wymaga nieobsługiwanej kompresji")
        if not any(x in response.getheader("Content-Type", "") for x in ("text/html", "text/plain", "application/xhtml+xml")):
            raise TransportError("Źródło nie zwróciło dokumentu HTML/tekstowego")
        data = response.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise TransportError("Źródło przekracza limit 1 MB")
        return data
    except (OSError, http.client.HTTPException) as exc:
        raise TransportError(f"Nie udało się pobrać źródła ({type(exc).__name__})") from exc
    finally:
        conn.close()


class KnowledgeBase:
    def __init__(self, store: Store, fetch_bytes: Callable[[str], bytes] | None = None):
        self.store = store
        self.fetch_bytes = fetch_bytes or _download

    def fetch(self, source_id: str, *, include_secondary: bool = False, refresh: bool = False) -> dict[str, Any]:
        index = source_map()
        if source_id not in index:
            raise CapabilityError("Nieznane źródło; podaj identyfikator z katalogu")
        source = index[source_id]
        if not source["primary"] and not include_secondary:
            raise AuthorizationError("Źródło społecznościowe wymaga --include-secondary")
        with self.store.connect() as db:
            row = db.execute("SELECT * FROM documents WHERE id=?", (source_id,)).fetchone()
        cutoff = (utcnow() - timedelta(days=7)).isoformat()
        if row and row["fetched"] >= cutoff and not refresh:
            return {"id": source_id, "cached": True, "fetched": row["fetched"], "characters": len(row["text"])}
        # URL comes from the installed curated catalogue, never from a log or LLM.
        raw = self.fetch_bytes(source["url"])
        if len(raw) > 1_000_000:
            raise TransportError("Źródło przekracza limit 1 MB")
        parser = PlainText()
        parser.feed(raw.decode("utf-8", "replace"))
        text = parser.text()[:150_000]
        if len(text) < 50:
            raise TransportError("Źródło nie zawiera wystarczającego tekstu")
        now = utcnow().isoformat()
        with self.store.connect() as db:
            db.execute("INSERT OR REPLACE INTO documents VALUES (?,?,?,?,?)",
                       (source_id, source["url"], source["title"], now, text))
            try:
                db.execute("DELETE FROM documents_fts WHERE id=?", (source_id,))
                db.execute("INSERT INTO documents_fts (id,title,text) VALUES (?,?,?)", (source_id, source["title"], text))
            except Exception as exc:
                import sqlite3
                if not isinstance(exc, sqlite3.OperationalError):
                    raise
        return {"id": source_id, "cached": False, "fetched": now, "characters": len(text)}

    def search(self, query: str, limit: int = 5) -> list[dict[str, Any]]:
        terms = re.findall(r"[\w-]{2,64}", query.lower())[:16]
        if not terms:
            return []
        limit = max(1, min(limit, 20))
        with self.store.connect() as db:
            try:
                expression = " OR ".join('"' + term.replace('"', '""') + '"' for term in terms)
                rows = db.execute("SELECT d.* FROM documents_fts f JOIN documents d ON d.id=f.id WHERE documents_fts MATCH ? ORDER BY bm25(documents_fts) LIMIT ?",
                                  (expression, limit)).fetchall()
            except Exception as exc:
                import sqlite3
                if not isinstance(exc, sqlite3.OperationalError):
                    raise
                all_rows = db.execute("SELECT * FROM documents").fetchall()
                scored = [(sum(row["text"].lower().count(term) for term in terms), row) for row in all_rows]
                rows = [row for score, row in sorted(scored, key=lambda item: item[0], reverse=True) if score][:limit]
        output = []
        for row in rows:
            text = row["text"]
            positions = [text.lower().find(term) for term in terms if term in text.lower()]
            offset = max(0, min(positions, default=0) - 200)
            output.append({"id": row["id"], "title": row["title"], "url": row["url"],
                           "fetched": row["fetched"], "excerpt": text[offset:offset + 1800]})
        return output
