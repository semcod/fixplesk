"""Private SQLite state, replay protection, cooperative locks and hash-chain audit."""
from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import sqlite3
from pathlib import Path
from typing import Any, Iterator

from .errors import ExecutionError
from .models import Snapshot, utcnow
from .security import canonical_hash, private_dir, redact


class Store:
    def __init__(self, directory: Path):
        self.directory = private_dir(directory)
        self.path = self.directory / "state.sqlite3"
        if self.path.is_symlink():
            raise ExecutionError("Baza stanu nie może być dowiązaniem")
        if not self.path.exists():
            try:
                fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                os.close(fd)
            except FileExistsError:
                pass
        os.chmod(self.path, 0o600)
        with self.connect() as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS snapshots (
                    id TEXT PRIMARY KEY, tenant TEXT NOT NULL, domain TEXT NOT NULL,
                    created TEXT NOT NULL, payload TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS executions (
                    digest TEXT PRIMARY KEY, tenant TEXT NOT NULL, domain TEXT NOT NULL,
                    status TEXT NOT NULL, updated TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS audit (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT, tenant TEXT NOT NULL,
                    event TEXT NOT NULL, created TEXT NOT NULL, payload TEXT NOT NULL,
                    previous TEXT NOT NULL, hash TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS run_scopes (
                    digest TEXT PRIMARY KEY, server_wide INTEGER NOT NULL, domains TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS run_context (
                    digest TEXT PRIMARY KEY, inventory_digest TEXT NOT NULL, plan TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS step_journal (
                    digest TEXT NOT NULL, step_index INTEGER NOT NULL, state TEXT NOT NULL,
                    payload TEXT NOT NULL, updated TEXT NOT NULL, PRIMARY KEY(digest,step_index));
                CREATE TABLE IF NOT EXISTS documents (
                    id TEXT PRIMARY KEY, url TEXT NOT NULL, title TEXT NOT NULL,
                    fetched TEXT NOT NULL, text TEXT NOT NULL);
            ''')
            try:
                db.execute("CREATE VIRTUAL TABLE IF NOT EXISTS documents_fts USING fts5(id UNINDEXED, title, text)")
            except sqlite3.OperationalError:
                pass  # sources.search uses a deterministic fallback when FTS5 is absent.

    @contextlib.contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA synchronous=FULL")
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def save_snapshot(self, snapshot: Snapshot) -> str:
        data = redact(snapshot.model_dump(mode="json"))
        identifier = canonical_hash(data)
        with self.connect() as db:
            db.execute("INSERT OR IGNORE INTO snapshots VALUES (?,?,?,?,?)",
                       (identifier, snapshot.tenant_id, snapshot.domain,
                        snapshot.collected_at.isoformat(), json.dumps(data, ensure_ascii=False)))
        return identifier

    def latest_snapshot(self, tenant: str, domain: str) -> Snapshot | None:
        with self.connect() as db:
            row = db.execute("SELECT payload FROM snapshots WHERE tenant=? AND domain=? ORDER BY created DESC LIMIT 1",
                             (tenant, domain)).fetchone()
        return Snapshot.model_validate_json(row[0]) if row else None

    def audit(self, tenant: str, event: str, payload: dict[str, Any]) -> str:
        created = utcnow().isoformat()
        data = json.dumps(redact(payload), sort_keys=True, ensure_ascii=False)
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            prior = db.execute("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
            previous = prior[0] if prior else "0" * 64
            digest = canonical_hash([tenant, event, created, data, previous])
            db.execute("INSERT INTO audit (tenant,event,created,payload,previous,hash) VALUES (?,?,?,?,?,?)",
                       (tenant, event, created, data, previous, digest))
        return digest

    def verify_audit(self) -> dict[str, Any]:
        previous = "0" * 64
        count = 0
        with self.connect() as db:
            for row in db.execute("SELECT * FROM audit ORDER BY seq"):
                expected = canonical_hash([row["tenant"], row["event"], row["created"], row["payload"], previous])
                if row["previous"] != previous or row["hash"] != expected:
                    return {"valid": False, "broken_at": row["seq"], "entries": count}
                previous = row["hash"]
                count += 1
        # A local hash chain detects modifications, not privileged whole-chain rewriting
        # or truncation. Publish head externally for stronger tamper evidence.
        return {"valid": True, "entries": count, "head": previous}

    def audit_events(self, tenant: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        limit = max(1, min(limit, 1000))
        with self.connect() as db:
            if tenant:
                rows = db.execute("SELECT * FROM audit WHERE tenant=? ORDER BY seq DESC LIMIT ?", (tenant, limit)).fetchall()
            else:
                rows = db.execute("SELECT * FROM audit ORDER BY seq DESC LIMIT ?", (limit,)).fetchall()
        return [dict(row) for row in rows]

    def claim(self, digest: str, tenant: str, domain: str, *,
              domains: list[str] | None = None, server_wide: bool = False) -> None:
        """Atomically quarantine overlapping scopes, including clone destinations.

        Runs created by an older version without scope metadata are conservatively
        treated as server-wide until an operator reconciles the unknown outcome.
        """
        scopes = set(domains or [domain]) | {domain}
        try:
            with self.connect() as db:
                db.execute("BEGIN IMMEDIATE")
                unresolved = db.execute("""
                    SELECT e.digest,e.domain,s.server_wide,s.domains
                    FROM executions e LEFT JOIN run_scopes s ON e.digest=s.digest
                    WHERE e.status IN ('running','needs_recovery','interrupted',
                                       'rollback_failed','failed_or_unknown')
                """).fetchall()
                for row in unresolved:
                    prior = set(json.loads(row["domains"])) if row["domains"] else {row["domain"]}
                    if server_wide or row["server_wide"] is None or row["server_wide"] or scopes & prior:
                        raise ExecutionError("Zakres ma nierozliczoną operację (domena/cel klonu/usługa współdzielona). Użyj recovery status; nie powtarzaj zapisu.")
                db.execute("INSERT INTO executions VALUES (?,?,?,?,?)", (digest, tenant, domain, "running", utcnow().isoformat()))
                db.execute("INSERT INTO run_scopes VALUES (?,?,?)", (digest, int(server_wide), json.dumps(sorted(scopes))))
        except sqlite3.IntegrityError as exc:
            raise ExecutionError("Ten plan był już uruchomiony. Sprawdź audyt; ponowienie wymaga nowego planu po diagnozie") from exc

    def finish(self, digest: str, status: str) -> None:
        with self.connect() as db:
            db.execute("UPDATE executions SET status=?,updated=? WHERE digest=?", (status, utcnow().isoformat(), digest))

    def save_context(self, plan, inventory_digest: str) -> None:
        with self.connect() as db:
            db.execute("INSERT INTO run_context VALUES (?,?,?)", (plan.digest, inventory_digest, plan.model_dump_json()))

    def journal(self, digest: str, index: int, state: str, payload: dict[str, Any]) -> None:
        with self.connect() as db:
            db.execute("INSERT INTO step_journal VALUES (?,?,?,?,?) ON CONFLICT(digest,step_index) DO UPDATE SET state=excluded.state,payload=excluded.payload,updated=excluded.updated",
                       (digest, index, state, json.dumps(redact(payload), ensure_ascii=False), utcnow().isoformat()))

    def recovery_state(self, digest: str) -> dict[str, Any]:
        with self.connect() as db:
            run = db.execute("SELECT * FROM executions WHERE digest=?", (digest,)).fetchone()
            ctx = db.execute("SELECT * FROM run_context WHERE digest=?", (digest,)).fetchone()
            scope = db.execute("SELECT * FROM run_scopes WHERE digest=?", (digest,)).fetchone()
            steps = db.execute("SELECT * FROM step_journal WHERE digest=? ORDER BY step_index", (digest,)).fetchall()
        if not run:
            raise ExecutionError("Nie znaleziono uruchomienia")
        return {"run": dict(run), "scope": dict(scope) if scope else {"server_wide": True, "legacy_unknown": True}, "context": dict(ctx) if ctx else None,
                "steps": [{**dict(row), "payload": json.loads(row["payload"])} for row in steps],
                "automatic_resume": False,
                "next_action": "Potwierdź zakończenie zdalnego procesu. Odczytaj stan, porównaj preimage i zastosuj procedurę odzyskiwania; nowy plan dopiero po reconciliation."}

    @contextlib.contextmanager
    def locks(self, domains: list[str], *, server_wide: bool = False) -> Iterator[None]:
        handles = []
        try:
            names = [("server", fcntl.LOCK_EX if server_wide else fcntl.LOCK_SH)]
            names += [(hashlib.sha256(x.encode()).hexdigest(), fcntl.LOCK_EX) for x in sorted(set(domains))]
            for name, mode in names:
                path = self.directory / f"{name}.lock"
                fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
                handle = os.fdopen(fd, "a+")
                handles.append(handle)
                try:
                    fcntl.flock(handle.fileno(), mode | fcntl.LOCK_NB)
                except BlockingIOError as exc:
                    raise ExecutionError("Inny proces fixplesk ma blokadę tego celu/usługi") from exc
            yield
        finally:
            for handle in reversed(handles):
                with contextlib.suppress(OSError):
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                handle.close()
