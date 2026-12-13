"""Read-only MySQL/MariaDB consistency checks and backup-gated maintenance (FIX-009)."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Literal

from pydantic import ConfigDict, Field

from .backup import verify_backup
from .config import Target
from .errors import AuthorizationError
from .models import Model
from .transport import Runner

DbVariant = Literal["mysql", "mariadb"]

_DESTRUCTIVE_SQL_RE = re.compile(
    r"\b(?:DROP|TRUNCATE|DELETE|ALTER|UPDATE|INSERT|REPLACE|REPAIR|OPTIMIZE|CREATE|GRANT|REVOKE)\b",
    re.IGNORECASE,
)
_READ_ONLY_SQL_RE = re.compile(r"^\s*(?:SELECT|SHOW|DESCRIBE|EXPLAIN|CHECK\s+TABLE)\b", re.IGNORECASE)


class DatabaseHealthReport(Model):
    model_config = ConfigDict(extra="forbid")

    variant: DbVariant
    database: str
    read_only: Literal[True] = True
    schema_accessible: bool = False
    corrupted_tables: list[str] = Field(default_factory=list)
    checked_tables: int = 0
    notes: list[str] = Field(default_factory=list)


def validate_sql_query(sql: str, *, allow_writes: bool = False) -> str:
    """Reject destructive or non-read-only SQL by default."""
    cleaned = sql.strip()
    if not cleaned:
        raise AuthorizationError("Puste zapytanie SQL jest odrzucane", error_code="FIXPLESK-DB-001")
    if not allow_writes:
        if _DESTRUCTIVE_SQL_RE.search(cleaned) or not _READ_ONLY_SQL_RE.match(cleaned):
            raise AuthorizationError(
                "Destrukcyjne lub modyfikujące zapytania SQL są domyślnie zablokowane",
                error_code="FIXPLESK-DB-001",
            )
    return cleaned


def inspect_database_health(
    *,
    variant: DbVariant,
    database: str,
    runner: Runner,
    binary_path: str | None = None,
) -> DatabaseHealthReport:
    """Run read-only MySQL/MariaDB schema, access, and CHECK TABLE checks."""
    client_bin = binary_path or ("/usr/bin/mariadb" if variant == "mariadb" else "/usr/bin/mysql")
    if not re.fullmatch(r"[a-zA-Z0-9_$-]{1,64}", database):
        raise AuthorizationError("Nieprawidłowa nazwa bazy danych", error_code="FIXPLESK-DB-001")

    schema_sql = validate_sql_query(
        f"SELECT SCHEMA_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME='{database}'"
    )
    res_schema = runner.run([client_bin, "--batch", "--skip-column-names", "-e", schema_sql])
    schema_ok = res_schema.returncode == 0 and database in res_schema.stdout

    check_bin = "/usr/bin/mariadb-check" if variant == "mariadb" else "/usr/bin/mysqlcheck"
    res_chk = runner.run([check_bin, "--check", "--databases", database])
    corrupted: list[str] = []
    checked = 0
    for line in res_chk.stdout.splitlines():
        if not line.strip():
            continue
        checked += 1
        low = line.lower()
        if "error" in low or "corrupt" in low or "crashed" in low:
            corrupted.append(line.strip())

    return DatabaseHealthReport(
        variant=variant,
        database=database,
        schema_accessible=schema_ok,
        corrupted_tables=corrupted,
        checked_tables=checked,
        notes=[] if res_chk.returncode == 0 else [f"{check_bin} exited {res_chk.returncode}"],
    )


def plan_db_maintenance(
    *,
    variant: DbVariant,
    database: str,
    table: str,
    backup_manifest_path: Path | None,
    target: Target,
    opt_in_write: bool = False,
) -> dict[str, Any]:
    """Require opt-in AND verified backup before permitting any DB maintenance command."""
    if not opt_in_write:
        raise AuthorizationError(
            "Konserwacja bazy wymaga jawnego opt-in (domyślnie tylko tryb read-only)",
            error_code="FIXPLESK-DB-001",
        )
    if backup_manifest_path is None:
        raise AuthorizationError(
            "Operacja zapisu DB wymaga zweryfikowanego manifestu kopii zapasowej",
            error_code="FIXPLESK-DB-002",
        )
    backup_info = verify_backup(backup_manifest_path, target)
    if not re.fullmatch(r"[a-zA-Z0-9_$-]{1,64}", database) or not re.fullmatch(r"[a-zA-Z0-9_$-]{1,64}", table):
        raise AuthorizationError("Nieprawidłowy identyfikator tabeli/bazy", error_code="FIXPLESK-DB-001")

    sql = f"REPAIR TABLE `{database}`.`{table}`"
    return {
        "variant": variant,
        "database": database,
        "table": table,
        "backup_verified": True,
        "backup_sha256": backup_info["sha256"],
        "sql": sql,
        "executed": False,
    }
