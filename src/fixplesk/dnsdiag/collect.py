"""Read-only live collection with the system dig client and JSON evidence loaders."""
from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

from ..errors import ConfigurationError, TransportError
from ..models import domain_name, utcnow
from ..transport import LocalRunner
from .models import DnsEvidence, DnsRecord, ModuleState, NameserverEvidence


def _dig(runner: Any | None = None) -> str:
    found = shutil.which("dig")
    if found:
        return str(Path(found).resolve())
    if runner is not None and not isinstance(runner, LocalRunner):
        return "dig"
    raise ConfigurationError("Brak klienta dig (bind-utils); bez niego live DNS jest niedostępny")


def _lines(output: str) -> list[str]:
    return [line for line in output.splitlines() if line.strip() and not line.startswith(";")]


def query(runner: LocalRunner, nameserver: str, host: str, rtype: str) -> list[DnsRecord]:
    result = runner.run([_dig(runner), "+noall", "+answer", "@" + nameserver, host, rtype])
    if result.returncode != 0:
        raise TransportError(f"dig nie odpowiedział dla {host}/{rtype} @ {nameserver}")
    records = []
    for line in _lines(result.stdout):
        parts = line.split()
        if len(parts) < 5:
            continue
        name, ttl, _, kind, value = parts[0], parts[1], parts[2], parts[3], parts[4]
        if kind.upper() != rtype:
            continue
        try:
            records.append(DnsRecord(host=name, type=kind, value=value, ttl=ttl))
        except ValueError as exc:
            raise TransportError(f"Nieprawidłowa odpowiedź DNS dla {host}/{rtype}") from exc
    return records


def resolve_nameservers(runner: LocalRunner, domain: str) -> list[str]:
    result = runner.run([_dig(runner), "+short", "NS", domain])
    if result.returncode != 0:
        raise TransportError(f"Nie można odczytać NS dla {domain}")
    names = []
    for line in _lines(result.stdout):
        value = line.strip().rstrip(".")
        if value:
            try:
                names.append(domain_name(value))
            except ValueError:
                continue
    return sorted(set(names))


def collect_live(
    domain: str,
    hosts: list[str] | None = None,
    expected_origins: list[str] | None = None,
    nameservers: list[str] | None = None,
    samples: int = 12,
    runner: LocalRunner | None = None,
) -> DnsEvidence:
    """Collect repeated authoritative answers. No Plesk or provider mutation."""
    domain = domain_name(domain)
    hosts = [domain_name(h) for h in (hosts or [domain, f"www.{domain}"])]
    if samples < 1 or samples > 100:
        raise ConfigurationError("--samples musi być w zakresie 1..100")
    runner = runner or LocalRunner(timeout=20)
    names = [domain_name(n) for n in (nameservers or [])] or resolve_nameservers(runner, domain)
    names = sorted(set(names))
    if not names:
        raise ConfigurationError("Brak delegowanych NS; podaj --nameserver jawnie")
    collected = []
    for nameserver in names:
        rows: list[list[DnsRecord]] = []
        for _ in range(samples):
            sample: list[DnsRecord] = []
            for host in hosts:
                for rtype in ("A", "AAAA", "CNAME"):
                    sample.extend(query(runner, nameserver, host, rtype))
            rows.append(sample)
        collected.append(NameserverEvidence(name=nameserver, samples=rows))
    return DnsEvidence(
        domain=domain,
        hosts=hosts,
        expected_origins=expected_origins or [],
        nameservers=collected,
        observed_at=utcnow(),
    )


def _read_json(path: Path, limit: int = 4_000_000) -> Any:
    if path.stat().st_size > limit:
        raise ConfigurationError(f"Plik {path.name} przekracza limit {limit} B")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ConfigurationError(f"Nieprawidłowy JSON w {path.name}") from exc


def load_records(path: Path) -> list[DnsRecord]:
    data = _read_json(path)
    if isinstance(data, dict):
        for key in ("records", "plesk_records", "plesk_dns", "domainRecords"):
            if key in data:
                data = data[key]
                break
    if not isinstance(data, list):
        raise ConfigurationError("Plik rekordów musi być listą albo obiektem z records/domainRecords")
    return [DnsRecord.model_validate(row) for row in data]


def load_module(path: Path) -> ModuleState:
    data = _read_json(path)
    if isinstance(data, list):
        if len(data) != 1:
            raise ConfigurationError("Module-state z listą musi zawierać dokładnie jeden obiekt")
        data = data[0]
    if not isinstance(data, dict):
        raise ConfigurationError("Module-state musi być obiektem")
    return ModuleState.model_validate(data)


def load_evidence(path: Path) -> DnsEvidence:
    return DnsEvidence.model_validate(_read_json(path))
