"""Build and convert a private domain registry into a pentests target manifest."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlsplit

import yaml

from ..errors import ConfigurationError
from ..models import domain_name, utcnow
from ..security import atomic_write
from .models import DomainEntry, DomainRegistry, HostTarget


def _slug(value: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")
    return slug or "target"


def _read_json(path: Path, limit: int = 8_000_000) -> Any:
    if path.stat().st_size > limit:
        raise ConfigurationError(f"Plik {path.name} przekracza limit {limit} B")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ConfigurationError(f"Nieprawidłowy JSON w {path.name}") from exc


def load_target_manifest(path: Path) -> list[dict[str, Any]]:
    data = _read_json(path)
    if isinstance(data, dict) and data.get("schema") == "wellmanifest.pentest/targets/v1":
        data = data.get("targets", [])
    if not isinstance(data, list) or not all(isinstance(row, dict) for row in data):
        raise ConfigurationError("Targets JSON musi być manifestem pentests lub listą targetów")
    return data


def _apex(host: str) -> str:
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def load_module_domains(path: Path) -> list[dict[str, Any]]:
    data = _read_json(path)
    if isinstance(data, dict):
        for key in ("domains", "items", "data"):
            if key in data:
                data = data[key]
                break
    if not isinstance(data, list) or not all(isinstance(row, dict) for row in data):
        raise ConfigurationError("Plik modułu musi być listą obiektów domen")
    return data


def _fixture_entries(paths: Iterable[Path]) -> list[DomainEntry]:
    entries: list[DomainEntry] = []
    for root in paths:
        for path in sorted(root.glob("*.plesk-project.yaml")):
            try:
                data = yaml.safe_load(path.read_text(encoding="utf-8"))
            except yaml.YAMLError as exc:
                raise ConfigurationError(f"Nieprawidłowy YAML w {path.name}") from exc
            if not isinstance(data, dict):
                continue
            domain = data.get("subscription", {}).get("domain") if isinstance(data.get("subscription"), dict) else None
            if not domain:
                continue
            hosts = [row.get("host") for row in data.get("domains", []) if isinstance(row, dict) and row.get("host")]
            entries.append(
                DomainEntry(
                    domain=domain,
                    hosts=hosts,
                    project=data.get("project"),
                    repo_path=data.get("repo_path"),
                    base_url=f"https://{domain}",
                    sources=["plesk-project-fixture"],
                )
            )
    return entries


def load_repo_map(path: Path) -> dict[str, str]:
    data = _read_json(path)
    if not isinstance(data, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in data.items()):
        raise ConfigurationError("Repo map musi być obiektem host/domain -> ścieżka")
    result = {}
    for key, value in data.items():
        try:
            result[domain_name(key)] = str(Path(value).expanduser().absolute())
        except ValueError as exc:
            raise ConfigurationError(f"Nieprawidłowy host w repo map: {key}") from exc
    return result


def build_registry(
    *,
    module_domains: Iterable[dict[str, Any]] = (),
    fixture_dirs: Iterable[Path] = (),
    target_manifests: Iterable[Path] = (),
    repo_map: dict[str, str] | None = None,
    include_www: bool = True,
) -> DomainRegistry:
    """Merge fixture metadata with the module domain inventory, deduplicated by apex."""
    entries: dict[str, DomainEntry] = {}
    sources: set[str] = set()
    for entry in _fixture_entries(fixture_dirs):
        entries[entry.domain] = entry
        sources.update(entry.sources)
    for path in target_manifests:
        for target in load_target_manifest(path):
            base = str(target.get("base_url") or "").rstrip("/")
            host = urlsplit(base).hostname
            if not host:
                continue
            try:
                host = domain_name(host)
            except ValueError:
                continue
            apex = _apex(host)
            entry = entries.get(apex)
            routes = [str(r) for r in target.get("routes", ["/"]) if str(r).startswith("/")]
            override = HostTarget(
                routes=routes or ["/"],
                strict_headers=bool(target.get("strict_headers", False)),
                strict_forms=bool(target.get("strict_forms", False)),
                repo_path=target.get("repo_path"),
                project=target.get("id"),
            )
            if entry is None:
                entries[apex] = DomainEntry(
                    domain=apex,
                    hosts=[host],
                    project=target.get("id"),
                    repo_path=target.get("repo_path"),
                    base_url=base if host == apex else f"https://{apex}",
                    sources=["pentests-targets"],
                    host_targets={host: override},
                )
            else:
                merged = sorted(set(entry.hosts + [host]))
                host_targets = {**entry.host_targets, host: override}
                updates = {
                    "hosts": merged,
                    "sources": sorted(set(entry.sources + ["pentests-targets"])),
                    "host_targets": host_targets,
                }
                if entry.repo_path is None and target.get("repo_path"):
                    updates["repo_path"] = target.get("repo_path")
                if entry.project is None and target.get("id"):
                    updates["project"] = target.get("id")
                if host == apex and base:
                    updates["base_url"] = base
                entries[apex] = entry.model_copy(update=updates)
        sources.add("pentests-targets")
    for row in module_domains:
        domain = row.get("name") or row.get("domain")
        if not domain:
            continue
        try:
            domain = DomainEntry(domain=str(domain)).domain
        except ValueError:
            continue
        hosts = [domain] + ([f"www.{domain}"] if include_www else [])
        if domain in entries:
            entry = entries[domain]
            merged = sorted(set(entry.hosts + hosts))
            entries[domain] = entry.model_copy(update={"hosts": merged, "sources": sorted(set(entry.sources + ["plesk-cloudflare-module"]))})
        else:
            entries[domain] = DomainEntry(
                domain=domain,
                hosts=hosts,
                base_url=f"https://{domain}",
                sources=["plesk-cloudflare-module"],
            )
        sources.add("plesk-cloudflare-module")
    for key, repo_path in (repo_map or {}).items():
        matched = False
        for domain, entry in entries.items():
            if key == domain:
                entries[domain] = entry.model_copy(update={"repo_path": repo_path})
                matched = True
                break
            if key in entry.hosts:
                host_targets = dict(entry.host_targets)
                host_targets[key] = (host_targets.get(key) or HostTarget()).model_copy(update={"repo_path": repo_path})
                entries[domain] = entry.model_copy(update={"host_targets": host_targets})
                matched = True
                break
        if not matched:
            raise ConfigurationError(f"Repo map wskazuje nieznany host/domenę: {key}")
    if not entries:
        raise ConfigurationError("Rejestr jest pusty; dodaj module_domains lub fixture_dirs")
    return DomainRegistry(generated_at=utcnow(), sources=sorted(sources), domains=sorted(entries.values(), key=lambda e: e.domain))


def load_registry(path: Path) -> DomainRegistry:
    data = _read_json(path)
    return DomainRegistry.model_validate(data)


def save_registry(registry: DomainRegistry, path: Path) -> None:
    atomic_write(path, registry.model_dump_json(indent=2, by_alias=True) + "\n", mode=0o600)


def build_pentest_manifest(
    registry: DomainRegistry,
    *,
    all_hosts: bool = False,
    only: set[str] | None = None,
    strict_headers: bool | None = None,
    strict_forms: bool | None = None,
) -> dict[str, Any]:
    """Build the exact `wellmanifest.pentest/targets/v1` shape without running anything."""
    targets = []
    ids: set[str] = set()
    for entry in registry.domains:
        hosts = entry.hosts if all_hosts else [entry.domain]
        for host in hosts:
            if only and not ({host, entry.domain, _slug(host)} & only):
                continue
            target_id = _slug(host)
            base = entry.base_url or f"https://{host}"
            if (urlsplit(base).hostname or "") != host:
                base = f"https://{host}"
            override = entry.host_targets.get(host)
            routes = list((override.routes if override else entry.routes) or ["/"])
            target = {
                "id": target_id,
                "base_url": base,
                "routes": routes,
                "strict_headers": (override.strict_headers if override else entry.strict_headers) if strict_headers is None else strict_headers,
                "strict_forms": (override.strict_forms if override else entry.strict_forms) if strict_forms is None else strict_forms,
            }
            repo = (override.repo_path if override else None) or entry.repo_path
            if repo:
                target["repo_path"] = repo
            if target_id in ids:
                suffix = 2
                while f"{target_id}-{suffix}" in ids:
                    suffix += 1
                target["id"] = f"{target_id}-{suffix}"
                target_id = target["id"]
            ids.add(target_id)
            targets.append(target)
    if not targets:
        raise ConfigurationError("Manifest pentests jest pusty; sprawdź --only i rejestr")
    return {"schema": "wellmanifest.pentest/targets/v1", "targets": sorted(targets, key=lambda t: t["id"])}
