from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from fixplesk.websecurity.models import DomainEntry, DomainRegistry
from fixplesk.websecurity.registry import (
    build_pentest_manifest,
    build_registry,
    load_module_domains,
    load_registry,
    save_registry,
)


def fixture_yaml(tmp_path: Path, domain: str = "example.com", project: str = "demo") -> Path:
    path = tmp_path / "demo.plesk-project.yaml"
    path.write_text(yaml.safe_dump({
        "project": project,
        "subscription": {"domain": domain},
        "domains": [{"host": domain}, {"host": f"www.{domain}"}],
    }))
    return path


def test_build_registry_merges_fixture_and_module(tmp_path):
    fixture_yaml(tmp_path)
    module = [{"name": "example.com"}, {"name": "other.example"}]
    registry = build_registry(module_domains=module, fixture_dirs=[tmp_path])
    assert [e.domain for e in registry.domains] == ["example.com", "other.example"]
    demo = registry.domains[0]
    assert demo.project == "demo"
    assert demo.hosts == ["example.com", "www.example.com"]
    assert "plesk-cloudflare-module" in demo.sources
    other = registry.domains[1]
    assert other.hosts == ["other.example", "www.other.example"]
    assert other.project is None


def test_build_pentest_manifest_all_hosts_and_only(tmp_path):
    fixture_yaml(tmp_path)
    registry = build_registry(fixture_dirs=[tmp_path])
    apex = build_pentest_manifest(registry)
    assert apex["schema"] == "wellmanifest.pentest/targets/v1"
    assert [t["base_url"] for t in apex["targets"]] == ["https://example.com"]
    all_hosts = build_pentest_manifest(registry, all_hosts=True)
    assert {t["base_url"] for t in all_hosts["targets"]} == {"https://example.com", "https://www.example.com"}
    only = build_pentest_manifest(registry, all_hosts=True, only={"www.example.com"})
    assert [t["base_url"] for t in only["targets"]] == ["https://www.example.com"]


def test_save_and_load_registry(tmp_path):
    registry = build_registry(module_domains=[{"name": "example.com"}], include_www=False)
    path = tmp_path / "registry.json"
    save_registry(registry, path)
    loaded = load_registry(path)
    assert loaded.domains[0].hosts == ["example.com"]


def test_module_json_loader(tmp_path):
    path = tmp_path / "module.json"
    path.write_text(json.dumps({"domains": [{"name": "example.com"}]}))
    assert load_module_domains(path)[0]["name"] == "example.com"


def test_entry_rejects_foreign_base_url():
    with pytest.raises(ValidationError):
        DomainEntry(domain="example.com", base_url="https://other.example")


def test_registry_rejects_duplicate_domains():
    with pytest.raises(ValidationError):
        DomainRegistry(domains=[DomainEntry(domain="example.com"), DomainEntry(domain="example.com")])


def test_target_manifest_merges_subdomains(tmp_path):
    targets = tmp_path / "targets.json"
    targets.write_text(json.dumps({
        "schema": "wellmanifest.pentest/targets/v1",
        "targets": [
            {"id": "app-example-com", "base_url": "https://app.example.com", "routes": ["/", "/login"], "strict_forms": True},
            {"id": "www-example-com", "base_url": "https://example.com", "routes": ["/"]},
        ],
    }))
    registry = build_registry(module_domains=[{"name": "example.com"}], target_manifests=[targets])
    entry = next(e for e in registry.domains if e.domain == "example.com")
    assert {"example.com", "www.example.com", "app.example.com"} <= set(entry.hosts)
    assert entry.host_targets["app.example.com"].strict_forms is True
    assert entry.host_targets["app.example.com"].routes == ["/", "/login"]
    assert entry.host_targets["example.com"].routes == ["/"]
    assert entry.project in {"app-example-com", "www-example-com"}
    assert "pentests-targets" in entry.sources
    manifest = build_pentest_manifest(registry, all_hosts=True)
    app = next(t for t in manifest["targets"] if t["base_url"] == "https://app.example.com")
    apex = next(t for t in manifest["targets"] if t["base_url"] == "https://example.com")
    assert app["routes"] == ["/", "/login"]
    assert apex["routes"] == ["/"]


def test_repo_map_sets_domain_and_host_repo(tmp_path):
    fixture_yaml(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    registry = build_registry(fixture_dirs=[tmp_path], repo_map={"example.com": str(repo), "www.example.com": str(repo)})
    entry = registry.domains[0]
    assert entry.repo_path == str(repo)
    assert entry.host_targets["www.example.com"].repo_path == str(repo)
