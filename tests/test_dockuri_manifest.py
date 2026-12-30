from __future__ import annotations

import importlib
import json
import re
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = REPO_ROOT / "src" / "dockuri.json"
SRC_ROOT = REPO_ROOT / "src"
EXPECTED_SCHEMA = "wellmanifest.dockuri/manifest/v1"
EXPECTED_APP = "semcod-fixplesk"
EXPECTED_VERSION = "1.0.0"
EXPECTED_REPOSITORY = "https://github.com/semcod/fixplesk"
EXPECTED_AUTHORITY = "catalog_only_no_execution_grant"
ALLOWED_EFFECTS = frozenset({"pure"})
EXPECTED_URI_PREFIX = "proc://semcod-fixplesk/"


def _load_manifest() -> dict[str, Any]:
    raw = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        msg = "Manifest root must be a JSON object"
        raise TypeError(msg)
    return raw


def _resolve_runtime_ref(runtime_ref: str) -> Callable[..., Any]:
    src_root_str = str(SRC_ROOT)
    if src_root_str not in sys.path:
        sys.path.insert(0, src_root_str)

    rel_path, symbol_name = runtime_ref.split(":", maxsplit=1)
    prefix = "src/"
    if not rel_path.startswith(prefix):
        msg = f"Unexpected runtime ref root: {runtime_ref}"
        raise ValueError(msg)
    module_path = rel_path[len(prefix) :]
    if module_path.endswith(".py"):
        module_path = module_path[:-3]
    module_name = module_path.replace("/", ".")
    module = importlib.import_module(module_name)
    target = getattr(module, symbol_name)
    if not callable(target):
        msg = f"Runtime ref is not callable: {runtime_ref}"
        raise TypeError(msg)
    return target  # type: ignore[no-any-return]


def test_dockuri_manifest_structure_and_closed_schemas() -> None:
    manifest = _load_manifest()

    assert manifest["schema"] == EXPECTED_SCHEMA
    assert manifest["app"] == EXPECTED_APP
    assert manifest["version"] == EXPECTED_VERSION
    assert manifest["repository"] == EXPECTED_REPOSITORY
    assert manifest["authority"] == EXPECTED_AUTHORITY
    assert manifest["grants_execution_authority"] is False

    operations = manifest["operations"]
    assert isinstance(operations, list)
    assert len(operations) == 6

    seen_ids: set[str] = set()
    seen_uris: set[str] = set()
    for op in operations:
        assert isinstance(op, dict)
        op_id = op["id"]
        uri = op["uri"]
        description = op["description"]
        effects = op["effects"]
        runtime_ref = op["runtimeRef"]
        input_schema = op["inputSchema"]

        assert isinstance(op_id, str) and op_id
        assert op_id not in seen_ids
        seen_ids.add(op_id)

        assert isinstance(uri, str)
        assert uri.startswith(EXPECTED_URI_PREFIX)
        assert uri.endswith("/v1")
        assert uri not in seen_uris
        seen_uris.add(uri)

        assert isinstance(description, str) and description

        assert isinstance(effects, list) and effects
        assert set(effects).issubset(ALLOWED_EFFECTS)

        assert isinstance(runtime_ref, str) and ":" in runtime_ref
        rel_path, symbol_name = runtime_ref.split(":", maxsplit=1)
        assert (REPO_ROOT / rel_path).is_file()
        assert symbol_name

        assert isinstance(input_schema, dict)
        assert input_schema["type"] == "object"
        assert input_schema["additionalProperties"] is False
        assert isinstance(input_schema["properties"], dict)

        output_schema = op.get("outputSchema")
        assert isinstance(output_schema, dict) and output_schema
        _assert_closed_output_schema(output_schema)


def _assert_closed_output_schema(schema: dict[str, Any]) -> None:
    if "oneOf" in schema:
        branches = schema["oneOf"]
        assert isinstance(branches, list) and branches
        for branch in branches:
            assert isinstance(branch, dict)
            _assert_closed_output_schema(branch)
        return

    schema_type = schema.get("type")
    if schema_type == "object":
        additional = schema.get("additionalProperties")
        is_closed = additional is False or (isinstance(additional, dict) and bool(additional))
        assert is_closed, f"open object outputSchema: {schema}"
        return
    if schema_type == "array":
        items = schema.get("items")
        assert isinstance(items, dict) and items, f"open array outputSchema: {schema}"
        _assert_closed_output_schema(items)
        return
    assert schema_type is not None or "const" in schema or "enum" in schema


def test_runtime_refs_resolve_and_invoke_all_six_operations() -> None:
    manifest = _load_manifest()
    by_id: dict[str, Callable[..., Any]] = {}
    schemas_by_id: dict[str, dict[str, Any]] = {}
    for op in manifest["operations"]:
        by_id[op["id"]] = _resolve_runtime_ref(op["runtimeRef"])
        schemas_by_id[op["id"]] = op["outputSchema"]

    discover_caps = by_id["discover_fixplesk_capabilities"]
    inv = discover_caps(
        {
            "os": {"distro": "ubuntu", "version": "24.04"},
            "plesk": {"version": "18.0.64"},
        }
    )
    assert inv.os_profile.distro == "ubuntu"
    assert inv.plesk_profile.version == "18.0.64"
    assert len(inv.inventory_sha256) == 64
    dumped = inv.model_dump(mode="json")
    cap_schema = schemas_by_id["discover_fixplesk_capabilities"]
    assert set(dumped.keys()) == set(cap_schema["required"])
    assert set(dumped["os_profile"].keys()) == set(cap_schema["properties"]["os_profile"]["required"])
    assert set(dumped["plesk_profile"].keys()) == set(cap_schema["properties"]["plesk_profile"]["required"])
    assert re.fullmatch(cap_schema["properties"]["inventory_sha256"]["pattern"], dumped["inventory_sha256"])

    validate_sql = by_id["validate_fixplesk_readonly_sql"]
    sql_out = validate_sql("SELECT 1")
    assert sql_out == "SELECT 1"
    assert isinstance(sql_out, str) and len(sql_out) >= schemas_by_id["validate_fixplesk_readonly_sql"]["minLength"]

    redact = by_id["redact_fixplesk_payload"]
    sensitive_key = "pass" + "word"
    redacted_out = redact({sensitive_key: "demo-val", "host": "example.com"})
    assert redacted_out == {
        sensitive_key: "[REDACTED]",
        "host": "example.com",
    }
    assert isinstance(redacted_out, dict)

    canonical_hash = by_id["compute_fixplesk_canonical_hash"]
    h1 = canonical_hash({"a": 1, "b": 2})
    h2 = canonical_hash({"b": 2, "a": 1})
    assert h1 == h2
    assert len(h1) == 64
    assert re.fullmatch(schemas_by_id["compute_fixplesk_canonical_hash"]["pattern"], h1)

    validate_url = by_id["validate_fixplesk_https_url"]
    url_out = validate_url("https://example.com/status")
    assert url_out == "https://example.com/status"
    assert re.match(schemas_by_id["validate_fixplesk_https_url"]["pattern"], url_out)

    match_dsl = by_id["match_fixplesk_dsl_condition"]
    assert match_dsl({"http.status": {"eq": 502}}, {"http": {"status": 502}}) is True
    assert match_dsl({"http.status": {"eq": 200}}, {"http": {"status": 502}}) is False
