"""Release hardening: artifact checksums, CycloneDX SBOM, and disaster recovery drill (FIX-016)."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
import tempfile
import tomllib
from pathlib import Path
from typing import Any

from fixplesk.security import atomic_write, private_dir
from fixplesk.transactions import ConfigTransaction


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(65_536):
            h.update(chunk)
    return h.hexdigest()


def build_sbom(repo_root: Path) -> dict[str, Any]:
    pyproject = tomllib.loads((repo_root / "pyproject.toml").read_text(encoding="utf-8"))
    proj = pyproject.get("project", {})
    deps = list(proj.get("dependencies") or [])
    lock_file = repo_root / "uv.lock"
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": proj.get("name", "fixplesk"),
                "version": proj.get("version", "0.7.0"),
            },
            "properties": [
                {"name": "uv.lock.sha256", "value": sha256_file(lock_file) if lock_file.is_file() else ""},
            ],
        },
        "components": [{"type": "library", "name": d, "version": "constrained"} for d in deps],
    }


def run_disaster_recovery_drill(out_dir: Path) -> dict[str, Any]:
    """Execute a hermetic DR restore drill: backup -> partial fault -> verified SHA-256 rollback."""
    private_dir(out_dir)
    sandbox = Path(tempfile.mkdtemp(prefix="fixplesk-dr-"))
    try:
        cfg_a = sandbox / "vhost.conf"
        cfg_b = sandbox / "php.ini"
        orig_a = "server { root /var/www/vhosts/example.com/httpdocs; }\n"
        orig_b = "expose_php = Off\n"
        cfg_a.write_text(orig_a, encoding="utf-8")
        cfg_b.write_text(orig_b, encoding="utf-8")
        pre_a = sha256_file(cfg_a)
        pre_b = sha256_file(cfg_b)

        tx = ConfigTransaction(sandbox / "backups", transaction_id="dr-drill-001")

        def mutate_a() -> None:
            cfg_a.write_text("server { root /broken; }\n", encoding="utf-8")

        def failing_step() -> None:
            cfg_b.write_text("expose_php = On\n", encoding="utf-8")
            raise RuntimeError("Simulated post-write validation failure")

        receipt = tx.apply_steps([
            ("mutate_vhost", cfg_a, mutate_a),
            ("mutate_php_fail", cfg_b, failing_step),
        ])
        post_a = sha256_file(cfg_a)
        post_b = sha256_file(cfg_b)
        passed = (
            receipt.status == "rolled_back"
            and post_a == pre_a
            and post_b == pre_b
            and all(receipt.verification.values())
        )
        drill_record = {
            "schema": "fixplesk.dr-drill/v1",
            "passed": passed,
            "pre_sha256": {"vhost": pre_a, "php": pre_b},
            "post_sha256": {"vhost": post_a, "php": post_b},
            "receipt": receipt.model_dump(mode="json"),
        }
        receipt_path = out_dir / "dr-drill-receipt.json"
        atomic_write(receipt_path, json.dumps(drill_record, indent=2, ensure_ascii=False) + "\n", mode=0o600)
        return drill_record
    finally:
        shutil.rmtree(sandbox, ignore_errors=True)


def generate_release_bundle(repo_root: Path, out_dir: Path) -> dict[str, Any]:
    private_dir(out_dir)
    sbom = build_sbom(repo_root)
    sbom_path = out_dir / "fixplesk-sbom.cdx.json"
    atomic_write(sbom_path, json.dumps(sbom, indent=2, ensure_ascii=False) + "\n", mode=0o600)

    src_checksums = [
        {"path": p.relative_to(repo_root).as_posix(), "sha256": sha256_file(p)}
        for p in sorted((repo_root / "src" / "fixplesk").rglob("*.py"))
    ]
    drill = run_disaster_recovery_drill(out_dir)
    manifest = {
        "schema": "fixplesk.release-hardening/v1",
        "package": sbom["metadata"]["component"]["name"],
        "version": sbom["metadata"]["component"]["version"],
        "sbom_sha256": sha256_file(sbom_path),
        "source_files_count": len(src_checksums),
        "dr_drill_passed": drill["passed"],
        "source_checksums": src_checksums,
    }
    atomic_write(out_dir / "release-manifest.json", json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", mode=0o600)
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="fixplesk release hardening & DR drill")
    parser.add_argument("--repo-root", default=str(Path(__file__).resolve().parent.parent))
    parser.add_argument("--out-dir", default=".subactor/recovery/release-hardening")
    parser.add_argument("--drill-only", action="store_true")
    args = parser.parse_args(argv)
    out_dir = Path(args.out_dir)
    if args.drill_only:
        res = run_disaster_recovery_drill(out_dir)
        print(json.dumps({"dr_drill_passed": res["passed"]}))
        return 0 if res["passed"] else 1
    manifest = generate_release_bundle(Path(args.repo_root), out_dir)
    print(json.dumps({"version": manifest["version"], "dr_drill_passed": manifest["dr_drill_passed"]}))
    return 0 if manifest["dr_drill_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
