---
{
  "schema": "wellmanifest.docs/document/v1",
  "id": "fixplesk-release-dr-checklist",
  "kind": "information",
  "version": 1,
  "title": "Release Hardening and Disaster Recovery Drill Checklist",
  "status": "final",
  "owner": "semcod/fixplesk",
  "created": "2026-12-13",
  "updated": "2026-12-13",
  "review_after": "2027-06-13",
  "source_revision": "425ac983013f60aedbcb5e6327bdd2688a243d18",
  "affected_repositories": [
    "semcod/fixplesk"
  ],
  "evidence": [
    "scripts/release_hardening.py",
    ".github/workflows/release-hardening.yml",
    "src/fixplesk/transactions.py"
  ]
}
---

# Release Hardening & Disaster Recovery Checklist (`FIX-016`)

## Release Gate
- [ ] Full `pytest` suite passes without regressions on clean Python 3.11+ runner.
- [ ] `ruff check src tests` passes with zero errors.
- [ ] `python -m build` produces reproducible wheel & sdist.
- [ ] `python scripts/release_hardening.py --out-dir .subactor/recovery/release-hardening` generates CycloneDX SBOM, source SHA-256 checksums, and executes the DR restore drill.
- [ ] `dr-drill-receipt.json` confirms pre-change and post-rollback SHA-256 parity and is retained with `0600` permissions in private storage (`.subactor/recovery/`).
