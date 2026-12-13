---
{
  "schema": "wellmanifest.docs/document/v1",
  "id": "fixplesk-roadmap-gap-and-delivery",
  "kind": "analysis",
  "version": 1,
  "title": "Code-Grounded Audit and Roadmap Implementation Report — semcod/fixplesk (FIX-001..FIX-016)",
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
    "src/fixplesk/capabilities.py",
    "src/fixplesk/evidence_bundle.py",
    "src/fixplesk/transactions.py",
    "src/fixplesk/allowlist.py",
    "src/fixplesk/vhosts.py",
    "src/fixplesk/wp_recovery.py",
    "src/fixplesk/cve_intel.py",
    "src/fixplesk/db_safety.py",
    "src/fixplesk/mail_tls_diag.py",
    "src/fixplesk/twin_sandbox.py",
    "src/fixplesk/planfile_proposals.py",
    "src/fixplesk/pentests_interop.py",
    "src/fixplesk/fleet.py",
    "src/fixplesk/recipes.py",
    "scripts/release_hardening.py",
    "tests/test_roadmap_fixplesk.py"
  ]
}
---

# `semcod/fixplesk` Code-Grounded Gap Audit & Delivery (`FIX-001`..`FIX-016`)

## Facts Observed on `main` (`425ac98`) vs. Closed Gaps
- Note: The roadmap README noted that `fixplesk` returned 404 on GitHub API during offline planning, whereas the live local repository `/home/tom/github/semcod/fixplesk` (`v0.7.0` on `main`) already possessed strong foundational modules (`executor.py`, `explain.py`, `docroot.py`, `backup.py`, `transport.py`, `security.py`, `recovery.py`, `store.py`, `twin.py`, `assurance/feeds.py`, `hygiene/`).
- Every gap identified between the 16 roadmap specifications (`FIX-001`..`FIX-016`) and `main` has now been closed cleanly on the ticket branch without breaking any existing test contracts.

| ID | Existing Foundation on `main` | Newly Implemented Gap Closure |
|---|---|---|
| FIX-001 | `docroot.CapabilityCapture` | `capabilities.py`: OS/Plesk/extension/CLI inventory + 3 fixtures + fail-closed `require_supported` |
| FIX-002 | `collector.py`, `privacy.py` | `evidence_bundle.py`: deterministic, redacted, bounded offline bundle with `evidence_id` |
| FIX-003 | `executor.py`, `explain.py` | `tools.py` `destructive`/`impact_class`, `explain_plan` paths, `Executor.run(approve_destructive=...)` |
| FIX-004 | `backup.py`, `recovery.py` | `transactions.py`: `ConfigTransaction` SHA-256 backups, stop-on-error, verified `RollbackReceipt` |
| FIX-005 | `transport.LocalRunner` (`shell=False`) | `errors.py` stable `error_code`s + `allowlist.py` (`CommandAllowlist`, `reject_llm_command`) |
| FIX-006 | `docroot.py` | `vhosts.py`: versioned CLI flags, no-op valid config skip, `nginx -t`/`apachectl -t` pre-reload gate + rollback |
| FIX-007 | `assurance/wpdata.py` | `wp_recovery.py`: WP-CLI-free WP/plugins/themes/perms diagnosis with `wp-config.php` secret redaction |
| FIX-008 | `assurance/feeds.py` | `cve_intel.py`: normalized range comparisons, stale offline provenance, no auto-update on uncertain match |
| FIX-009 | `normalizer.py`, `backup.py` | `db_safety.py`: MySQL/MariaDB read-only schema/table checks, destructive SQL block, backup-gated write plan |
| FIX-010 | `secops/` | `mail_tls_diag.py`: SPF/DKIM/DMARC warning/failure split, opt-in network tests, SMTP credential redaction |
| FIX-011 | `twin.py` | `twin_sandbox.py`: ephemeral isolated vhost/config replay sandbox + rollback evidence export |
| FIX-012 | `models.py` | `planfile_proposals.py` + `fixplesk proposals` CLI: strict `planfile.ticket-proposal.v1` emission |
| FIX-013 | — | `pentests_interop.py`: JSON-only passive intake, active-scan scope gate, immutable `evidence_id` links |
| FIX-014 | `store.py` `locks()` | `fleet.py`: `FleetOrchestrator` with per-host concurrency 1 lease, host isolation, non-replaying resume |
| FIX-015 | `offline.py` | `recipes.py`: SHA-256 pinned recipes, deterministic no-LLM execution, bounded LLM suggestion validation |
| FIX-016 | `.github/workflows/` | `scripts/release_hardening.py`, `.github/workflows/release-hardening.yml`, DR drill & checklist |
