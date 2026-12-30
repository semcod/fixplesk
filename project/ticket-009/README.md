# Ticket 009: Add closed outputSchema contracts to src/dockuri.json and conformance tests

- **ID**: ticket-009
- **Owner**: unresolved:human
- **Status**: IN_PROGRESS
- **Workflow state**: EDIT
- **Created**: 2026-12-30

## Goal and scope

Add closed `outputSchema` contracts for all six existing operations in `src/dockuri.json` (`discover_fixplesk_capabilities`, `validate_fixplesk_readonly_sql`, `redact_fixplesk_payload`, `compute_fixplesk_canonical_hash`, `validate_fixplesk_https_url`, `match_fixplesk_dsl_condition`) and matching conformance assertions in `tests/test_dockuri_manifest.py` (`application` workstream), without modifying `src/fixplesk/*` runtime code or the primary checkout's pre-existing `test-results/*` state.

## Acceptance criteria

- [x] AC-01: All six operations declare closed `outputSchema` contracts matching live return values of `src/fixplesk/{capabilities,db_safety,security,dsl}.py`.
- [x] AC-02: CoTutorial `repo-registry --include-dockuri-v1 --partitioned` reports `6/6` closed (`nonClosedOperationCount: 0`).
- [x] AC-03: `tests/test_dockuri_manifest.py`, `./project/governance-check.sh`, and `wellman check` pass with `0` errors and `0` skips.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 52/100 |
| Complexity | M |
| Estimated effort | 51 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
