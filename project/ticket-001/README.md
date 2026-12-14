# Ticket 001: Adopt native governance baseline and manifest.lock.json (STARTER-009)

- **ID**: ticket-001
- **Owner**: antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-14

## Goal and scope

Adopt `wellmanifest/new-project` (`0.20.176`, `fbb3607dee7f8048f9b960e6d38a3d64dfb49949`) native governance baseline and `.governance/manifest.lock.json`, restore trackability for `.subactor/.gitignore` and `.subactor/manifest.json` while keeping `.subactor/` runtime state ignored, reconcile legacy worktrees (`ticket-006`, `ticket-007`, `feat-storage-hygiene-urtlog`), and declare `[tool.wellmanifest]` + `-p wellmanifest_governance` in `pyproject.toml` (`STARTER-009` / `#15`).

## Acceptance criteria

- [x] AC-01: `.governance/manifest.lock.json` and `wellmanifest/new-project` `0.20.176` baseline are generated, legacy worktrees are reconciled, and `./project/governance-check.sh`, `wellman check`, `ruff`, `compileall`, and `pytest` pass.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 72/100 |
| Complexity | L |
| Estimated effort | 220 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
