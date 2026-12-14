# Ticket 002: Exclude managed governance files from ruff check

- **ID**: ticket-002
- **Owner**: antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-14

## Goal and scope

Exclude digest-pinned managed governance files (`.governance`, `wellmanifest_governance.py`) from `[tool.ruff] extend-exclude` in `pyproject.toml` so `python -m ruff check .` passes in CI after `new-project` adoption.

## Acceptance criteria

- [x] AC-01: `ruff check .` ignores `.governance` and `wellmanifest_governance.py`, and `./project/governance-check.sh`, `wellman check`, and `pytest` pass.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 40/100 |
| Complexity | M |
| Estimated effort | 40 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
