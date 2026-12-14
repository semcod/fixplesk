# Ticket 004: Disable git governance plugin in git-less Docker test containers

- **ID**: ticket-004
- **Owner**: antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-14

## Goal and scope

Pass `-o addopts=-ra` in `docker/Dockerfile.offline` and `docker/Dockerfile.tests` so container-isolated pytest runs (where `.dockerignore` excludes `.git` and `git` is absent) do not invoke `wellmanifest_governance`, while `pyproject.toml` retains `-p wellmanifest_governance`.

## Acceptance criteria

- [x] AC-01: `docker/Dockerfile.offline` and `docker/Dockerfile.tests` override `addopts`, and `./project/governance-check.sh`, `wellman check`, `ruff check .`, and `pytest` pass.

## Tracking boundary

This directory contains the minimal reviewed intent. Optional participant prose
and raw command logs are not required delivery output.

<!-- ticket-radar:start -->
## Ticket Radar

Initial planned-scope estimate; advisory only, not execution or merge approval.

| Measure | Initial assessment |
| --- | --- |
| Impact score | 48/100 |
| Complexity | M |
| Estimated effort | 47 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
