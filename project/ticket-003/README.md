# Ticket 003: Assign docker workstream ownership in manifest.json

- **ID**: ticket-003
- **Owner**: antigravity
- **Status**: IN_PROGRESS
- **Workflow state**: VALIDATION
- **Created**: 2026-12-14

## Goal and scope

Assign `.dockerignore` and `docker/**` to the `infrastructure` workstream in `.governance/manifest.json` so container Dockerfiles can override pytest `addopts` cleanly where `git` and `.git` are absent.

## Acceptance criteria

- [x] AC-01: `.governance/manifest.json` maps `docker/**` and `.dockerignore` under `coordination.workstreams.infrastructure.ownedPaths`, and `./project/governance-check.sh` and `wellman check` pass.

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
| Estimated effort | 44 min |
| Planning budget | 30 min |
| Split recommended | yes |

Diagnostics: RADAR-ACCEPTANCE-MISSING, RADAR-BUDGET-EXCEEDED.
<!-- ticket-radar:end -->
