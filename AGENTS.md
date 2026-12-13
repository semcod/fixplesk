# AGENTS.md

<!-- wellmanifest:source-links:v1 -->
## Managed standard sources

- Repository: `semcod/fixplesk`
- Local adoption manifest: [.governance/manifest.json](.governance/manifest.json)
- Standards catalog: `/home/tom/github/wellmanifest/STANDARDS.md`

<!-- end wellmanifest:source-links:v1 -->

This repository follows the `wellmanifest` governance standards and `fixplesk` fail-closed safety boundaries.

1. Read `AGENTS.md` and `.governance/manifest.json`.
2. Never commit directly on `main` or a dirty primary checkout; deliver changes via dedicated branches and canonical worktrees (`.worktrees/ticket-NNN--slug`).
3. Keep `fixplesk` read-only and dry-run by default: never bypass `--allow-network`, `--execute` + SHA-256 `--approve`, `allow_apply=True`, or strict privacy redaction.
4. Store reports and analyses under `docs/` per `wellmanifest/docs`, error runbooks under `errors/` per `wellmanifest/logs`, and operational evidence/recovery outputs under gitignored `.subactor/recovery/` (never `/tmp`, `~/.local/state`, or `~/.local/share`).
5. Run `wellman check`, `ruff check .`, `compileall`, and `pytest` inside the ticket worktree before pushing a PR; never merge PRs with personal credentials (publication uses CI + `onedev/local-verify` + Validator App).
