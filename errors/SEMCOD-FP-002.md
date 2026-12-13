# `SEMCOD-FP-002`: Authorization, Tenant Scope, or Apply Gate Refusal

## Cause
`AuthorizationError` or `UriBusAuthError` blocked execution because the caller role lacked permission, tenant/subscription scope mismatched inventory, `--execute` lacked matching SHA-256 plan approval, or destructive guards prevented live mutation.

## Fix
Verify caller role (`reader`, `ops`, `security`) and tenant inventory binding, inspect the plan with `fixplesk explain`, and obtain explicit owner approval before invoking mutating actions.
