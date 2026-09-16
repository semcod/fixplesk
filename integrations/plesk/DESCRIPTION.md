# fixplesk Diagnostics

Read-only report viewer for the separate `fixplesk` Python package. Authenticated
Plesk sessions and `hasAccessToDomain` checks limit report visibility. Reports
also bind to the current domain name and owner ID to reject stale ownership.

The extension does not install Python, run root commands, manage credentials,
or expose an execution API. The operator exports reports into the module's
`var/reports` directory using `fixplesk export-plesk`. Setup and file permissions
are documented in the main package's `docs/INTEGRATIONS.md`.

This is an uncertified development release for Plesk Obsidian. PHP syntax and
isolated contract tests are not a live Plesk installation test. It has not been
published to the Plesk Marketplace. Review on staging before deployment.
