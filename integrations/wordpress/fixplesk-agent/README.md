# fixplesk Agent 0.3.0

Read-only diagnostic REST endpoint for `fixplesk`: `/wp-json/fixplesk/v1/snapshot`.
Install as a normal WordPress plugin. Requires HTTPS, native authenticated
WordPress user with `manage_options`, and `manage_network_options` on multisite.
Use a dedicated application password, never put credentials in the plugin files.
No SQL, filesystem, PHP execution or mutation endpoint is exposed.

Response metadata includes versions, installed plugins/themes, cached update
status, debug flags and multisite. No database passwords, salts or logs. Plugin
inventory is capped at 500 and theme inventory at 200; `inventory_truncated`
indicates the limit. `db_version` is the WordPress schema revision.

The endpoint depends on working WordPress/REST and correct TLS detection behind
trusted proxies. PHP lint and isolated permission tests do not establish live
WordPress compatibility. Test on staging and revoke the application password
when the integration is removed. See the main package's `docs/INTEGRATIONS.md`.

Licensed GPL-2.0-or-later, without warranty. See LICENSE.
