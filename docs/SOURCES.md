# Źródła wiedzy i weryfikacja integracji

Katalog zawiera 35 źródeł; 32 pierwotne/oficjalne i 3 społecznościowe. Źródła pochodzą z dostarczonych materiałów oraz dokumentacji pierwotnej sprawdzonej podczas tworzenia adapterów.

`checked_2026-09-15` oznacza konsultację dokumentacji przy implementacji, nie test na rzeczywistym serwerze ani gwarancję aktualności całej strony. `provided_reference_not_live_checked` oznacza zachowany odsyłacz z materiałów, bez deklaracji sprawdzenia treści online. Sam katalog nie zawiera pobranego korpusu stron. Pobieranie odbywa się jawnie przez `sources fetch` lub `--fetch-sources`; raport odróżnia referencje od rzeczywiście pobranego tekstu.

Pobieranie ograniczono do publicznego HTTPS, ustalonego adresu IP dla pojedynczego żądania, bez przekierowań, sekretów i proxy środowiskowego. Obowiązują limity rozmiaru i cache 7 dni. Strona wymagająca przekierowania, JavaScript lub logowania może być niedostępna. Pobranie nie jest zgodą na kopiowanie pełnego artykułu; kontekst LLM jest ograniczany. Źródła społecznościowe wymagają `--include-secondary`.

Materiały oryginalne zachowano w `specification/`. Nie obiecujemy kompletnej bazy problemów z ostatnich dziesięciu lat. Starszy artykuł KB lub kod AH01075 nie jest samodzielnym dowodem aktualnej przyczyny awarii.

## `plesk_docs.wp_toolkit`

WP Toolkit — Plesk Obsidian

Adres: https://docs.plesk.com/en-US/obsidian/administrator-guide/website-management/wp-toolkit.73391/

Rodzaj: pierwotne/oficjalne. Weryfikacja: `checked_2026-09-15`. Tagi: wordpress, toolkit, staging, checksums.

## `plesk_docs.modsecurity`

Web Application Firewall (ModSecurity)

Adres: https://docs.plesk.com/en-US/obsidian/administrator-guide/server-administration/web-application-firewall-modsecurity.73383/

Rodzaj: pierwotne/oficjalne. Weryfikacja: `provided_reference_not_live_checked`. Tagi: waf, security, 403, response.

## `plesk_docs.logs`

Monitoring System and Mail Server Logs

Adres: https://docs.plesk.com/en-US/obsidian/administrator-guide/server-administration/monitoring-system-and-mail-server-logs.80012/

Rodzaj: pierwotne/oficjalne. Weryfikacja: `provided_reference_not_live_checked`. Tagi: logs, fpm, apache, nginx.

## `plesk_docs.extensions`

Plesk Extensions Basics

Adres: https://docs.plesk.com/en-US/obsidian/extensions-guide/plesk-extensions-basics.76054/

Rodzaj: pierwotne/oficjalne. Weryfikacja: `checked_2026-09-15`. Tagi: extensions, sdk.

## `plesk_docs.rest`

Plesk REST API

Adres: https://docs.plesk.com/en-US/obsidian/api-rpc/about-rest-api.79359/

Rodzaj: pierwotne/oficjalne. Weryfikacja: `checked_2026-09-15`. Tagi: api, rest, admin.

## `plesk_docs.xml`

Plesk XML API

Adres: https://docs.plesk.com/en-US/obsidian/api-rpc/about-xml-api.28709/

Rodzaj: pierwotne/oficjalne. Weryfikacja: `checked_2026-09-15`. Tagi: api, xml, customer.

## `plesk_docs.toolkit_cli`

WP Toolkit CLI

Adres: https://docs.plesk.com/en-US/obsidian/cli-linux/78685/

Rodzaj: pierwotne/oficjalne. Weryfikacja: `checked_2026-09-15`. Tagi: cli, toolkit, clone.

## `plesk_docs.subscription_cli`

Subscription CLI

Adres: https://docs.plesk.com/en-US/obsidian/cli-linux/using-command-line-utilities/subscription-subscriptions.37768/

Rodzaj: pierwotne/oficjalne. Weryfikacja: `checked_2026-09-15`. Tagi: cli, php, waf.

## `kb.plesk_503_ah01075`

WordPress 503 / AH01075 — Plesk KB

Adres: https://support.plesk.com/hc/en-us/articles/12377590069271-WordPress-website-shows-503-Service-Temporarily-Unavailable-on-Plesk-for-CentOS-7-AH01075-Error-dispatching-request-to

Rodzaj: pierwotne/oficjalne. Weryfikacja: `provided_reference_not_live_checked`. Tagi: 503, AH01075, php-fpm.

## `kb.toolkit_broken`

WP Toolkit — broken instances

Adres: https://support.plesk.com/hc/en-us/articles/12377061031063-WordPress-instances-marked-as-broken-in-Plesk-WP-Toolkit-has-found-WordPress-files-at-the-following-path

Rodzaj: pierwotne/oficjalne. Weryfikacja: `provided_reference_not_live_checked`. Tagi: broken, toolkit.

## `kb.waf_cli`

ModSecurity via Plesk CLI

Adres: https://support.plesk.com/hc/en-us/articles/12377452876439-How-to-manage-Web-Application-Firewall-ModSecurity-on-Plesk-server-via-CLI

Rodzaj: pierwotne/oficjalne. Weryfikacja: `checked_2026-09-15`. Tagi: waf, cli.

## `wordpress_docs.common_errors`

Common WordPress errors

Adres: https://developer.wordpress.org/advanced-administration/wordpress/common-errors/

Rodzaj: pierwotne/oficjalne. Weryfikacja: `provided_reference_not_live_checked`. Tagi: wordpress, fatal, memory, database, white screen.

## `wordpress_docs.troubleshooting`

WordPress FAQ Troubleshooting

Adres: https://wordpress.org/documentation/article/faq-troubleshooting/

Rodzaj: pierwotne/oficjalne. Weryfikacja: `provided_reference_not_live_checked`. Tagi: 404, database, permissions, permalinks.

## `wordpress_docs.rest_auth`

WordPress REST authentication

Adres: https://developer.wordpress.org/rest-api/using-the-rest-api/authentication/

Rodzaj: pierwotne/oficjalne. Weryfikacja: `checked_2026-09-15`. Tagi: rest, agent, authentication.

## `wp_cli.commands`

WP-CLI commands

Adres: https://developer.wordpress.org/cli/commands/

Rodzaj: pierwotne/oficjalne. Weryfikacja: `provided_reference_not_live_checked`. Tagi: wordpress, cli, cron, update.

## `wp_cli.search_replace`

wp search-replace

Adres: https://developer.wordpress.org/cli/commands/search-replace/

Rodzaj: pierwotne/oficjalne. Weryfikacja: `checked_2026-09-15`. Tagi: search-replace, dry-run, database.

## `wp_cli.db_check`

wp db check

Adres: https://developer.wordpress.org/cli/commands/db/check/

Rodzaj: pierwotne/oficjalne. Weryfikacja: `provided_reference_not_live_checked`. Tagi: database, check.

## `wp_cli.maintenance`

wp maintenance-mode

Adres: https://developer.wordpress.org/cli/commands/maintenance-mode/

Rodzaj: pierwotne/oficjalne. Weryfikacja: `provided_reference_not_live_checked`. Tagi: maintenance.

## `plesk_docs.debugging`

Debugging in WordPress explained

Adres: https://www.plesk.com/blog/various/debugging-in-wordpress-explained/

Rodzaj: pierwotne/oficjalne. Weryfikacja: `provided_reference_not_live_checked`. Tagi: debug, wordpress.

## `plesk_docs.log_browser`

Plesk Log Browser Tips and Tricks

Adres: https://www.plesk.com/blog/product-technology/plesk-log-browser-tips-and-tricks/

Rodzaj: pierwotne/oficjalne. Weryfikacja: `provided_reference_not_live_checked`. Tagi: logs, journal.

## `llm.litellm_openrouter`

LiteLLM OpenRouter provider

Adres: https://docs.litellm.ai/docs/providers/openrouter

Rodzaj: pierwotne/oficjalne. Weryfikacja: `checked_2026-09-15`. Tagi: llm, openrouter.

## `llm.openrouter`

OpenRouter API Reference

Adres: https://openrouter.ai/docs/api_reference/overview

Rodzaj: pierwotne/oficjalne. Weryfikacja: `checked_2026-09-15`. Tagi: llm, openrouter, json.

## `community.wpbeginner`

Common WordPress errors — WPBeginner

Adres: https://www.wpbeginner.com/common-wordpress-errors-and-how-to-fix-them/

Rodzaj: społecznościowe. Weryfikacja: `provided_reference_not_live_checked`. Tagi: wordpress, errors.

## `community.white_screen`

White screen troubleshooting — SwiftlyWP

Adres: https://swiftlywp.com/wordpress-white-screen-of-death-fix/

Rodzaj: społecznościowe. Weryfikacja: `provided_reference_not_live_checked`. Tagi: white screen.

## `community.wplift`

WP Toolkit overview — WPLift

Adres: https://wplift.com/plesk-wordpress-toolkit/

Rodzaj: społecznościowe. Weryfikacja: `provided_reference_not_live_checked`. Tagi: toolkit, staging.

## `plesk_docs.site_cli`

Site CLI: -www-root

Adres: https://docs.plesk.com/en-US/obsidian/cli-linux/using-command-line-utilities/site-sites.67067/

Rodzaj: pierwotne/oficjalne. Weryfikacja: `checked_2026-09-15`. Tagi: offline, runbooks.

## `plesk_docs.subdomain_cli`

Subdomain CLI: parent i root

Adres: https://docs.plesk.com/en-US/obsidian/cli-linux/using-command-line-utilities/subdomain-subdomains.38941/

Rodzaj: pierwotne/oficjalne. Weryfikacja: `checked_2026-09-15`. Tagi: offline, runbooks.

## `plesk_docs.repair_web`

Regeneracja konfiguracji per-domain

Adres: https://docs.plesk.com/en-US/obsidian/administrator-guide/plesk-administration/plesk-repair-utility/plesk-repair-utility-web.74654/

Rodzaj: pierwotne/oficjalne. Weryfikacja: `checked_2026-09-15`. Tagi: offline, runbooks.

## `plesk_docs.repair_fs`

Diagnostyka praw i systemu plików

Adres: https://docs.plesk.com/en-US/obsidian/administrator-guide/plesk-administration/plesk-repair-utility/plesk-repair-utility-file-system.75675/

Rodzaj: pierwotne/oficjalne. Weryfikacja: `checked_2026-09-15`. Tagi: offline, runbooks.

## `wordpress_docs.hardening`

Hardening i wp-config nad root

Adres: https://developer.wordpress.org/advanced-administration/security/hardening/

Rodzaj: pierwotne/oficjalne. Weryfikacja: `checked_2026-09-15`. Tagi: offline, runbooks.

## `wordpress_docs.wp_config`

Konfiguracja home/siteurl i cron

Adres: https://developer.wordpress.org/advanced-administration/wordpress/wp-config/

Rodzaj: pierwotne/oficjalne. Weryfikacja: `checked_2026-09-15`. Tagi: offline, runbooks.

## `wordpress_docs.own_directory`

WordPress core w osobnym katalogu

Adres: https://developer.wordpress.org/advanced-administration/server/wordpress-in-directory/

Rodzaj: pierwotne/oficjalne. Weryfikacja: `checked_2026-09-15`. Tagi: offline, runbooks.

## `wp_cli.core_checksums`

WP-CLI checksum i pobieranie manifestu

Adres: https://developer.wordpress.org/cli/commands/core/verify-checksums/

Rodzaj: pierwotne/oficjalne. Weryfikacja: `checked_2026-09-15`. Tagi: offline, runbooks.

## `wp_cli.rewrite_flush`

WP-CLI rewrite flush

Adres: https://developer.wordpress.org/cli/commands/rewrite/flush/

Rodzaj: pierwotne/oficjalne. Weryfikacja: `checked_2026-09-15`. Tagi: offline, runbooks.

## `php_docs.fpm`

PHP-FPM: procesy, listen, slowlog

Adres: https://www.php.net/manual/en/install.fpm.configuration.php

Rodzaj: pierwotne/oficjalne. Weryfikacja: `checked_2026-09-15`. Tagi: offline, runbooks.

## Doprecyzowania techniczne

Wykorzystano oficjalny endpoint OpenRouter `https://openrouter.ai/api/v1`; przykładowe `.dev` i fikcyjne nazwy modeli z materiałów nie są używane. LiteLLM otrzymuje pełne identyfikatory `openrouter/<dostawca>/<model>` z konfiguracji. Plesk REST jest interfejsem administratora, a nie sposobem udostępniania globalnego klucza użytkownikom. Publiczne komendy WP Toolkit są odróżnione od funkcji dostępnych wyłącznie w panelu lub zależnych od licencji.

API rozszerzenia Plesk: https://plesk.github.io/pm-api-stubs/docs/classes/pm-Session.html ; https://plesk.github.io/pm-api-stubs/docs/classes/pm-Client.html ; https://plesk.github.io/pm-api-stubs/docs/classes/pm-Domain.html ; https://plesk.github.io/pm-api-stubs/docs/classes/pm-Context.html . Punkt wejścia: https://github.com/plesk/plesk-ext-sdk/blob/master/docs/01-getting-started.md .
