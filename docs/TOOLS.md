# Rejestr narzędzi fixplesk 0.3.0

Rejestr ma 52 wpisów: 49 zaimplementowanych adapterów oraz 3 pozycje jawnie niedostępne.

Dostępność adaptera nie oznacza wykrycia programu, wersji, licencji lub uprawnień na konkretnym serwerze. Kontrole przed wykonaniem mogą odmówić operacji. Poniższa tabela jest generowana z kodu rejestru; pełne schematy argumentów znajdują się w `TOOLS.json` i poleceniu `fixplesk tools list`.

Każda operacja domyślnie podlega dry-run fixplesk. Rzeczywiste wykonanie wymaga zatwierdzenia dokładnego planu; zmiany dodatkowo `allow_mutations`, odpowiedniego zakresu i zależnie od operacji manifestu kopii. `backup-manifest`/`backup-ref` sprawdza zakres, wiek, rozmiar i hash bajtów lokalnego artefaktu, nie tworzy kopii ani nie wykonuje restore. Kompensacje czterech flag opisano w `RECOVERY.md`. Polecenia WP mogą uruchamiać kod instalacji także przy odczycie.

| Nazwa | Zmienia stan | Admin | Cały serwer | Backup | Status | Opis |
|---|---|---|---|---|---|---|
| `checks.document_root` | nie | nie | nie | nie | adapter | Czy skonfigurowany document_root istnieje |
| `checks.http_status` | nie | nie | nie | nie | adapter | Sonda HEAD na jawnym probe_url |
| `checks.php_fpm_active` | nie | tak | nie | nie | adapter | Czy jednostka PHP-FPM jest aktywna |
| `checks.php_fpm_socket` | nie | nie | nie | nie | adapter | Czy skonfigurowana ścieżka jest socketem |
| `plesk.extension_list` | nie | tak | nie | nie | adapter | Lista rozszerzeń Plesk |
| `plesk.modsecurity_mode` | tak | tak | nie | tak | adapter | Jawna zmiana trybu WAF; off/detection-only osłabia ochronę |
| `plesk.modsecurity_status` | nie | tak | nie | nie | adapter | Odczyt trybu WAF domeny |
| `plesk.modsecurity_switch_rule` | tak | tak | nie | tak | ręczne / unavailable | Wyłączenie WAF po ID: procedura ręczna w panelu. Nie potwierdzono uniwersalnego publicznego CLI; nie zmieniam plików vhost. Wyłączenie WAF po ID: procedura ręczna w panelu. Nie potwierdzono uniwersalnego publicznego CLI; nie zmieniam plików vhost. |
| `plesk.php_handler_list` | nie | tak | nie | nie | adapter | Zainstalowane handlery PHP |
| `plesk.php_settings` | nie | tak | nie | nie | adapter | Odczyt konfiguracji PHP domeny |
| `plesk.php_switch` | tak | tak | nie | tak | adapter | Zmiana handlera z zatwierdzonej listy |
| `plesk.repair_web` | tak | tak | nie | tak | adapter | Plesk repair web dla jednej domeny |
| `plesk.restart_apache` | tak | tak | tak | nie | adapter | Restart współdzielonej usługi apache |
| `plesk.restart_nginx` | tak | tak | tak | nie | adapter | Restart współdzielonej usługi nginx |
| `plesk.restart_php_fpm` | tak | tak | tak | nie | adapter | Restart skonfigurowanej jednostki PHP-FPM (może dotyczyć wielu witryn) |
| `plesk.web_settings` | nie | tak | nie | nie | adapter | Odczyt konfiguracji web domeny |
| `wp_cli.cache_flush` | tak | nie | nie | nie | adapter | Wyczyszczenie cache obiektowego WP |
| `wp_cli.cli_info` | nie | nie | nie | nie | adapter | Środowisko WP-CLI |
| `wp_cli.core_check_update` | nie | nie | nie | nie | adapter | Dostępne aktualizacje core |
| `wp_cli.core_is_installed` | nie | nie | nie | nie | adapter | Czy baza WordPress jest zainstalowana |
| `wp_cli.core_reinstall` | tak | nie | nie | tak | adapter | Ponowne pobranie jawnie wskazanej wersji core bez wp-content |
| `wp_cli.core_update` | tak | nie | nie | tak | adapter | Aktualizacja core |
| `wp_cli.core_verify_checksums` | nie | nie | nie | nie | adapter | Weryfikacja sum core |
| `wp_cli.core_version` | nie | nie | nie | nie | adapter | Wersja WordPress |
| `wp_cli.cron_list` | nie | nie | nie | nie | adapter | Zdarzenia WP-Cron |
| `wp_cli.db_check` | nie | nie | nie | nie | adapter | Sprawdzenie tabel bazy (bez naprawy) |
| `wp_cli.db_repair` | tak | nie | nie | tak | adapter | Naprawa tabel bazy; nie jest gwarantowana dla każdego silnika tabel |
| `wp_cli.maintenance_activate` | tak | nie | nie | nie | adapter | Włączenie maintenance |
| `wp_cli.maintenance_deactivate` | tak | nie | nie | nie | adapter | Wyłączenie maintenance |
| `wp_cli.maintenance_is_active` | nie | nie | nie | nie | adapter | Kod 0: maintenance aktywny; kod 1 wymaga wykluczenia błędu bootstrap |
| `wp_cli.maintenance_status` | nie | nie | nie | nie | adapter | Stan trybu maintenance |
| `wp_cli.plugin_activate` | tak | nie | nie | tak | adapter | activate: wskazana wtyczka |
| `wp_cli.plugin_autoupdates_enable` | tak | nie | nie | tak | adapter | Autoaktualizacje wszystkich wtyczek |
| `wp_cli.plugin_deactivate` | tak | nie | nie | tak | adapter | deactivate: wskazana wtyczka |
| `wp_cli.plugin_info` | nie | nie | nie | nie | adapter | Odczyt stanu i wersji wskazanej wtyczki |
| `wp_cli.plugin_list` | nie | nie | nie | nie | adapter | Lista wtyczek |
| `wp_cli.plugin_update` | tak | nie | nie | tak | adapter | update: wskazana wtyczka |
| `wp_cli.plugin_update_all` | tak | nie | nie | tak | adapter | Aktualizacja wszystkich wtyczek |
| `wp_cli.plugin_verify_checksums` | nie | nie | nie | nie | adapter | Weryfikacja sum wtyczek z repozytorium |
| `wp_cli.rewrite_flush` | tak | nie | nie | tak | adapter | Miękkie odświeżenie reguł permalinków (bez --hard) |
| `wp_cli.search_replace` | tak | nie | nie | tak | adapter | Search-replace; domyślnie natywne --dry-run, bez GUID |
| `wp_cli.site_url` | nie | nie | nie | nie | adapter | Adres witryny |
| `wp_cli.theme_activate` | tak | nie | nie | tak | adapter | Włączenie wybranego motywu |
| `wp_cli.theme_autoupdates_enable` | tak | nie | nie | tak | adapter | Autoaktualizacje wszystkich motywów |
| `wp_cli.theme_list` | nie | nie | nie | nie | adapter | Lista motywów |
| `wp_cli.theme_update_all` | tak | nie | nie | tak | adapter | Aktualizacja wszystkich motywów |
| `wp_toolkit.clear_cache` | tak | tak | nie | nie | adapter | Cache wybranej instalacji przez WP Toolkit |
| `wp_toolkit.clone` | tak | tak | nie | tak | adapter | Klon do zatwierdzonej domeny staging, bez nadpisywania |
| `wp_toolkit.info` | nie | tak | nie | nie | adapter | Metadane instancji WP Toolkit |
| `wp_toolkit.install` | tak | tak | nie | tak | adapter | Instalacja WordPress w katalogu domyślnym domeny |
| `wp_toolkit.repair_instance` | tak | tak | nie | tak | ręczne / unavailable | Brak potwierdzonego uniwersalnego --repair WP Toolkit. Użyj checksums/db check i procedury KB; nie edytuję SQLite Toolkitu. Brak potwierdzonego uniwersalnego --repair WP Toolkit. Użyj checksums/db check i procedury KB; nie edytuję SQLite Toolkitu. |
| `wp_toolkit.security_scan` | tak | tak | nie | tak | ręczne / unavailable | Security hardening/scan i Smart Updates zależą od wersji/licencji WP Toolkit; użyj panelu i testów staging. Security hardening/scan i Smart Updates zależą od wersji/licencji WP Toolkit; użyj panelu i testów staging. |

## Ograniczenia

Nie ma narzędzia `shell`, `eval`, dowolnego SQL, instalacji nieznanego rozszerzenia, kasowania kont ani automatycznej edycji bazy WP Toolkit. `repair_instance`, natywny security scan i przełączanie pojedynczej reguły WAF nie są pozornymi implementacjami: adapter jawnie odmawia, a raport odsyła do procedury ręcznej.

`search_replace` ma własny argument `dry_run=true`; wyłączenie dry-run fixplesk nie wyłącza go automatycznie. Aktualizacje, klonowanie i reinstalacja wymagają niezależnego sprawdzenia wpływu na instalację. Dla `cache_flush` wymagane jest potwierdzenie izolacji cache, dla multisite osobna zgoda na zakres sieci. Nie wykonano testów tych operacji na produkcyjnym Plesk/WordPress.
