# fixplesk — example.com

Zebrano: 2026-09-15T10:00:00+00:00
Konto: demo · Zdarzenia: 6 · Rozpoznania: 8

Brak rozpoznań nie oznacza poprawnego działania. Ten raport nie uruchomił napraw.

SHA-256 planu: `2614bf8d0bec3f516add8b9a8bc36be676faa5f9a1b2445da1b5997aecb4d7f4`

## Niepewność i braki danych

- Dane syntetyczne do demonstracji; wersje nie są rekomendacją ani odczytem aktualnego serwera.

## [critical] Wyczerpany limit pamięci PHP

Zużycie pamięci przekroczyło limit; nie wiadomo jeszcze, czy przyczyną jest konfiguracja czy kod.

- Porównaj memory\_limit, WP\_MEMORY\_LIMIT i zasoby konta. Sprawdź kosztowne operacje/wtyczki; nie podnoś limitu bez oceny pamięci całej maszyny.

## [error] HTTP 503 — usługa niedostępna

Kod 503 jest objawem, nie jednoznaczną diagnozą. Możliwe są problemy backendu, limity lub maintenance.

- Skoreluj czas żądania z Apache/nginx, FPM, WordPress i WAF. Nie zakładaj, że AH01075 zawsze oznacza ten sam błąd produktu.

## [error] Błąd krytyczny PHP / WordPress

Stack trace może wskazywać plik lub wtyczkę, ale nie dowodzi winy całego komponentu.

- Narzędzie do przeglądu: `wp_cli.plugin_list`; argumenty: {}
- Narzędzie do przeglądu: `wp_cli.theme_list`; argumenty: {}
- Sprawdź ostatnie wdrożenie, wersję PHP i stack trace. Konflikty wtyczek testuj na staging po wykonaniu kopii.

## [error] Błąd połączenia Apache → PHP-FPM

Sygnatura proxy\_fcgi wskazuje problem komunikacji z backendem. Sama nie dowodzi awarii konkretnej usługi ani błędu PPPM-14763.

- Narzędzie do przeglądu: `checks.php_fpm_active`; argumenty: {}
- Narzędzie do przeglądu: `checks.php_fpm_socket`; argumenty: {}
- Porównaj logi i konfigurację socketu. Restart współdzielonego FPM rozważ dopiero po sprawdzeniu zasięgu; nie jest uruchamiany przez tę regułę.

## [error] Apache nie może połączyć się z socketem

Sprawdź istnienie socketu, uprawnienia oraz zgodność ścieżki w konfiguracji domeny.

- Narzędzie do przeglądu: `checks.php_fpm_socket`; argumenty: {}
- Narzędzie do przeglądu: `checks.document_root`; argumenty: {}
- Nie twórz ręcznie pliku udającego socket. Sprawdź pulę FPM i właściciela katalogów.

## [error] ModSecurity: przekroczony limit odpowiedzi

WAF zgłosił przekroczenie limitu response body. To nie dowodzi, że całe WAF należy wyłączyć.

- Sprawdź SecResponseBodyLimit, rozmiar odpowiedzi i ścieżkę żądania. Przetestuj najmniejszą zmianę dla jednej domeny; pozostaw WAF aktywny.

## [warning] Włączony tryb debug WordPress

Tryb debug jest przydatny w diagnostyce, lecz może ujawniać dane, zwłaszcza z debug\_display.

- Sprawdź WP\_DEBUG\_DISPLAY i dostęp publiczny do debug.log. Ustal czas wyłączenia debug po zakończeniu diagnostyki.

## [info] Dostępne aktualizacje wtyczek

WP-CLI zgłosiło aktualizacje. Samo to nie oznacza znanej podatności.

- Zrób kopię plików i bazy, przetestuj aktualizacje na staging, potem wdrażaj partiami. Nie aktualizuję automatycznie po samej diagnozie.

## Źródła

Katalog odsyłaczy nie oznacza pobrania ani potwierdzenia treści dla tej instalacji.

- wordpress\_docs.common\_errors — Common WordPress errors: https://developer.wordpress.org/advanced-administration/wordpress/common-errors/
- kb.plesk\_503\_ah01075 — WordPress 503 / AH01075 — Plesk KB: https://support.plesk.com/hc/en-us/articles/12377590069271-WordPress-website-shows-503-Service-Temporarily-Unavailable-on-Plesk-for-CentOS-7-AH01075-Error-dispatching-request-to
- plesk\_docs.logs — Monitoring System and Mail Server Logs: https://docs.plesk.com/en-US/obsidian/administrator-guide/server-administration/monitoring-system-and-mail-server-logs.80012/
- plesk\_docs.modsecurity — Web Application Firewall (ModSecurity): https://docs.plesk.com/en-US/obsidian/administrator-guide/server-administration/web-application-firewall-modsecurity.73383/
- plesk\_docs.debugging — Debugging in WordPress explained: https://www.plesk.com/blog/various/debugging-in-wordpress-explained/
- plesk\_docs.wp\_toolkit — WP Toolkit — Plesk Obsidian: https://docs.plesk.com/en-US/obsidian/administrator-guide/website-management/wp-toolkit.73391/
