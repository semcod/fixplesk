"""Rebuild bundled rule/source data from readable definitions (development only)."""
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1] / 'src/fixplesk/data'
RULES = []

def suggest(text, *docs):
    return {'suggest': {'text': text, 'docs': list(docs)}}

def tool(name, **args):
    return {'call_tool': name, **({'args': args} if args else {})}

def rule(id, title, when, severity, description, steps, docs):
    RULES.append(dict(id=id, title=title, when=when, severity=severity,
                      description=description, then={'steps': steps}, docs_refs=docs))

rule('php_fpm_proxy', 'Błąd połączenia Apache → PHP-FPM',
     {'error.pattern': {'in': ['AH01075', 'AH01079']}, 'config.php_handler': 'fpm'}, 'error',
     'Sygnatura proxy_fcgi wskazuje problem komunikacji z backendem. Sama nie dowodzi awarii konkretnej usługi ani błędu PPPM-14763.',
     [tool('checks.php_fpm_active'), tool('checks.php_fpm_socket'),
      suggest('Porównaj logi i konfigurację socketu. Restart współdzielonego FPM rozważ dopiero po sprawdzeniu zasięgu; nie jest uruchamiany przez tę regułę.', 'kb.plesk_503_ah01075')],
     ['kb.plesk_503_ah01075', 'plesk_docs.logs'])
rule('php_fpm_socket', 'Apache nie może połączyć się z socketem', {'error.pattern': 'AH02454'}, 'error',
     'Sprawdź istnienie socketu, uprawnienia oraz zgodność ścieżki w konfiguracji domeny.',
     [tool('checks.php_fpm_socket'), tool('checks.document_root'), suggest('Nie twórz ręcznie pliku udającego socket. Sprawdź pulę FPM i właściciela katalogów.', 'plesk_docs.logs')],
     ['plesk_docs.logs'])
rule('http_503', 'HTTP 503 — usługa niedostępna', {'error.code': '503'}, 'error',
     'Kod 503 jest objawem, nie jednoznaczną diagnozą. Możliwe są problemy backendu, limity lub maintenance.',
     [suggest('Skoreluj czas żądania z Apache/nginx, FPM, WordPress i WAF. Nie zakładaj, że AH01075 zawsze oznacza ten sam błąd produktu.', 'kb.plesk_503_ah01075')],
     ['kb.plesk_503_ah01075', 'wordpress_docs.common_errors'])
rule('waf_response_limit', 'ModSecurity: przekroczony limit odpowiedzi', {'error.pattern': 'WAF_RESPONSE_TOO_LARGE'}, 'error',
     'WAF zgłosił przekroczenie limitu response body. To nie dowodzi, że całe WAF należy wyłączyć.',
     [suggest('Sprawdź SecResponseBodyLimit, rozmiar odpowiedzi i ścieżkę żądania. Przetestuj najmniejszą zmianę dla jednej domeny; pozostaw WAF aktywny.', 'plesk_docs.modsecurity')],
     ['plesk_docs.modsecurity'])
rule('waf_block', 'Żądanie zablokowane przez WAF', {'error.pattern': 'WAF_BLOCK'}, 'warning',
     'Blokada może być poprawną ochroną albo false positive; potrzebny kontekst żądania.',
     [suggest('Zweryfikuj ID reguły, URI i oczekiwane zachowanie. Wyjątek po ID dodawaj ręcznie dla najmniejszego zakresu po analizie ryzyka.', 'plesk_docs.modsecurity')],
     ['plesk_docs.modsecurity'])
rule('php_fatal', 'Błąd krytyczny PHP / WordPress', {'error.pattern': {'in': ['PHP_FATAL', 'PHP_PARSE']}}, 'error',
     'Stack trace może wskazywać plik lub wtyczkę, ale nie dowodzi winy całego komponentu.',
     [tool('wp_cli.plugin_list'), tool('wp_cli.theme_list'),
      suggest('Sprawdź ostatnie wdrożenie, wersję PHP i stack trace. Konflikty wtyczek testuj na staging po wykonaniu kopii.', 'wordpress_docs.common_errors')],
     ['wordpress_docs.common_errors'])
rule('php_memory', 'Wyczerpany limit pamięci PHP', {'error.pattern': 'PHP_MEMORY'}, 'critical',
     'Zużycie pamięci przekroczyło limit; nie wiadomo jeszcze, czy przyczyną jest konfiguracja czy kod.',
     [suggest('Porównaj memory_limit, WP_MEMORY_LIMIT i zasoby konta. Sprawdź kosztowne operacje/wtyczki; nie podnoś limitu bez oceny pamięci całej maszyny.', 'wordpress_docs.common_errors')],
     ['wordpress_docs.common_errors'])
rule('php_timeout', 'Przekroczony czas wykonywania PHP', {'error.pattern': 'PHP_TIMEOUT'}, 'error',
     'Wykryto długotrwałe wykonanie skryptu.',
     [suggest('Sprawdź slowlog FPM, zewnętrzne API, zapytania SQL i ostatnie zmiany. Najpierw znajdź opóźnienie, potem dobieraj limity.', 'plesk_docs.logs')], ['plesk_docs.logs'])
rule('fpm_capacity', 'Osiągnięto pm.max_children', {'error.pattern': 'FPM_MAX_CHILDREN'}, 'warning',
     'Pula FPM osiągnęła limit procesów; możliwa kolejka żądań.',
     [suggest('Oceń zużycie RAM na proces, obciążenie, slowlog i limit konta. Nie zwiększaj pm.max_children automatycznie.', 'plesk_docs.logs')], ['plesk_docs.logs'])
rule('database_connection', 'Problem połączenia WordPress z bazą', {'error.pattern': 'DB_CONNECTION'}, 'critical',
     'WordPress lub biblioteka bazy zgłasza brak połączenia.',
     [tool('wp_cli.db_check'), suggest('Sprawdź usługę bazy i ustawienia lokalnie. Nie przesyłaj DB_PASSWORD ani całego wp-config.php do LLM.', 'wordpress_docs.common_errors')],
     ['wordpress_docs.common_errors', 'wp_cli.db_check'])
rule('database_auth', 'Baza odrzuca uwierzytelnienie', {'error.pattern': 'DB_ACCESS_DENIED'}, 'error',
     'Serwer bazy odrzucił poświadczenia lub zakres dostępu użytkownika.',
     [suggest('Porównaj nazwę użytkownika, host i uprawnienia w Plesk. Nie resetuj hasła przed sprawdzeniem pozostałych aplikacji używających tego konta.', 'wordpress_docs.common_errors')], ['wordpress_docs.common_errors'])
rule('database_corruption', 'Podejrzenie uszkodzenia tabel', {'error.pattern': 'DB_TABLE_CORRUPT'}, 'critical',
     'Wykryto komunikat o uszkodzeniu tabel. Metoda naprawy zależy od silnika bazy/tabel.',
     [tool('wp_cli.db_check'), suggest('Zweryfikuj kopię i możliwość odtworzenia. wp db repair nie jest uniwersalnym lekarstwem dla wszystkich silników tabel.', 'wordpress_docs.troubleshooting')],
     ['wordpress_docs.troubleshooting', 'wp_cli.db_check'])
rule('disk_full', 'Brak miejsca lub przekroczony limit dyskowy', {'error.pattern': 'DISK_FULL'}, 'critical',
     'Zapis danych został ograniczony przez wolne miejsce lub quota.',
     [suggest('Sprawdź wolne miejsce, inode i limity subskrypcji. Nie usuwaj automatycznie logów, kopii zapasowych ani plików bazy.', 'plesk_docs.logs')], ['plesk_docs.logs'])
rule('file_permissions', 'Odmowa dostępu do zasobu', {'error.pattern': 'PERMISSION_DENIED'}, 'warning',
     'Komunikat może dotyczyć uprawnień plikowych albo reguł dostępu serwera.',
     [suggest('Sprawdź właściciela, grupę i prawa dokładnego pliku/katalogu oraz reguły dostępu. Nie stosuj chmod 777 ani rekursywnego chown bez analizy.', 'wordpress_docs.troubleshooting')], ['wordpress_docs.troubleshooting'])
rule('upstream_failure', 'nginx: problem z upstream', {'error.pattern': {'in': ['UPSTREAM_TIMEOUT', 'UPSTREAM_REFUSED']}}, 'error',
     'nginx zgłasza timeout lub odmowę połączenia z backendem.',
     [suggest('Sprawdź adres upstream, usługi, logi i limity. Rozróżnij backend Apache, FPM oraz zewnętrzny upstream.', 'plesk_docs.logs')], ['plesk_docs.logs'])
rule('maintenance_mode', 'Witryna zgłasza tryb maintenance', {'error.pattern': 'WP_MAINTENANCE'}, 'warning',
     'Tryb maintenance może być zamierzony lub pozostać po przerwanej aktualizacji.',
     [tool('wp_cli.maintenance_status'), suggest('Upewnij się, że aktualizacja nie trwa. Dopiero potem rozważ maintenance_deactivate.', 'wp_cli.maintenance')], ['wp_cli.maintenance'])
rule('toolkit_broken', 'WP Toolkit zgłasza uszkodzoną instancję', {'error.pattern': 'WP_TOOLKIT_BROKEN'}, 'error',
     'Możliwa niezgodność plików, konfiguracji lub rejestru instancji.',
     [suggest('Sprawdź właściwy katalog oraz aktualne ID instalacji. Użyj procedury KB; nie usuwaj automatycznie rekordów SQLite WP Toolkit.', 'kb.toolkit_broken')], ['kb.toolkit_broken'])
rule('core_integrity', 'Niezgodność sum kontrolnych', {'error.pattern': 'CHECKSUM_MISMATCH'}, 'critical',
     'Niezgodność wymaga sprawdzenia; może wynikać ze zmian plików, wersji lub niepełnego pobrania.',
     [tool('wp_cli.core_verify_checksums'), suggest('Zachowaj dowody, zweryfikuj wersję i locale. Reinstalację core wykonuj z kopią i bez zakładania, że usuwa całą infekcję.', 'plesk_docs.wp_toolkit')], ['plesk_docs.wp_toolkit'])
rule('ssl_problem', 'Błąd TLS / certyfikatu', {'error.pattern': 'SSL_HANDSHAKE'}, 'error',
     'Wykryto nieudany handshake albo błąd weryfikacji certyfikatu.',
     [suggest('Sprawdź nazwę hosta, ważność i łańcuch certyfikatu oraz SNI. Nie wyłączaj weryfikacji TLS.', 'plesk_docs.logs')], ['plesk_docs.logs'])
rule('redirect_loop', 'Pętla przekierowań', {'error.pattern': 'REDIRECT_LOOP'}, 'error',
     'Wykryto komunikat o powtarzających się przekierowaniach.',
     [tool('wp_cli.site_url'), suggest('Porównaj siteurl/home, HTTPS, konfigurację proxy i przekierowania Plesk. Search-replace najpierw uruchom w natywnym dry-run.', 'wp_cli.search_replace')], ['wp_cli.search_replace'])
rule('white_screen', 'Zgłoszony biały ekran WordPress', {'error.pattern': 'WHITE_SCREEN'}, 'error',
     'Opis objawu nie przesądza o HTTP status ani konkretnej wtyczce.',
     [tool('wp_cli.core_version'), tool('wp_cli.plugin_list'), suggest('Sprawdź HTTP, debug.log i stack trace. WP_DEBUG_DISPLAY powinien pozostać wyłączony na produkcji.', 'wordpress_docs.common_errors')], ['wordpress_docs.common_errors'])
rule('cron_failure', 'Błąd WP-Cron', {'error.pattern': 'CRON_FAILURE'}, 'warning',
     'Nie udało się wykonać lub przeplanować zadania.',
     [tool('wp_cli.cron_list'), suggest('Sprawdź DISABLE_WP_CRON i zewnętrzny harmonogram. Uruchomienie wszystkich zdarzeń może wysyłać wiadomości lub zmieniać dane.', 'wp_cli.commands')], ['wp_cli.commands'])
rule('debug_in_production', 'Włączony tryb debug WordPress', {'wordpress.debug_mode': True}, 'warning',
     'Tryb debug jest przydatny w diagnostyce, lecz może ujawniać dane, zwłaszcza z debug_display.',
     [suggest('Sprawdź WP_DEBUG_DISPLAY i dostęp publiczny do debug.log. Ustal czas wyłączenia debug po zakończeniu diagnostyki.', 'plesk_docs.debugging')], ['plesk_docs.debugging'])
rule('php_compatibility', 'PHP poniżej wymagań odczytanego core', {'observations.php_below_core_requirement': True}, 'error',
     'Porównanie używa odczytanego required_php_version, a nie zaszytej tabeli kompatybilności.',
     [suggest('Na staging wybierz zatwierdzony handler PHP spełniający wymaganie. Sprawdź także wymagania wtyczek i rozszerzenia PHP.', 'wordpress_docs.common_errors')], ['wordpress_docs.common_errors'])
rule('plugin_updates_available', 'Dostępne aktualizacje wtyczek', {'observations.plugins_with_updates': {'ne': []}}, 'info',
     'WP-CLI zgłosiło aktualizacje. Samo to nie oznacza znanej podatności.',
     [suggest('Zrób kopię plików i bazy, przetestuj aktualizacje na staging, potem wdrażaj partiami. Nie aktualizuję automatycznie po samej diagnozie.', 'plesk_docs.wp_toolkit')], ['plesk_docs.wp_toolkit'])
rule('waf_disabled', 'WAF ma tryb off lub detection-only', {'config.modsecurity_mode': {'in': ['off', 'detection-only']}}, 'warning',
     'W tym trybie WAF nie blokuje ruchu tak jak w trybie on.',
     [suggest('Zweryfikuj powód i termin zakończenia wyjątku. Powrót do on przetestuj dla tej domeny.', 'plesk_docs.modsecurity')], ['plesk_docs.modsecurity'])
rule('http_404', 'HTTP 404', {'error.code': '404'}, 'info',
     'Pojedynczy 404 może być normalnym ruchem i nie dowodzi uszkodzenia permalinków.',
     [suggest('Najpierw potwierdź, że żądany adres powinien istnieć. Dopiero dla powtarzalnego problemu z permalinkami rozważ miękki rewrite_flush.', 'wordpress_docs.troubleshooting')], ['wordpress_docs.troubleshooting'])
rule('http_403', 'HTTP 403', {'error.code': '403'}, 'warning',
     'Odmowa dostępu może być zamierzona, wynikać z WAF lub praw plikowych.',
     [suggest('Skoreluj URI i czas z logiem WAF oraz regułami Apache/nginx. Nie wyłączaj zabezpieczeń wyłącznie na podstawie statusu 403.', 'plesk_docs.modsecurity')], ['plesk_docs.modsecurity'])

ROOT.mkdir(parents=True, exist_ok=True)
(ROOT/'rules.yml').write_text(yaml.safe_dump({'schema_version':1,'rules':RULES}, allow_unicode=True, sort_keys=False), encoding='utf-8')

ENTRIES = [
 ('plesk_docs.wp_toolkit','WP Toolkit — Plesk Obsidian','https://docs.plesk.com/en-US/obsidian/administrator-guide/website-management/wp-toolkit.73391/',['wordpress','toolkit','staging','checksums'],True),
 ('plesk_docs.modsecurity','Web Application Firewall (ModSecurity)','https://docs.plesk.com/en-US/obsidian/administrator-guide/server-administration/web-application-firewall-modsecurity.73383/',['waf','security','403','response'],False),
 ('plesk_docs.logs','Monitoring System and Mail Server Logs','https://docs.plesk.com/en-US/obsidian/administrator-guide/server-administration/monitoring-system-and-mail-server-logs.80012/',['logs','fpm','apache','nginx'],False),
 ('plesk_docs.extensions','Plesk Extensions Basics','https://docs.plesk.com/en-US/obsidian/extensions-guide/plesk-extensions-basics.76054/',['extensions','sdk'],True),
 ('plesk_docs.rest','Plesk REST API','https://docs.plesk.com/en-US/obsidian/api-rpc/about-rest-api.79359/',['api','rest','admin'],True),
 ('plesk_docs.xml','Plesk XML API','https://docs.plesk.com/en-US/obsidian/api-rpc/about-xml-api.28709/',['api','xml','customer'],True),
 ('plesk_docs.toolkit_cli','WP Toolkit CLI','https://docs.plesk.com/en-US/obsidian/cli-linux/78685/',['cli','toolkit','clone'],True),
 ('plesk_docs.subscription_cli','Subscription CLI','https://docs.plesk.com/en-US/obsidian/cli-linux/using-command-line-utilities/subscription-subscriptions.37768/',['cli','php','waf'],True),
 ('kb.plesk_503_ah01075','WordPress 503 / AH01075 — Plesk KB','https://support.plesk.com/hc/en-us/articles/12377590069271-WordPress-website-shows-503-Service-Temporarily-Unavailable-on-Plesk-for-CentOS-7-AH01075-Error-dispatching-request-to',['503','AH01075','php-fpm'],False),
 ('kb.toolkit_broken','WP Toolkit — broken instances','https://support.plesk.com/hc/en-us/articles/12377061031063-WordPress-instances-marked-as-broken-in-Plesk-WP-Toolkit-has-found-WordPress-files-at-the-following-path',['broken','toolkit'],False),
 ('kb.waf_cli','ModSecurity via Plesk CLI','https://support.plesk.com/hc/en-us/articles/12377452876439-How-to-manage-Web-Application-Firewall-ModSecurity-on-Plesk-server-via-CLI',['waf','cli'],True),
 ('wordpress_docs.common_errors','Common WordPress errors','https://developer.wordpress.org/advanced-administration/wordpress/common-errors/',['wordpress','fatal','memory','database','white screen'],False),
 ('wordpress_docs.troubleshooting','WordPress FAQ Troubleshooting','https://wordpress.org/documentation/article/faq-troubleshooting/',['404','database','permissions','permalinks'],False),
 ('wordpress_docs.rest_auth','WordPress REST authentication','https://developer.wordpress.org/rest-api/using-the-rest-api/authentication/',['rest','agent','authentication'],True),
 ('wp_cli.commands','WP-CLI commands','https://developer.wordpress.org/cli/commands/',['wordpress','cli','cron','update'],False),
 ('wp_cli.search_replace','wp search-replace','https://developer.wordpress.org/cli/commands/search-replace/',['search-replace','dry-run','database'],True),
 ('wp_cli.db_check','wp db check','https://developer.wordpress.org/cli/commands/db/check/',['database','check'],False),
 ('wp_cli.maintenance','wp maintenance-mode','https://developer.wordpress.org/cli/commands/maintenance-mode/',['maintenance'],False),
 ('plesk_docs.debugging','Debugging in WordPress explained','https://www.plesk.com/blog/various/debugging-in-wordpress-explained/',['debug','wordpress'],False),
 ('plesk_docs.log_browser','Plesk Log Browser Tips and Tricks','https://www.plesk.com/blog/product-technology/plesk-log-browser-tips-and-tricks/',['logs','journal'],False),
 ('llm.litellm_openrouter','LiteLLM OpenRouter provider','https://docs.litellm.ai/docs/providers/openrouter',['llm','openrouter'],True),
 ('llm.openrouter','OpenRouter API Reference','https://openrouter.ai/docs/api_reference/overview',['llm','openrouter','json'],True),
 ('community.wpbeginner','Common WordPress errors — WPBeginner','https://www.wpbeginner.com/common-wordpress-errors-and-how-to-fix-them/',['wordpress','errors'],False),
 ('community.white_screen','White screen troubleshooting — SwiftlyWP','https://swiftlywp.com/wordpress-white-screen-of-death-fix/',['white screen'],False),
 ('community.wplift','WP Toolkit overview — WPLift','https://wplift.com/plesk-wordpress-toolkit/',['toolkit','staging'],False),
]
sources=[]
for id,title,url,tags,verified in ENTRIES:
    sources.append(dict(id=id,title=title,url=url,tags=tags,primary=not id.startswith('community.'),
                        verification='checked_2026-09-15' if verified else 'provided_reference_not_live_checked'))
(ROOT/'sources.yml').write_text(yaml.safe_dump({'schema_version':1,'sources':sources}, allow_unicode=True, sort_keys=False),encoding='utf-8')
print(f'{len(RULES)} rules, {len(sources)} sources')
