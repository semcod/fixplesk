# Katalog procedur offline — fixplesk 0.3.0

22 procedury, 52 hipotezy, 61 kontrole. Przegląd: 2026-09-15.

Autorskie procedury diagnostyczne z odwołaniami do źródeł; nie lista wykonanych napraw. Wszystkie zmiany są warunkowe. Nieznane, sprzeczne i stare fakty blokują rozstrzygnięcie. Katalog nie zastępuje zgody operatora, backupu i zabezpieczeń Executora.

Instrukcje zbierania opisują możliwe odczyty, ale ten dokument i `triage` ich nie wykonują. WP-CLI może ładować kod WordPressa także przy odczycie. Dobierz uprawnienia, zakres i koszt. Nie przeprowadzono testów wszystkich procedur na rzeczywistym Plesku.

## Indeks

- `plesk_cli_syntax` — Odrzucona opcja CLI Plesk
- `document_root` — Docroot, File Manager i brakujący katalog
- `fpm_connectivity` — Apache → FPM: AH01075/AH02454/AH01079
- `capacity` — Timeouty i nasycenie puli
- `upstream` — 502 i odmowa połączenia do upstream
- `php_application` — Fatal error, parse error i biały ekran
- `php_memory` — Przekroczony limit pamięci PHP
- `maintenance` — Pozostały lub zamierzony maintenance
- `http_503_differential` — HTTP 503: wybór warstwy przyczyny
- `database_connection` — Baza: transport, endpoint czy uwierzytelnienie
- `database_integrity` — Uszkodzenie tabel i odzyskiwanie danych
- `storage` — Brak miejsca, inode i quota
- `permissions` — Uprawnienia, ACL, MAC i open_basedir
- `waf_response` — WAF: przekroczony limit response body
- `waf_block` — 403 i blokada reguły WAF
- `toolkit` — BROKEN: rejestr Toolkit czy uszkodzona aplikacja
- `integrity` — Checksum mismatch i dowody integralności
- `tls` — TLS: nazwa, czas i łańcuch
- `redirects` — Pętla przekierowań i mapowanie URL
- `cron` — Zadania WordPress i alternatywny scheduler
- `permalinks` — 404 i reguły routingu
- `dns` — DNS i odróżnienie origin od panelu

## plesk_cli_syntax — Odrzucona opcja CLI Plesk

Błąd parsera CLI jest problemem składni/wersji lub wybranego narzędzia, nie dowodem uszkodzenia WordPress.

Objawy: PLESK_CLI_UNKNOWN_OPTION. Priorytet redakcyjny: 95/100.

### Krok 1. Zachowaj błąd
Odczytaj stderr, exit code, wersję i dokładne argumenty poprzedniego wywołania.

Walidacja: Odrzucona opcja i brak pomylenia błędu uprawnień.

Przy niepowodzeniu: Nie próbuj kolejnych opcji przez zapisy.

### Krok 2. Ustal tożsamość i możliwości
Odczytaj site/subdomain --help oraz --info. Rozpoznaj obiekt pozytywnie, bez wnioskowania z nieudanego domain --info.

Walidacja: Potwierdzony typ/parent i token -www-root.

Przy niepowodzeniu: UNKNOWN oznacza procedurę ręczną lub eskalację do administratora.

### Krok 3. Zbuduj plan dla właściwego interfejsu
Użyj docroot-plan. Dla subdomain wymagaj nazwy względnej, -domain i ścieżki względnej do subskrypcji.

Walidacja: Przedstawiony argv, bez shell i bez --httpdocs/--docroot/--hgroup.

Przy niepowodzeniu: Brak potwierdzenia składni blokuje propozycję zapisu.

### Krok 4. Zabezpiecz punkt powrotu
Zachowaj poprzednią konfigurację, wyniki odczytów, zakres i kopię adekwatną do zmiany. Uzgodnij timeout i kryterium sukcesu.

Walidacja: Możliwość odtworzenia, a nie samo istnienie ZIP; obowiązują blokady i zgoda operatora.

Przy niepowodzeniu: STOP przed zapisem przy braku kopii, zgody lub możliwości weryfikacji.

### Krok 5. Sprawdź rezultat i sąsiadów
Powtórz odczyt zmienionego parametru, kontrolę HTTPS i analizę nowych logów. Oceń inne domeny współdzielące komponent.

Walidacja: Oczekiwany stan konfiguracji oraz funkcjonalność; kod 0 procesu nie wystarcza.

Przy niepowodzeniu: Znany błąd: cofaj tylko uzgodniony zakres. Timeout: needs_recovery, bez automatycznego retry.

### Hipoteza `unsupported_option`: Użyto nieobsługiwanej opcji

Wszystkie wymagane przesłanki: `cli.option_rejected=true`; `cli.www_root_supported=true`; `identity.confirmed=true`

Dlaczego: Pozytywna pomoc wskazuje obsługiwany interfejs; nie wymaga LLM.

Warunkowa naprawa: Zastąp błędną składnię planem -www-root dopiero po audycie docroot; nie wykonuj korekty w pętli retry.

Rollback: Nie ma zaplanowanego zapisu; brak rollbacku. Nowa zmiana wymaga własnego preimage, walidacji i zatwierdzenia.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

### Hipoteza `insufficient_access`: To błąd dostępu, nie klasyfikacji domeny

Wszystkie wymagane przesłanki: `cli.access_ok=false`

Dlaczego: Odmowa dostępu nie mówi, czy obiekt jest domeną czy subdomeną.

Warunkowa naprawa: Przekaż uprawnionemu operatorowi zadanie odczytu w wymaganym zakresie.

Rollback: Nie ma zaplanowanego zapisu; brak rollbacku. Nowa zmiana wymaga własnego preimage, walidacji i zatwierdzenia.

STOP: Nie eskaluj konta ani nie pomijaj kontroli zakresu.

Nie stosuj: Zgadywanie --httpdocs lub --hgroup; Wnioskowanie typu obiektu wyłącznie z błędu domain --info; Próbne zapisy w celu wykrycia opcji

Źródła techniczne (referencje, nie archiwum treści):

- [plesk_docs.site_cli](https://docs.plesk.com/en-US/obsidian/cli-linux/using-command-line-utilities/site-sites.67067/)
- [plesk_docs.subdomain_cli](https://docs.plesk.com/en-US/obsidian/cli-linux/using-command-line-utilities/subdomain-subdomains.38941/)

## document_root — Docroot, File Manager i brakujący katalog

Rozróżnij nieprawidłowe mapowanie, usunięte pliki, brak mountu i odmowę dostępu. Zmiana ścieżki nie odtworzy danych.

Objawy: DOCROOT_NOT_FOUND, FS_PATH_MISSING, WP_NOT_INSTALLED. Priorytet redakcyjny: 98/100.

### Krok 1. Ustal obiekt
Powiąż domenę z typem Plesk, kontem, subskrypcją i parent. Zapisz obecny document_root.

Walidacja: Pozytywna identyfikacja i poprzednia wartość do rollbacku.

Przy niepowodzeniu: STOP przy niejednoznacznym obiekcie lub braku dostępu.

### Krok 2. Sprawdź system plików
Sprawdź mount, aktualny docroot, realpath, właściciela i ACL. Szukaj tylko w dozwolonej subskrypcji.

Walidacja: Rozróżnienie ENOENT, permission denied i brakującego mountu.

Przy niepowodzeniu: Nie twórz pustego katalogu, który zamaskuje brak mountu.

### Krok 3. Powiąż instalację
Porównaj index.php, core, mapę Toolkit i URL. wp-config.php może być katalog wyżej; core w podkatalogu.

Walidacja: Jedyny zgodny kandydat, bez ujawniania katalogu nadrzędnego z sekretami.

Przy niepowodzeniu: Wiele instalacji lub nietypowy layout: ręczny przegląd; nie wybieraj pierwszej.

### Krok 4. Zabezpiecz punkt powrotu
Zachowaj poprzednią konfigurację, wyniki odczytów, zakres i kopię adekwatną do zmiany. Uzgodnij timeout i kryterium sukcesu.

Walidacja: Możliwość odtworzenia, a nie samo istnienie ZIP; obowiązują blokady i zgoda operatora.

Przy niepowodzeniu: STOP przed zapisem przy braku kopii, zgody lub możliwości weryfikacji.

### Krok 5. Zmień jedynie mapowanie
Po weryfikacji lokalnej pomocy przedstaw site/subdomain --update z -www-root względnym do root subskrypcji. Nie przenoś plików.

Walidacja: Docroot wskazuje zatwierdzony katalog; nie restartuj automatycznie FPM.

Przy niepowodzeniu: Przy timeout nie zakładaj, że zmiana nie zaszła. Odczytaj stan po zakończeniu procesu.

### Krok 6. Sprawdź rezultat i sąsiadów
Powtórz odczyt zmienionego parametru, kontrolę HTTPS i analizę nowych logów. Oceń inne domeny współdzielące komponent.

Walidacja: Oczekiwany stan konfiguracji oraz funkcjonalność; kod 0 procesu nie wystarcza.

Przy niepowodzeniu: Znany błąd: cofaj tylko uzgodniony zakres. Timeout: needs_recovery, bez automatycznego retry.

### Hipoteza `mapping_wrong`: Plesk wskazuje nieistniejący katalog, właściwa instalacja istnieje

Wszystkie wymagane przesłanki: `identity.confirmed=true`; `cli.www_root_supported=true`; `paths.current_exists=false`; `paths.candidate_unique=true`; `paths.inside_subscription=true`; `paths.wp_layout_confirmed=true`; `paths.access_ok=true`; `storage.mount_healthy=true`

Dlaczego: Dowody odróżniają złe mapowanie od utraty plików i granic uprawnień.

Warunkowa naprawa: Przedstaw pojedynczą zmianę docroot za pomocą docroot-plan; wykonanie pozostaje ręczne w tej wersji.

Rollback: Odczytaj bieżącą wartość. Jeśli nadal równa planowanej i proces zakończony, przywróć poprzednią wartość tym samym interfejsem. Nie usuwaj plików ani nowych katalogów. Sprawdź zdrowie niezależnie od odtworzenia parametru.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

### Hipoteza `mount_missing`: Nie ma właściwego mountu lub jest uszkodzony

Wszystkie wymagane przesłanki: `storage.mount_healthy=false`

Dlaczego: Zmiana docroot mogłaby ukryć problem z wolumenem i zapisywać dane w złym miejscu.

Warunkowa naprawa: Zatrzymaj zmiany aplikacji; napraw warstwę storage zgodnie z procedurą operatora.

Rollback: Nie ma zaplanowanego zapisu; brak rollbacku. Nowa zmiana wymaga własnego preimage, walidacji i zatwierdzenia.

STOP: STOP przy błędach I/O; nie wykonuj mkdir/chown jako naprawy.

### Hipoteza `access_denied`: Katalog istnieje, ale jest niedostępny

Wszystkie wymagane przesłanki: `paths.current_exists=true`; `paths.access_ok=false`

Dlaczego: Istnienie i dostęp to różne warunki.

Warunkowa naprawa: Przejdź do runbooka permissions; docroot pozostaw bez zmiany.

Rollback: Nie ma zaplanowanego zapisu; brak rollbacku. Nowa zmiana wymaga własnego preimage, walidacji i zatwierdzenia.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

### Hipoteza `missing_installation`: Nie znaleziono jednoznacznej instalacji

Wszystkie wymagane przesłanki: `paths.current_exists=false`; `paths.candidate_unique=false`; `storage.mount_healthy=true`

Dlaczego: Nie ma dowodu, że przestawienie wskaźnika przywróci witrynę.

Warunkowa naprawa: Wyjaśnij usunięcie/migrację/staging; odtworzenie dopiero z właściwej kopii.

Rollback: Restore może nadpisać nowsze dane: przed nim zrób osobny punkt powrotu i uzgodnij okno.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

Nie stosuj: Wybór root wyłącznie po wp-config.php; Ścieżka innego tenanta lub symlink poza subskrypcję; Automatyczny restart wszystkich usług; Ręczna edycja bazy Plesk

Źródła techniczne (referencje, nie archiwum treści):

- [plesk_docs.site_cli](https://docs.plesk.com/en-US/obsidian/cli-linux/using-command-line-utilities/site-sites.67067/)
- [plesk_docs.subdomain_cli](https://docs.plesk.com/en-US/obsidian/cli-linux/using-command-line-utilities/subdomain-subdomains.38941/)
- [wordpress_docs.hardening](https://developer.wordpress.org/advanced-administration/security/hardening/)
- [wordpress_docs.own_directory](https://developer.wordpress.org/advanced-administration/server/wordpress-in-directory/)

## fpm_connectivity — Apache → FPM: AH01075/AH02454/AH01079

Te sygnatury wskazują problem komunikacji. Nie identyfikują samodzielnie błędu produktu ani właściwej jednostki systemd.

Objawy: AH01075, AH02454, AH01079. Priorytet redakcyjny: 90/100.

### Krok 1. Skoreluj żądanie
Powiąż czas/request ID z logiem Apache, puli FPM i WAF tej domeny.

Walidacja: Ten sam incydent, a nie historyczny komunikat innego vhosta.

Przy niepowodzeniu: Brak korelacji: zbieraj odczyty zamiast restartować.

### Krok 2. Sprawdź mapę endpointów
Zidentyfikuj handler, service i socket. Odczytaj aktywność, listen, uprawnienia i zgodność vhost.

Walidacja: Pozytywne powiązanie konkretnej witryny z procesem.

Przy niepowodzeniu: Nie używaj umownego plesk-php-fpm jako nazwy usługi.

### Krok 3. Wyklucz błędną konfigurację i przeciążenie
Sprawdź konfigurację właściwego PHP-FPM, slowlog, WAF i obciążenie.

Walidacja: Rozdzielenie błędu startu od nasycenia kolejki i limitu WAF.

Przy niepowodzeniu: Nie podnoś timeoutów, aby zamaskować przyczynę.

### Krok 4. Zabezpiecz punkt powrotu
Zachowaj poprzednią konfigurację, wyniki odczytów, zakres i kopię adekwatną do zmiany. Uzgodnij timeout i kryterium sukcesu.

Walidacja: Możliwość odtworzenia, a nie samo istnienie ZIP; obowiązują blokady i zgoda operatora.

Przy niepowodzeniu: STOP przed zapisem przy braku kopii, zgody lub możliwości weryfikacji.

### Krok 5. Sprawdź rezultat i sąsiadów
Powtórz odczyt zmienionego parametru, kontrolę HTTPS i analizę nowych logów. Oceń inne domeny współdzielące komponent.

Walidacja: Oczekiwany stan konfiguracji oraz funkcjonalność; kod 0 procesu nie wystarcza.

Przy niepowodzeniu: Znany błąd: cofaj tylko uzgodniony zakres. Timeout: needs_recovery, bez automatycznego retry.

### Hipoteza `service_stopped`: Właściwa usługa nie działa

Wszystkie wymagane przesłanki: `fpm.handler_registered=true`; `fpm.service_active=false`; `fpm.config_valid=true`; `scope.shared_reviewed=true`

Dlaczego: Poprawna konfiguracja i znany zakres pozwalają rozważyć kontrolowany start.

Warunkowa naprawa: Operator może zaplanować start/restart dokładnej jednostki, z osobną zgodą dla usługi współdzielonej.

Rollback: Restart nie ma sensownego uniwersalnego undo; nie zatrzymuj zdrowej usługi, aby odtworzyć awarię. Przy pogorszeniu eskaluj i przywróć tylko jawnie zmienioną konfigurację.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

### Hipoteza `endpoint_mismatch`: Proxy i pula używają różnych endpointów

Wszystkie wymagane przesłanki: `fpm.service_active=true`; `fpm.socket_matches=false`

Dlaczego: Restart nie naprawi niezgodnych ścieżek konfiguracji.

Warunkowa naprawa: Popraw powiązanie przez wspierany interfejs Plesk; ewentualna regeneracja tylko jednej domeny po diagnozie.

Rollback: Zachowaj poprzedni parametr i własne dyrektywy; odtwórz przez Plesk po porównaniu aktualnego stanu.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

### Hipoteza `bad_config`: Konfiguracja FPM nie przechodzi testu

Wszystkie wymagane przesłanki: `fpm.config_valid=false`

Dlaczego: Ponowny restart niesprawnej konfiguracji zwykle powtórzy błąd.

Warunkowa naprawa: Oceń ostatnią zmianę konfiguracji i bezpiecznie odtwórz poprzednią wersję.

Rollback: Przechowaj obie wersje, po przywróceniu wykonaj test konfiguracji przed reload/start.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

Nie stosuj: Tworzenie pliku zamiast socketu; Przypisywanie każdego AH01075 do PPPM-14763; Restart usługi wybranej z nazwy domeny

Źródła techniczne (referencje, nie archiwum treści):

- [php_docs.fpm](https://www.php.net/manual/en/install.fpm.configuration.php)
- [plesk_docs.logs](https://docs.plesk.com/en-US/obsidian/administrator-guide/server-administration/monitoring-system-and-mail-server-logs.80012/)
- [plesk_docs.repair_web](https://docs.plesk.com/en-US/obsidian/administrator-guide/plesk-administration/plesk-repair-utility/plesk-repair-utility-web.74654/)

## capacity — Timeouty i nasycenie puli

Powiększanie puli bez budżetu RAM może spowodować OOM i pogorszyć wiele witryn.

Objawy: FPM_MAX_CHILDREN, PHP_TIMEOUT, UPSTREAM_TIMEOUT, HTTP_504. Priorytet redakcyjny: 85/100.

### Krok 1. Zbierz okno pomiarów
Porównaj kolejkę, aktywne procesy, RSS, RAM/cgroup i liczbę żądań.

Walidacja: Spójne znaczniki czasu oraz wartości przed incydentem i w jego trakcie.

Przy niepowodzeniu: Nie wyciągaj wniosku z pojedynczej próbki.

### Krok 2. Znajdź kosztowną zależność
Powiąż slowlog z SQL, API, pluginem i ruchem. Rozdziel nieefektywny kod od wzrostu popytu.

Walidacja: Powtarzalny koszt w odpowiedniej warstwie.

Przy niepowodzeniu: Brak wskazania przyczyny: pozostaw hipotezy jawnie otwarte.

### Krok 3. Oceń minimalną korektę
Najpierw kod/cache/limit ruchu dla witryny; zmianę pm.max_children rozważ tylko z policzonym zapasem i staging.

Walidacja: Budżet pamięci i latencja nie pogarszają sąsiadów.

Przy niepowodzeniu: Przerwij przy OOM, rosnącej kolejce lub pogorszeniu innych domen.

### Krok 4. Zabezpiecz punkt powrotu
Zachowaj poprzednią konfigurację, wyniki odczytów, zakres i kopię adekwatną do zmiany. Uzgodnij timeout i kryterium sukcesu.

Walidacja: Możliwość odtworzenia, a nie samo istnienie ZIP; obowiązują blokady i zgoda operatora.

Przy niepowodzeniu: STOP przed zapisem przy braku kopii, zgody lub możliwości weryfikacji.

### Krok 5. Sprawdź rezultat i sąsiadów
Powtórz odczyt zmienionego parametru, kontrolę HTTPS i analizę nowych logów. Oceń inne domeny współdzielące komponent.

Walidacja: Oczekiwany stan konfiguracji oraz funkcjonalność; kod 0 procesu nie wystarcza.

Przy niepowodzeniu: Znany błąd: cofaj tylko uzgodniony zakres. Timeout: needs_recovery, bez automatycznego retry.

### Hipoteza `capacity_only`: Popyt przekracza pulę, a RAM ma zapas

Wszystkie wymagane przesłanki: `load.pool_saturated=true`; `load.memory_headroom=true`; `load.slow_dependency=false`; `scope.shared_reviewed=true`

Dlaczego: Ograniczenie równoległości może być wąskim gardłem po wykluczeniu wolnej zależności.

Warunkowa naprawa: Mała, obserwowalna korekta limitu puli dla właściwego handlera, nie dla całego serwera.

Rollback: Zachowaj stare limity i konfigurację; wróć do nich przy przekroczeniu ustalonego budżetu RAM lub latencji.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

### Hipoteza `slow_dependency`: Wolny SQL/API blokuje pracowników

Wszystkie wymagane przesłanki: `load.slow_dependency=true`

Dlaczego: Więcej pracowników może zwielokrotnić obciążenie tej samej zależności.

Warunkowa naprawa: Napraw konkretną zależność lub czasowo ogranicz wywołania przez zatwierdzony mechanizm aplikacji.

Rollback: Cofnij konkretny deploy/parametr, nie wykonuj ślepego flush współdzielonego cache.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

Nie stosuj: Nieograniczone pm.max_children; Jednoczesne zwiększanie wszystkich timeoutów

Źródła techniczne (referencje, nie archiwum treści):

- [php_docs.fpm](https://www.php.net/manual/en/install.fpm.configuration.php)
- [plesk_docs.logs](https://docs.plesk.com/en-US/obsidian/administrator-guide/server-administration/monitoring-system-and-mail-server-logs.80012/)

## upstream — 502 i odmowa połączenia do upstream

Najpierw zidentyfikuj, czy nginx łączy się do Apache, FPM czy innego backendu.

Objawy: UPSTREAM_REFUSED, HTTP_502. Priorytet redakcyjny: 84/100.

### Krok 1. Zidentyfikuj backend
Odczytaj vhost i upstream właściwej domeny.

Walidacja: Konkretny endpoint, protokół i proces.

Przy niepowodzeniu: STOP przy braku tożsamości backendu.

### Krok 2. Sprawdź osiągalność
Porównaj nasłuch, stan procesu, firewall i log docelowej usługi.

Walidacja: Rozróżnienie odmowy, timeoutu i błędnego adresu.

Przy niepowodzeniu: Nie obchodź TLS ani kontroli sieci.

### Krok 3. Zaproponuj jedną korektę
Błędny endpoint popraw w konfiguracji Plesk; niedziałający proces obsłuż jego własną procedurą.

Walidacja: Brak przypadkowego restartu FPM przy awarii Apache.

Przy niepowodzeniu: Przerwij przy wzroście zakresu awarii.

### Krok 4. Zabezpiecz punkt powrotu
Zachowaj poprzednią konfigurację, wyniki odczytów, zakres i kopię adekwatną do zmiany. Uzgodnij timeout i kryterium sukcesu.

Walidacja: Możliwość odtworzenia, a nie samo istnienie ZIP; obowiązują blokady i zgoda operatora.

Przy niepowodzeniu: STOP przed zapisem przy braku kopii, zgody lub możliwości weryfikacji.

### Krok 5. Sprawdź rezultat i sąsiadów
Powtórz odczyt zmienionego parametru, kontrolę HTTPS i analizę nowych logów. Oceń inne domeny współdzielące komponent.

Walidacja: Oczekiwany stan konfiguracji oraz funkcjonalność; kod 0 procesu nie wystarcza.

Przy niepowodzeniu: Znany błąd: cofaj tylko uzgodniony zakres. Timeout: needs_recovery, bez automatycznego retry.

### Hipoteza `wrong_endpoint`: Błędne mapowanie upstream

Wszystkie wymagane przesłanki: `upstream.endpoint_correct=false`

Dlaczego: Połączenie nie trafia do zamierzonej usługi.

Warunkowa naprawa: Skoryguj tylko właściwe mapowanie po przeglądzie konfiguracji.

Rollback: Przywróć poprzednią konfigurację po sprawdzeniu driftu; testuj składnię przed zastosowaniem.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

### Hipoteza `backend_unreachable`: Poprawny endpoint nie odpowiada

Wszystkie wymagane przesłanki: `upstream.endpoint_correct=true`; `upstream.reachable=false`

Dlaczego: Kierunek jest poprawny, ale brakuje dostępności backendu.

Warunkowa naprawa: Zbadaj proces/limit/politykę konkretnego backendu; nie zmieniaj docroot bez dowodu.

Rollback: Nie ma zaplanowanego zapisu; brak rollbacku. Nowa zmiana wymaga własnego preimage, walidacji i zatwierdzenia.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

Nie stosuj: Założenie upstream=FPM; Restart wszystkich usług

Źródła techniczne (referencje, nie archiwum treści):

- [plesk_docs.logs](https://docs.plesk.com/en-US/obsidian/administrator-guide/server-administration/monitoring-system-and-mail-server-logs.80012/)
- [php_docs.fpm](https://www.php.net/manual/en/install.fpm.configuration.php)

## php_application — Fatal error, parse error i biały ekran

Ścieżka w stack trace wskazuje miejsce awarii, ale nie zawsze źródło konfliktu.

Objawy: PHP_FATAL, PHP_PARSE, WHITE_SCREEN, HTTP_500. Priorytet redakcyjny: 83/100.

### Krok 1. Zabezpiecz ślad błędu
Zbierz ograniczony trace, wersję PHP/core/wtyczek i ostatnie wdrożenie. Debug nie może wyświetlać sekretów klientom.

Walidacja: To samo żądanie i jedna wersja kodu.

Przy niepowodzeniu: Nie wysyłaj pełnego wp-config ani logów do LLM.

### Krok 2. Odtwórz na staging
Odtwórz problem z właściwą wersją PHP i listą komponentów; sprawdź kompatybilność.

Walidacja: Minimalna reprodukcja, nie przypadkowe wyłączenie wszystkiego.

Przy niepowodzeniu: Bez staging użyj tylko odczytu i zaplanuj okno operatora.

### Krok 3. Izoluj jeden komponent
Plan wyłączenia jednej potwierdzonej wtyczki wymaga odczytu wersji/stanu, backupu i postcondition.

Walidacja: Zachowanie core i funkcji aplikacji, nie tylko HTTP 200.

Przy niepowodzeniu: Nie aktualizuj jednocześnie core, motywu i wszystkich wtyczek.

### Krok 4. Zabezpiecz punkt powrotu
Zachowaj poprzednią konfigurację, wyniki odczytów, zakres i kopię adekwatną do zmiany. Uzgodnij timeout i kryterium sukcesu.

Walidacja: Możliwość odtworzenia, a nie samo istnienie ZIP; obowiązują blokady i zgoda operatora.

Przy niepowodzeniu: STOP przed zapisem przy braku kopii, zgody lub możliwości weryfikacji.

### Krok 5. Sprawdź rezultat i sąsiadów
Powtórz odczyt zmienionego parametru, kontrolę HTTPS i analizę nowych logów. Oceń inne domeny współdzielące komponent.

Walidacja: Oczekiwany stan konfiguracji oraz funkcjonalność; kod 0 procesu nie wystarcza.

Przy niepowodzeniu: Znany błąd: cofaj tylko uzgodniony zakres. Timeout: needs_recovery, bez automatycznego retry.

### Hipoteza `plugin_regression`: Potwierdzona regresja jednej wtyczki

Wszystkie wymagane przesłanki: `wp.plugin_attributed=true`; `wp.recent_deploy=true`; `backup.restore_tested=true`

Dlaczego: Izolacja jednego komponentu ogranicza zasięg i pozwala sprawdzić hipotezę.

Warunkowa naprawa: Zbuduj zatwierdzony plan plugin_deactivate dla konkretnego sluga z kontrolą wersji i testem zdrowia.

Rollback: Wbudowana kompensacja odtwarza flagę przy zgodnej wersji; nie cofa efektów hooków, bazy i plików. Pełny powrót wymaga kopii.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

### Hipoteza `php_incompatible`: Aktywne PHP jest niezgodne z kodem

Wszystkie wymagane przesłanki: `wp.php_compatible=false`

Dlaczego: Zmiana wersji runtime mogła ujawnić niezgodny kod.

Warunkowa naprawa: Zweryfikuj wspierany handler i staging; rozważ powrót do znanej zgodnej wersji, bez globalnej zmiany.

Rollback: Zachowaj poprzedni handler i ustawienia domeny. Cofnięcie runtime nie cofa migracji bazy.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

Nie stosuj: Wyłączenie wszystkich wtyczek bez dowodu; Debug display na produkcji; Odtwarzanie niezgodnej wersji bazy

Źródła techniczne (referencje, nie archiwum treści):

- [wordpress_docs.common_errors](https://developer.wordpress.org/advanced-administration/wordpress/common-errors/)
- [php_docs.fpm](https://www.php.net/manual/en/install.fpm.configuration.php)

## php_memory — Przekroczony limit pamięci PHP

Limit PHP i dostępny RAM maszyny to różne ograniczenia. Błąd może wynikać z wycieku lub dużego zadania.

Objawy: PHP_MEMORY. Priorytet redakcyjny: 87/100.

### Krok 1. Odczytaj limity
Porównaj memory_limit, WP_MEMORY_LIMIT, limit cgroup i RSS.

Walidacja: Właściwy handler SAPI, a nie tylko konfiguracja CLI.

Przy niepowodzeniu: Nie zakładaj równości PHP CLI i FPM.

### Krok 2. Zidentyfikuj koszt
Powiąż trace, zadanie i ostatnią wersję wtyczki z zużyciem.

Walidacja: Powtarzalny wzrost po konkretnym wywołaniu.

Przy niepowodzeniu: Brak pomiarów blokuje automatyczną zmianę limitu.

### Krok 3. Zaproponuj korektę
Najpierw napraw kosztowny kod/zadanie; małe zwiększenie limitu tylko z budżetem puli.

Walidacja: Iloczyn równoległości i zużycia mieści się w zasobach.

Przy niepowodzeniu: STOP przy braku zapasu RAM.

### Krok 4. Zabezpiecz punkt powrotu
Zachowaj poprzednią konfigurację, wyniki odczytów, zakres i kopię adekwatną do zmiany. Uzgodnij timeout i kryterium sukcesu.

Walidacja: Możliwość odtworzenia, a nie samo istnienie ZIP; obowiązują blokady i zgoda operatora.

Przy niepowodzeniu: STOP przed zapisem przy braku kopii, zgody lub możliwości weryfikacji.

### Krok 5. Sprawdź rezultat i sąsiadów
Powtórz odczyt zmienionego parametru, kontrolę HTTPS i analizę nowych logów. Oceń inne domeny współdzielące komponent.

Walidacja: Oczekiwany stan konfiguracji oraz funkcjonalność; kod 0 procesu nie wystarcza.

Przy niepowodzeniu: Znany błąd: cofaj tylko uzgodniony zakres. Timeout: needs_recovery, bez automatycznego retry.

### Hipoteza `limit_too_small`: Limit aplikacji jest za mały przy dostępnym RAM

Wszystkie wymagane przesłanki: `load.memory_headroom=true`; `wp.plugin_attributed=false`

Dlaczego: Dostępny RAM dopuszcza rozważenie ograniczonej korekty, lecz nie dowodzi jej konieczności.

Warunkowa naprawa: Po pomiarze realnego zapotrzebowania przetestuj małą zmianę per-site.

Rollback: Przywróć poprzednie limity i ponownie oceń RSS/latencję.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

### Hipoteza `plugin_memory`: Konkretny komponent zużywa pamięć

Wszystkie wymagane przesłanki: `wp.plugin_attributed=true`

Dlaczego: Odizolowanie źródła kosztu jest bardziej celowane niż zwiększanie limitu wszystkich procesów.

Warunkowa naprawa: Przejdź do runbooka regresji wtyczki.

Rollback: Wymagana kopia i ograniczona kompensacja flagi; efekty aplikacji pozostają poza nią.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

Nie stosuj: memory_limit=-1 jako naprawa; Podniesienie limitu całej maszyny bez pomiarów

Źródła techniczne (referencje, nie archiwum treści):

- [wordpress_docs.common_errors](https://developer.wordpress.org/advanced-administration/wordpress/common-errors/)
- [php_docs.fpm](https://www.php.net/manual/en/install.fpm.configuration.php)

## maintenance — Pozostały lub zamierzony maintenance

Usunięcie maintenance podczas aktywnej aktualizacji może odsłonić niespójny kod.

Objawy: WP_MAINTENANCE. Priorytet redakcyjny: 75/100.

### Krok 1. Ustal warstwę maintenance
Odczytaj stan WordPress i tryb dostępności Plesk.

Walidacja: Wiadomo, kto wystawia komunikat.

Przy niepowodzeniu: Nie usuwaj losowego pliku .maintenance.

### Krok 2. Sprawdź aktywne zadania
Porównaj zadania Toolkit, aktualizacje, deploy i blokady.

Walidacja: Świeże potwierdzenie zakończenia zadania.

Przy niepowodzeniu: UNKNOWN nie jest zgodą na wyłączenie maintenance.

### Krok 3. Przygotuj zmianę flagi
Po kontroli spójności instalacji zaplanuj maintenance_deactivate i test funkcjonalny.

Walidacja: Poprzednia flaga oraz kontrola zdrowia objęte planem.

Przy niepowodzeniu: Nie wykonuj zmiany podczas migracji.

### Krok 4. Zabezpiecz punkt powrotu
Zachowaj poprzednią konfigurację, wyniki odczytów, zakres i kopię adekwatną do zmiany. Uzgodnij timeout i kryterium sukcesu.

Walidacja: Możliwość odtworzenia, a nie samo istnienie ZIP; obowiązują blokady i zgoda operatora.

Przy niepowodzeniu: STOP przed zapisem przy braku kopii, zgody lub możliwości weryfikacji.

### Krok 5. Sprawdź rezultat i sąsiadów
Powtórz odczyt zmienionego parametru, kontrolę HTTPS i analizę nowych logów. Oceń inne domeny współdzielące komponent.

Walidacja: Oczekiwany stan konfiguracji oraz funkcjonalność; kod 0 procesu nie wystarcza.

Przy niepowodzeniu: Znany błąd: cofaj tylko uzgodniony zakres. Timeout: needs_recovery, bez automatycznego retry.

### Hipoteza `stale_flag`: Maintenance pozostał po zakończonej pracy

Wszystkie wymagane przesłanki: `wp.maintenance_active=true`; `wp.update_running=false`; `paths.wp_layout_confirmed=true`

Dlaczego: Stan blokady nie odpowiada już wykonywanej pracy.

Warunkowa naprawa: Zatwierdź zmianę flagi maintenance z odczytem stanu przed i po.

Rollback: Kompensacja może ponownie włączyć maintenance; nie przywraca spójności plików lub bazy po aktualizacji.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

### Hipoteza `update_in_progress`: Aktualizacja nadal trwa

Wszystkie wymagane przesłanki: `wp.maintenance_active=true`; `wp.update_running=true`

Dlaczego: Blokada może celowo chronić użytkowników przed częściowym wdrożeniem.

Warunkowa naprawa: Nie naprawiaj flagi; obserwuj zakończenie lub uruchom procedurę odzyskiwania zadania.

Rollback: Nie ma zaplanowanego zapisu; brak rollbacku. Nowa zmiana wymaga własnego preimage, walidacji i zatwierdzenia.

STOP: STOP dla zdejmowania maintenance.

Nie stosuj: Wyłączanie maintenance bez sprawdzenia zadań

Źródła techniczne (referencje, nie archiwum treści):

- [wp_cli.maintenance](https://developer.wordpress.org/cli/commands/maintenance-mode/)
- [wordpress_docs.common_errors](https://developer.wordpress.org/advanced-administration/wordpress/common-errors/)

## http_503_differential — HTTP 503: wybór warstwy przyczyny

503 nie rozstrzyga pomiędzy maintenance, FPM, WAF, limitem zasobów i aplikacją.

Objawy: HTTP_503. Priorytet redakcyjny: 74/100.

### Krok 1. Ustal emitenta odpowiedzi
Sprawdź nagłówki/treść w granicach prywatności, log vhosta i ścieżkę edge → origin.

Walidacja: Wiadomo, która warstwa wystawiła 503.

Przy niepowodzeniu: Bez korelacji nie restartuj backendu.

### Krok 2. Porównaj niezależne hipotezy
Zbierz status maintenance, zadań, FPM, kolejki i logu WAF.

Walidacja: Wymagane fakty są jawne, a nie wyprowadzone z samego kodu HTTP.

Przy niepowodzeniu: Odrzuć hipotezy sprzeczne z dowodami; brak danych pozostaw UNKNOWN.

### Krok 3. Wybierz procedurę szczegółową
Przejdź do maintenance, fpm_connectivity, capacity lub waf_response dopiero po odczytach.

Walidacja: Jeden ograniczony plan zamiast zestawu przypadkowych napraw.

Przy niepowodzeniu: Przy wielu potwierdzonych przyczynach uzgodnij kolejność i osobne punkty powrotu.

### Krok 4. Sprawdź rezultat i sąsiadów
Powtórz odczyt zmienionego parametru, kontrolę HTTPS i analizę nowych logów. Oceń inne domeny współdzielące komponent.

Walidacja: Oczekiwany stan konfiguracji oraz funkcjonalność; kod 0 procesu nie wystarcza.

Przy niepowodzeniu: Znany błąd: cofaj tylko uzgodniony zakres. Timeout: needs_recovery, bez automatycznego retry.

### Hipoteza `maintenance`: Maintenance bez aktywnej aktualizacji

Wszystkie wymagane przesłanki: `wp.maintenance_active=true`; `wp.update_running=false`

Dlaczego: Dostępny odczyt wyjaśnia emitowany komunikat.

Warunkowa naprawa: Użyj procedury maintenance.

Rollback: Odtwórz tylko stan flagi; pełna aplikacja wymaga niezależnej weryfikacji.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

### Hipoteza `fpm_down`: Zatrzymany właściwy FPM

Wszystkie wymagane przesłanki: `fpm.handler_registered=true`; `fpm.service_active=false`

Dlaczego: Potwierdzony backend nie działa.

Warunkowa naprawa: Użyj procedury FPM, najpierw test konfiguracji i zakresu.

Rollback: Nie ma zaplanowanego zapisu; brak rollbacku. Nowa zmiana wymaga własnego preimage, walidacji i zatwierdzenia.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

### Hipoteza `overload`: Nasycona pula

Wszystkie wymagane przesłanki: `load.pool_saturated=true`

Dlaczego: Pula osiągnęła ograniczenie w oknie incydentu.

Warunkowa naprawa: Użyj capacity; oceń slowlog i budżet RAM.

Rollback: Nie ma zaplanowanego zapisu; brak rollbacku. Nowa zmiana wymaga własnego preimage, walidacji i zatwierdzenia.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

Nie stosuj: 503 = restart; 503 = wyłącz WAF

Źródła techniczne (referencje, nie archiwum treści):

- [wordpress_docs.common_errors](https://developer.wordpress.org/advanced-administration/wordpress/common-errors/)
- [plesk_docs.logs](https://docs.plesk.com/en-US/obsidian/administrator-guide/server-administration/monitoring-system-and-mail-server-logs.80012/)

## database_connection — Baza: transport, endpoint czy uwierzytelnienie

Naprawa tabel nie naprawia hasła, DNS bazy ani niedziałającego socketu.

Objawy: DB_CONNECTION, DB_ACCESS_DENIED. Priorytet redakcyjny: 93/100.

### Krok 1. Odczytaj bez sekretów
Porównaj DB_HOST, port/socket, nazwę bazy i rolę użytkownika lokalnie.

Walidacja: Endpoint i uprawniony zakres; DB_PASSWORD nigdy w raporcie.

Przy niepowodzeniu: Nie eksportuj pełnego wp-config ani zmiennych środowiskowych.

### Krok 2. Rozdziel warstwy
Sprawdź transport, a następnie uwierzytelnienie i grants.

Walidacja: Connect refused, timeout i access denied mają oddzielne ścieżki.

Przy niepowodzeniu: Nie resetuj hasła używanego przez inne aplikacje.

### Krok 3. Napraw pojedynczy czynnik
Skoryguj potwierdzony endpoint lub poświadczenie przez zaufany mechanizm; usługę współdzieloną traktuj osobno.

Walidacja: Minimalny dostęp działa dla tej bazy.

Przy niepowodzeniu: Nie uruchamiaj wp db repair przy problemie transportu.

### Krok 4. Zabezpiecz punkt powrotu
Zachowaj poprzednią konfigurację, wyniki odczytów, zakres i kopię adekwatną do zmiany. Uzgodnij timeout i kryterium sukcesu.

Walidacja: Możliwość odtworzenia, a nie samo istnienie ZIP; obowiązują blokady i zgoda operatora.

Przy niepowodzeniu: STOP przed zapisem przy braku kopii, zgody lub możliwości weryfikacji.

### Krok 5. Sprawdź rezultat i sąsiadów
Powtórz odczyt zmienionego parametru, kontrolę HTTPS i analizę nowych logów. Oceń inne domeny współdzielące komponent.

Walidacja: Oczekiwany stan konfiguracji oraz funkcjonalność; kod 0 procesu nie wystarcza.

Przy niepowodzeniu: Znany błąd: cofaj tylko uzgodniony zakres. Timeout: needs_recovery, bez automatycznego retry.

### Hipoteza `wrong_host`: Nieprawidłowy endpoint

Wszystkie wymagane przesłanki: `db.endpoint_matches=false`

Dlaczego: Aplikacja kieruje połączenia w inne miejsce.

Warunkowa naprawa: Skoryguj endpoint per-site po kontroli poprzedniej konfiguracji.

Rollback: Przywróć poprzedni parametr przy braku driftu, bez ujawnienia sekretu.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

### Hipoteza `auth_failed`: Serwer odpowiada, ale odrzuca dostęp

Wszystkie wymagane przesłanki: `db.reachable=true`; `db.auth_ok=false`; `db.endpoint_matches=true`

Dlaczego: Transport działa, problem dotyczy konta/uprawnień.

Warunkowa naprawa: Uzgodnij grants/sekret dla konkretnej aplikacji, sprawdź innych konsumentów tego konta.

Rollback: Cofnięcie rotacji wymaga zgodnej rotacji wszystkich konsumentów; samo przywrócenie pliku nie wystarczy.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

### Hipoteza `service_unreachable`: Właściwy serwer nie odpowiada

Wszystkie wymagane przesłanki: `db.reachable=false`; `db.endpoint_matches=true`

Dlaczego: Brak dostępu poprzedza działanie zapytań SQL.

Warunkowa naprawa: Zbadaj usługę, socket, sieć i storage bez naprawiania tabel.

Rollback: Nie ma zaplanowanego zapisu; brak rollbacku. Nowa zmiana wymaga własnego preimage, walidacji i zatwierdzenia.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

Nie stosuj: Reset wszystkich haseł; wp db repair na błąd połączenia; Restart wspólnej bazy bez zgody

Źródła techniczne (referencje, nie archiwum treści):

- [wordpress_docs.common_errors](https://developer.wordpress.org/advanced-administration/wordpress/common-errors/)
- [wp_cli.db_check](https://developer.wordpress.org/cli/commands/db/check/)

## database_integrity — Uszkodzenie tabel i odzyskiwanie danych

Najpierw ustal silnik tabel i zabezpiecz dane. Uniwersalne REPAIR nie jest bezpiecznym założeniem.

Objawy: DB_TABLE_CORRUPT. Priorytet redakcyjny: 100/100.

### Krok 1. Zabezpiecz dowody
Wstrzymaj nowe zmiany w aplikacji zgodnie z procedurą; zachowaj logi, backup i stan storage.

Walidacja: Kopia adekwatna do sposobu odzyskiwania, bez nadpisania jedynej kopii.

Przy niepowodzeniu: STOP przy błędach urządzenia lub braku sprawnego storage.

### Krok 2. Potwierdź tabelę i silnik
Odczytaj silnik, komunikat kontroli i zakres uszkodzenia. Zaplanuj koszt kontrolnych zapytań.

Walidacja: Rozróżnienie MyISAM/InnoDB oraz faktyczne uszkodzenie.

Przy niepowodzeniu: Nie uruchamiaj ciężkiego check bez oceny blokad.

### Krok 3. Wybierz odzyskiwanie
Najpierw próbne odtworzenie na staging; dobierz procedurę do silnika i celu RPO/RTO.

Walidacja: Odtworzona spójność aplikacji i akceptowalna utrata danych.

Przy niepowodzeniu: Ręczny przegląd obowiązkowy; brak automatycznego repair wszystkich tabel.

### Krok 4. Sprawdź rezultat i sąsiadów
Powtórz odczyt zmienionego parametru, kontrolę HTTPS i analizę nowych logów. Oceń inne domeny współdzielące komponent.

Walidacja: Oczekiwany stan konfiguracji oraz funkcjonalność; kod 0 procesu nie wystarcza.

Przy niepowodzeniu: Znany błąd: cofaj tylko uzgodniony zakres. Timeout: needs_recovery, bez automatycznego retry.

### Hipoteza `myisam`: Potwierdzony przypadek MyISAM z kopią

Wszystkie wymagane przesłanki: `db.corruption_confirmed=true`; `db.myisam=true`; `backup.restore_tested=true`

Dlaczego: Metoda naprawy zależy od silnika, a kopia ogranicza utratę danych.

Warunkowa naprawa: DBA/operator testuje właściwą procedurę na kopii przed produkcją.

Rollback: Rollback oznacza kontrolowane odtworzenie kopii; operacja naprawy tabel może być nieodwracalna.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

### Hipoteza `innodb_or_other`: Uszkodzenie nie dotyczy MyISAM

Wszystkie wymagane przesłanki: `db.corruption_confirmed=true`; `db.myisam=false`

Dlaczego: Nie wolno przenieść procedury MyISAM na inny silnik.

Warunkowa naprawa: Eskaluj do procedury silnika; odtwarzanie, eksport awaryjny lub replika według zbadanej sytuacji.

Rollback: Plan danych obejmuje RPO i nowy punkt powrotu; nie zakładaj, że odtworzenie plików tabel jest wystarczające.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

Nie stosuj: Automatyczne REPAIR wszystkich tabel; Nadpisanie jedynego backupu

Źródła techniczne (referencje, nie archiwum treści):

- [wp_cli.db_check](https://developer.wordpress.org/cli/commands/db/check/)
- [wordpress_docs.troubleshooting](https://wordpress.org/documentation/article/faq-troubleshooting/)

## storage — Brak miejsca, inode i quota

Pełny dysk, wyczerpane inode i quota to oddzielne przyczyny, a kasowanie danych może zniszczyć dowody.

Objawy: DISK_FULL. Priorytet redakcyjny: 99/100.

### Krok 1. Ustal mount
Powiąż ścieżkę błędu z mountem i subskrypcją. Sprawdź read-only i I/O.

Walidacja: Nie myl pojemności hosta z quota użytkownika.

Przy niepowodzeniu: STOP przy błędzie storage.

### Krok 2. Zmierz trzy limity
Odczytaj bajty, inode i quota; sklasyfikuj rodzaj ograniczenia.

Walidacja: Jawna przyczyna braku zapisu.

Przy niepowodzeniu: Nie uruchamiaj aktualizacji ani restore na zapełnionym storage.

### Krok 3. Przygotuj bezpieczne miejsce
Operator może rozszerzyć zasób albo przenieść wyłącznie zatwierdzone, odtwarzalne pliki zgodnie z retencją.

Walidacja: Nie usuwa danych DB, jedynego backupu i aktywnych plików aplikacji.

Przy niepowodzeniu: Usunięcie pliku nie ma automatycznego undo; preferuj zachowanie kopii.

### Krok 4. Sprawdź rezultat i sąsiadów
Powtórz odczyt zmienionego parametru, kontrolę HTTPS i analizę nowych logów. Oceń inne domeny współdzielące komponent.

Walidacja: Oczekiwany stan konfiguracji oraz funkcjonalność; kod 0 procesu nie wystarcza.

Przy niepowodzeniu: Znany błąd: cofaj tylko uzgodniony zakres. Timeout: needs_recovery, bez automatycznego retry.

### Hipoteza `bytes`: Wyczerpano miejsce

Wszystkie wymagane przesłanki: `storage.bytes_exhausted=true`

Dlaczego: System plików nie ma przestrzeni na zapis.

Warunkowa naprawa: Rozszerz zasób lub zastosuj zatwierdzoną retencję po identyfikacji plików.

Rollback: Zachowaj przeniesione pliki i manifest; usunięcie wymaga kopii.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

### Hipoteza `inodes`: Wyczerpano inode

Wszystkie wymagane przesłanki: `storage.inodes_exhausted=true`

Dlaczego: Duża liczba małych plików blokuje zapis mimo wolnych bajtów.

Warunkowa naprawa: Zidentyfikuj właściciela i bezpieczną retencję konkretnego cache/session spool.

Rollback: Nie kasuj współdzielonego cache; zachowaj zakres i procedurę odtworzenia.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

### Hipoteza `quota`: Przekroczona quota

Wszystkie wymagane przesłanki: `storage.quota_exceeded=true`

Dlaczego: Ograniczenie dotyczy konta, nie całego serwera.

Warunkowa naprawa: Uzgodnij zmianę limitu lub retencję właściciela subskrypcji.

Rollback: Przywrócenie niższego limitu może ponownie blokować zapis; najpierw oceń zużycie.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

Nie stosuj: rm -rf na logach/backupach; Usuwanie plików silnika bazy; Kopia na ten sam pełny wolumen

Źródła techniczne (referencje, nie archiwum treści):

- [plesk_docs.logs](https://docs.plesk.com/en-US/obsidian/administrator-guide/server-administration/monitoring-system-and-mail-server-logs.80012/)
- [plesk_docs.repair_fs](https://docs.plesk.com/en-US/obsidian/administrator-guide/plesk-administration/plesk-repair-utility/plesk-repair-utility-file-system.75675/)

## permissions — Uprawnienia, ACL, MAC i open_basedir

chmod 777 i rekursywny chown nie rozpoznają przyczyny i naruszają izolację kont.

Objawy: PERMISSION_DENIED, OPEN_BASEDIR. Priorytet redakcyjny: 89/100.

### Krok 1. Ustal proces i plik
Sprawdź rzeczywisty UID/GID procesu i komponenty ścieżki.

Walidacja: Wiadomo, który proces potrzebuje jakiej operacji.

Przy niepowodzeniu: Nie wnioskuj użytkownika systemowego z loginu WordPress.

### Krok 2. Rozdziel mechanizmy
Oceń POSIX, ACL, SELinux/AppArmor i open_basedir; sprawdź też reguły dostępu HTTP.

Walidacja: Konkretny mechanizm odrzucający operację.

Przy niepowodzeniu: UNKNOWN nie uzasadnia wyłączenia zabezpieczeń.

### Krok 3. Zastosuj minimum
Zachowaj tryb, UID/GID, ACL i etykiety. Popraw tylko potwierdzony zasób/parametr przez właściwy mechanizm.

Walidacja: Najmniejsze potrzebne uprawnienia bez dostępu innych tenantów.

Przy niepowodzeniu: STOP przy symlinku poza zakres lub nieoczekiwanym właścicielu.

### Krok 4. Zabezpiecz punkt powrotu
Zachowaj poprzednią konfigurację, wyniki odczytów, zakres i kopię adekwatną do zmiany. Uzgodnij timeout i kryterium sukcesu.

Walidacja: Możliwość odtworzenia, a nie samo istnienie ZIP; obowiązują blokady i zgoda operatora.

Przy niepowodzeniu: STOP przed zapisem przy braku kopii, zgody lub możliwości weryfikacji.

### Krok 5. Sprawdź rezultat i sąsiadów
Powtórz odczyt zmienionego parametru, kontrolę HTTPS i analizę nowych logów. Oceń inne domeny współdzielące komponent.

Walidacja: Oczekiwany stan konfiguracji oraz funkcjonalność; kod 0 procesu nie wystarcza.

Przy niepowodzeniu: Znany błąd: cofaj tylko uzgodniony zakres. Timeout: needs_recovery, bez automatycznego retry.

### Hipoteza `posix_acl`: Brak prawa przejścia/odczytu

Wszystkie wymagane przesłanki: `paths.current_exists=true`; `paths.access_ok=false`; `security.mac_denial=false`; `security.open_basedir_denial=false`

Dlaczego: Inne mechanizmy zostały osobno sprawdzone; problem wskazuje prawa plikowe.

Warunkowa naprawa: Popraw dokładny zasób po zapisaniu pełnego preimage praw.

Rollback: Odtwórz UID/GID, mode i ACL tylko przy zgodnym inode/ścieżce; sprawdź brak obcej zmiany.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

### Hipoteza `mac`: Potwierdzona blokada MAC

Wszystkie wymagane przesłanki: `security.mac_denial=true`

Dlaczego: Uprawnienia POSIX mogą być poprawne, a polityka nadal odrzuca dostęp.

Warunkowa naprawa: Skoryguj zgodną z aplikacją etykietę/politykę w minimalnym zakresie.

Rollback: Zachowaj i odtwórz poprzednią etykietę/regułę; nie przełączaj całego systemu w permissive.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

### Hipoteza `basedir`: Ograniczenie open_basedir

Wszystkie wymagane przesłanki: `security.open_basedir_denial=true`; `paths.inside_subscription=true`

Dlaczego: Wymagana ścieżka jest legalna dla konta, lecz poza limitem aplikacji.

Warunkowa naprawa: Dostosuj per-site do minimalnych wymaganych katalogów po przeglądzie.

Rollback: Przywróć poprzedni limit i przetestuj aplikację.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

Nie stosuj: chmod 777; chown -R całej subskrypcji; Wyłączenie SELinux/WAF globalnie

Źródła techniczne (referencje, nie archiwum treści):

- [wordpress_docs.hardening](https://developer.wordpress.org/advanced-administration/security/hardening/)
- [plesk_docs.repair_fs](https://docs.plesk.com/en-US/obsidian/administrator-guide/plesk-administration/plesk-repair-utility/plesk-repair-utility-file-system.75675/)

## waf_response — WAF: przekroczony limit response body

Zbyt duża odpowiedź może być legalna lub wynikać z błędnego kodu. Request body i response body mają inne limity.

Objawy: WAF_RESPONSE_TOO_LARGE. Priorytet redakcyjny: 82/100.

### Krok 1. Potwierdź transakcję
Odczytaj audit ID, fazę, domenę, URI i wielkość odpowiedzi bez payloadów osobowych.

Walidacja: Ten sam request i konkretny limit.

Przy niepowodzeniu: Nie wyłączaj WAF na podstawie samego 503.

### Krok 2. Sprawdź legalność i źródło rozmiaru
Odtwórz bezpiecznie na staging; sprawdź zapętlony debug lub nadmiar danych aplikacji.

Walidacja: Odpowiedź jest potrzebna i rozmiar uzasadniony.

Przy niepowodzeniu: Podejrzany ruch zachowaj do analizy bezpieczeństwa.

### Krok 3. Wybierz najmniejszą zmianę
Preferuj korektę aplikacji; wyjątek/limit WAF tylko per-site w obsługiwanym zakresie i z terminem wygaśnięcia.

Walidacja: Ochrona reszty ruchu działa.

Przy niepowodzeniu: Nie wykonuj automatycznej modyfikacji ID/reguł w tej wersji.

### Krok 4. Zabezpiecz punkt powrotu
Zachowaj poprzednią konfigurację, wyniki odczytów, zakres i kopię adekwatną do zmiany. Uzgodnij timeout i kryterium sukcesu.

Walidacja: Możliwość odtworzenia, a nie samo istnienie ZIP; obowiązują blokady i zgoda operatora.

Przy niepowodzeniu: STOP przed zapisem przy braku kopii, zgody lub możliwości weryfikacji.

### Krok 5. Sprawdź rezultat i sąsiadów
Powtórz odczyt zmienionego parametru, kontrolę HTTPS i analizę nowych logów. Oceń inne domeny współdzielące komponent.

Walidacja: Oczekiwany stan konfiguracji oraz funkcjonalność; kod 0 procesu nie wystarcza.

Przy niepowodzeniu: Znany błąd: cofaj tylko uzgodniony zakres. Timeout: needs_recovery, bez automatycznego retry.

### Hipoteza `legitimate_large_response`: Legalna odpowiedź przekracza limit

Wszystkie wymagane przesłanki: `waf.limit_hit=true`; `waf.false_positive=true`; `waf.scoped_exception=true`

Dlaczego: Trzy warunki ograniczają ryzyko niepotrzebnego rozluźnienia zapory.

Warunkowa naprawa: Ręczny przegląd najmniejszego limitu/wyjątku lub zmniejszenie odpowiedzi.

Rollback: Odtwórz poprzedni limit/wyjątek; zweryfikuj usunięcie tymczasowego wyjątku i test ochrony.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

### Hipoteza `unknown_payload`: Nie potwierdzono false positive

Wszystkie wymagane przesłanki: `waf.limit_hit=true`; `waf.false_positive=false`

Dlaczego: Zapora może prawidłowo chronić witrynę.

Warunkowa naprawa: Nie osłabiaj ochrony; analiza aplikacji i bezpieczeństwa.

Rollback: Nie ma zaplanowanego zapisu; brak rollbacku. Nowa zmiana wymaga własnego preimage, walidacji i zatwierdzenia.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

Nie stosuj: Wyłączenie całej zapory; Zmiana request limit na błąd response

Źródła techniczne (referencje, nie archiwum treści):

- [plesk_docs.modsecurity](https://docs.plesk.com/en-US/obsidian/administrator-guide/server-administration/web-application-firewall-modsecurity.73383/)

## waf_block — 403 i blokada reguły WAF

403 może pochodzić z WAF, aplikacji albo uprawnień; najpierw ustal emitenta.

Objawy: WAF_BLOCK, HTTP_403. Priorytet redakcyjny: 81/100.

### Krok 1. Znajdź emitenta
Powiąż kod HTTP z audit ID WAF lub logiem odmowy Apache/aplikacji.

Walidacja: Konkretny mechanizm i reguła.

Przy niepowodzeniu: Nie zakładaj, że każdy 403 to ModSecurity.

### Krok 2. Oceń poprawność blokady
Odtwórz minimalne legalne żądanie na staging, bez ruchu atakującego produkcję.

Walidacja: Przejrzany false positive oraz zakres wyjątku.

Przy niepowodzeniu: Brak potwierdzenia: pozostaw ochronę.

### Krok 3. Ogranicz wyjątek
Ręcznie zatwierdź host/URI/ID i czas życia; utrzymaj resztę reguł.

Walidacja: Test poprawnego żądania i niezależny test ochrony.

Przy niepowodzeniu: STOP przy braku możliwości ograniczenia wyjątku.

### Krok 4. Zabezpiecz punkt powrotu
Zachowaj poprzednią konfigurację, wyniki odczytów, zakres i kopię adekwatną do zmiany. Uzgodnij timeout i kryterium sukcesu.

Walidacja: Możliwość odtworzenia, a nie samo istnienie ZIP; obowiązują blokady i zgoda operatora.

Przy niepowodzeniu: STOP przed zapisem przy braku kopii, zgody lub możliwości weryfikacji.

### Krok 5. Sprawdź rezultat i sąsiadów
Powtórz odczyt zmienionego parametru, kontrolę HTTPS i analizę nowych logów. Oceń inne domeny współdzielące komponent.

Walidacja: Oczekiwany stan konfiguracji oraz funkcjonalność; kod 0 procesu nie wystarcza.

Przy niepowodzeniu: Znany błąd: cofaj tylko uzgodniony zakres. Timeout: needs_recovery, bez automatycznego retry.

### Hipoteza `false_positive`: Potwierdzony false positive możliwy do ograniczenia

Wszystkie wymagane przesłanki: `waf.false_positive=true`; `waf.scoped_exception=true`

Dlaczego: Wyjątek może być mniejszy niż całkowite wyłączenie ochrony.

Warunkowa naprawa: Zastosuj ręczną procedurę per-site po przeglądzie konfiguracji WAF.

Rollback: Usuń konkretny wyjątek lub odtwórz preimage; nie resetuj całego rulesetu.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

### Hipoteza `valid_block`: Blokada nie jest false positive

Wszystkie wymagane przesłanki: `waf.false_positive=false`

Dlaczego: Brak powodu do rozluźnienia ochrony.

Warunkowa naprawa: Kontynuuj analizę ruchu/aplikacji zamiast naprawiać zabezpieczenie.

Rollback: Nie ma zaplanowanego zapisu; brak rollbacku. Nowa zmiana wymaga własnego preimage, walidacji i zatwierdzenia.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

Nie stosuj: Automatyczne DetectionOnly na serwerze; Traktowanie 403 jako zgody na wyłączenie WAF

Źródła techniczne (referencje, nie archiwum treści):

- [plesk_docs.modsecurity](https://docs.plesk.com/en-US/obsidian/administrator-guide/server-administration/web-application-firewall-modsecurity.73383/)
- [wordpress_docs.hardening](https://developer.wordpress.org/advanced-administration/security/hardening/)

## toolkit — BROKEN: rejestr Toolkit czy uszkodzona aplikacja

Stan BROKEN nie uzasadnia kasowania rekordów SQLite ani naprawiania przypadkowej instancji.

Objawy: WP_TOOLKIT_BROKEN. Priorytet redakcyjny: 80/100.

### Krok 1. Potwierdź instancję
Porównaj ID, URL, ścieżkę, właściciela i subskrypcję.

Walidacja: Jednoznaczny cel, który nadal istnieje.

Przy niepowodzeniu: STOP przy ID związanym z inną domeną.

### Krok 2. Sprawdź pliki i bootstrap
Oceń katalog, konfigurację PHP i bezpieczny test aplikacji.

Walidacja: Rozdzielenie problemu plików/PHP od metadanych.

Przy niepowodzeniu: Nie uruchamiaj całego WordPress jako root.

### Krok 3. Wybierz obsługiwany mechanizm
Dla samych metadanych użyj wspieranej funkcji ponownego odczytu/skanowania po sprawdzeniu pomocy i zakresu.

Walidacja: Nowy odczyt odpowiada rzeczywistej instalacji.

Przy niepowodzeniu: Nie zgaduj komendy repair_instance ani security_scan.

### Krok 4. Zabezpiecz punkt powrotu
Zachowaj poprzednią konfigurację, wyniki odczytów, zakres i kopię adekwatną do zmiany. Uzgodnij timeout i kryterium sukcesu.

Walidacja: Możliwość odtworzenia, a nie samo istnienie ZIP; obowiązują blokady i zgoda operatora.

Przy niepowodzeniu: STOP przed zapisem przy braku kopii, zgody lub możliwości weryfikacji.

### Krok 5. Sprawdź rezultat i sąsiadów
Powtórz odczyt zmienionego parametru, kontrolę HTTPS i analizę nowych logów. Oceń inne domeny współdzielące komponent.

Walidacja: Oczekiwany stan konfiguracji oraz funkcjonalność; kod 0 procesu nie wystarcza.

Przy niepowodzeniu: Znany błąd: cofaj tylko uzgodniony zakres. Timeout: needs_recovery, bez automatycznego retry.

### Hipoteza `stale_metadata`: Aplikacja działa, metadane są stare

Wszystkie wymagane przesłanki: `toolkit.instance_matches=true`; `toolkit.metadata_stale=true`; `http.health_verified=true`

Dlaczego: Przy sprawnej aplikacji problem może dotyczyć wyłącznie rejestru.

Warunkowa naprawa: Operator wybiera udokumentowane odświeżenie/ponowne wykrycie bez usuwania danych.

Rollback: Zachowaj eksport metadanych; nie odtwarzaj na ślepo całej bazy Toolkit.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

### Hipoteza `files_missing`: Pliki aplikacji nie odpowiadają rejestrowi

Wszystkie wymagane przesłanki: `paths.wp_layout_confirmed=false`

Dlaczego: Odświeżenie metadanych nie odtworzy kodu.

Warunkowa naprawa: Przejdź do document_root / backup restore po wyjaśnieniu mapowania.

Rollback: Nie ma zaplanowanego zapisu; brak rollbacku. Nowa zmiana wymaga własnego preimage, walidacji i zatwierdzenia.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

Nie stosuj: Kasowanie rekordów SQLite Toolkit; Przejęcie uprawnień z odkrytego ID

Źródła techniczne (referencje, nie archiwum treści):

- [kb.toolkit_broken](https://support.plesk.com/hc/en-us/articles/12377061031063-WordPress-instances-marked-as-broken-in-Plesk-WP-Toolkit-has-found-WordPress-files-at-the-following-path)
- [plesk_docs.wp_toolkit](https://docs.plesk.com/en-US/obsidian/administrator-guide/website-management/wp-toolkit.73391/)

## integrity — Checksum mismatch i dowody integralności

Brak dostępu do serwera checksum jest brakiem weryfikacji, nie dowodem infekcji.

Objawy: CHECKSUM_MISMATCH. Priorytet redakcyjny: 97/100.

### Krok 1. Ustal wersję i manifest
Zweryfikuj pochodzenie manifestu, locale i wersję. Offline wymaga uprzednio zaufanego materiału.

Walidacja: Wiarygodny wzorzec do porównania.

Przy niepowodzeniu: Brak manifestu: UNKNOWN, nie automatyczny reinstall.

### Krok 2. Zachowaj pliki dowodowe
Odczytaj sumy i metadane; nie nadpisuj niezgodnych plików przed analizą.

Walidacja: Powtarzalny mismatch i zachowane dowody.

Przy niepowodzeniu: STOP przed czyszczeniem logów.

### Krok 3. Rozróżnij deploy i incydent
Porównaj artefakt wydania z rzeczywistymi plikami; przejrzyj użytkowników, wtyczki i persistence w odrębnej procedurze.

Walidacja: Zmiana zamierzona lub plan obsługi incydentu.

Przy niepowodzeniu: Nie deklaruj usunięcia infekcji po reinstalacji core.

### Krok 4. Zabezpiecz punkt powrotu
Zachowaj poprzednią konfigurację, wyniki odczytów, zakres i kopię adekwatną do zmiany. Uzgodnij timeout i kryterium sukcesu.

Walidacja: Możliwość odtworzenia, a nie samo istnienie ZIP; obowiązują blokady i zgoda operatora.

Przy niepowodzeniu: STOP przed zapisem przy braku kopii, zgody lub możliwości weryfikacji.

### Krok 5. Sprawdź rezultat i sąsiadów
Powtórz odczyt zmienionego parametru, kontrolę HTTPS i analizę nowych logów. Oceń inne domeny współdzielące komponent.

Walidacja: Oczekiwany stan konfiguracji oraz funkcjonalność; kod 0 procesu nie wystarcza.

Przy niepowodzeniu: Znany błąd: cofaj tylko uzgodniony zakres. Timeout: needs_recovery, bez automatycznego retry.

### Hipoteza `unplanned_change`: Potwierdzona nieplanowana niezgodność

Wszystkie wymagane przesłanki: `integrity.manifest_trusted=true`; `integrity.mismatch_reproduced=true`; `integrity.intentional_change=false`

Dlaczego: Potwierdzono różnicę względem zaufanego wzorca; nie dowiedziono jeszcze przyczyny.

Warunkowa naprawa: Zabezpiecz incydent i przetestuj odtworzenie z zaufanego źródła na staging.

Rollback: Restore musi obejmować właściwe dane i konta; nie cofaj dowodów ani nie nadpisuj ich jedynych kopii.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

### Hipoteza `planned_change`: Zmiana jest częścią zatwierdzonego wdrożenia

Wszystkie wymagane przesłanki: `integrity.manifest_trusted=true`; `integrity.mismatch_reproduced=true`; `integrity.intentional_change=true`

Dlaczego: Porównanie z upstream nie zastępuje kontroli własnego artefaktu.

Warunkowa naprawa: Oceń zasadność modyfikacji core i prowadź osobny manifest wydania.

Rollback: Nie ma zaplanowanego zapisu; brak rollbacku. Nowa zmiana wymaga własnego preimage, walidacji i zatwierdzenia.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

Nie stosuj: Brak sieci = infekcja; Reinstall jako uniwersalne usunięcie malware

Źródła techniczne (referencje, nie archiwum treści):

- [wp_cli.core_checksums](https://developer.wordpress.org/cli/commands/core/verify-checksums/)
- [wordpress_docs.hardening](https://developer.wordpress.org/advanced-administration/security/hardening/)

## tls — TLS: nazwa, czas i łańcuch

Wyłączenie weryfikacji certyfikatu ukrywa błąd zamiast go naprawiać.

Objawy: SSL_HANDSHAKE. Priorytet redakcyjny: 78/100.

### Krok 1. Sprawdź dokładny host
Odczytaj certyfikat dla właściwego SNI i porównaj SAN.

Walidacja: Nie badaj wyłącznie domyślnego certyfikatu IP.

Przy niepowodzeniu: Brak właściwego certyfikatu: zbadaj przypisanie Plesk.

### Krok 2. Sprawdź czas i zaufanie
Porównaj zegar, ważność i łańcuch intermediates z CA klienta.

Walidacja: Konkretny powód odrzucenia TLS.

Przy niepowodzeniu: Nigdy verify=False ani --insecure.

### Krok 3. Zmień minimalny element
Po backupie i sprawdzeniu klienta odnowień skoryguj przypisanie/łańcuch/certyfikat.

Walidacja: HTTPS działa z włączoną weryfikacją.

Przy niepowodzeniu: Nie odnawiaj wszystkich domen w pętli.

### Krok 4. Zabezpiecz punkt powrotu
Zachowaj poprzednią konfigurację, wyniki odczytów, zakres i kopię adekwatną do zmiany. Uzgodnij timeout i kryterium sukcesu.

Walidacja: Możliwość odtworzenia, a nie samo istnienie ZIP; obowiązują blokady i zgoda operatora.

Przy niepowodzeniu: STOP przed zapisem przy braku kopii, zgody lub możliwości weryfikacji.

### Krok 5. Sprawdź rezultat i sąsiadów
Powtórz odczyt zmienionego parametru, kontrolę HTTPS i analizę nowych logów. Oceń inne domeny współdzielące komponent.

Walidacja: Oczekiwany stan konfiguracji oraz funkcjonalność; kod 0 procesu nie wystarcza.

Przy niepowodzeniu: Znany błąd: cofaj tylko uzgodniony zakres. Timeout: needs_recovery, bez automatycznego retry.

### Hipoteza `wrong_sni`: Certyfikat nie pasuje do nazwy

Wszystkie wymagane przesłanki: `tls.name_matches=false`

Dlaczego: Weryfikacja nazwy odrzuca odpowiedź niezależnie od dostępności aplikacji.

Warunkowa naprawa: Popraw przypisanie certyfikatu dla konkretnego vhosta.

Rollback: Zachowaj wcześniejsze przypisanie i certyfikat; rollback nie oznacza powrotu do wygasłego certyfikatu jako zdrowego.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

### Hipoteza `expired`: Błędny czas lub ważność

Wszystkie wymagane przesłanki: `tls.time_valid=false`

Dlaczego: Należy rozdzielić awarię zegara i wygaśnięcie certyfikatu.

Warunkowa naprawa: Skoryguj potwierdzony czynnik; sprawdź mechanizm odnawiania.

Rollback: Zmiana zegara ma szeroki wpływ; wymaga osobnej procedury infrastruktury.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

### Hipoteza `chain`: Niepoprawny łańcuch zaufania

Wszystkie wymagane przesłanki: `tls.name_matches=true`; `tls.time_valid=true`; `tls.chain_valid=false`

Dlaczego: Nazwa i czas są poprawne, brakuje zgodnego łańcucha/CA.

Warunkowa naprawa: Dostarcz prawidłowe intermediates lub popraw zaufanie właściwego klienta.

Rollback: Przywróć poprzedni bundle tylko po kontroli wpływu i bezpieczeństwa.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

Nie stosuj: Wyłączenie TLS verification; Test IP bez SNI jako dowód domeny

Źródła techniczne (referencje, nie archiwum treści):

- [plesk_docs.logs](https://docs.plesk.com/en-US/obsidian/administrator-guide/server-administration/monitoring-system-and-mail-server-logs.80012/)

## redirects — Pętla przekierowań i mapowanie URL

home i siteurl mogą celowo być różne. Pętla może powstawać między edge, Plesk i WordPress.

Objawy: REDIRECT_LOOP. Priorytet redakcyjny: 73/100.

### Krok 1. Zapisz ograniczony łańcuch
Odczytaj odpowiedzi Location z limitem liczby kroków i listą hostów.

Walidacja: Powtarzający się cykl, bez cookies i sekretów.

Przy niepowodzeniu: Nie podążaj za niezatwierdzonym hostem.

### Krok 2. Porównaj warstwy
Sprawdź home/siteurl, stałe nadpisujące DB, SEO redirect, HTTPS i zaufanie nagłówkom proxy.

Walidacja: Zidentyfikowane dwie sprzeczne decyzje.

Przy niepowodzeniu: Nie ustawiaj home=siteurl bez poznania układu core.

### Krok 3. Skoryguj jeden przełącznik
Usuń potwierdzoną sprzeczność w najmniejszym zakresie; unikaj masowego search-replace.

Walidacja: Brak cyklu i poprawne logowanie.

Przy niepowodzeniu: Jeśli zmiana dotyka serializowanych danych, wymaga osobnego planu i kopii.

### Krok 4. Zabezpiecz punkt powrotu
Zachowaj poprzednią konfigurację, wyniki odczytów, zakres i kopię adekwatną do zmiany. Uzgodnij timeout i kryterium sukcesu.

Walidacja: Możliwość odtworzenia, a nie samo istnienie ZIP; obowiązują blokady i zgoda operatora.

Przy niepowodzeniu: STOP przed zapisem przy braku kopii, zgody lub możliwości weryfikacji.

### Krok 5. Sprawdź rezultat i sąsiadów
Powtórz odczyt zmienionego parametru, kontrolę HTTPS i analizę nowych logów. Oceń inne domeny współdzielące komponent.

Walidacja: Oczekiwany stan konfiguracji oraz funkcjonalność; kod 0 procesu nie wystarcza.

Przy niepowodzeniu: Znany błąd: cofaj tylko uzgodniony zakres. Timeout: needs_recovery, bez automatycznego retry.

### Hipoteza `proxy_scheme`: Proxy i aplikacja nie zgadzają się co do HTTPS

Wszystkie wymagane przesłanki: `url.loop_reproduced=true`; `url.proxy_https_consistent=false`

Dlaczego: Sprzeczny schemat powoduje powtarzane przekierowania.

Warunkowa naprawa: Popraw zaufaną konfigurację schematu jednej warstwy.

Rollback: Zachowaj poprzedni parametr; porównaj przed cofnięciem i przetestuj logowanie.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

### Hipoteza `wrong_urls`: URL nie odpowiada zamierzonemu układowi

Wszystkie wymagane przesłanki: `url.loop_reproduced=true`; `url.home_siteurl_correct=false`

Dlaczego: Znana mapa aplikacji pozwala rozpoznać błędny URL.

Warunkowa naprawa: Skoryguj tylko potwierdzoną opcję lub stałą, bez globalnego replace.

Rollback: Zapisz stare home/siteurl i źródło nadpisania; rollback tylko przy zgodnym stanie.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

Nie stosuj: Automatyczne home=siteurl; Search-replace wszystkich tabel jako pierwsza próba

Źródła techniczne (referencje, nie archiwum treści):

- [wordpress_docs.wp_config](https://developer.wordpress.org/advanced-administration/wordpress/wp-config/)
- [wordpress_docs.own_directory](https://developer.wordpress.org/advanced-administration/server/wordpress-in-directory/)

## cron — Zadania WordPress i alternatywny scheduler

Uruchomienie zaległego zadania może wysłać wiadomości, pobrać płatność lub zmienić dane.

Objawy: CRON_FAILURE. Priorytet redakcyjny: 65/100.

### Krok 1. Odczytaj harmonogram
Zidentyfikuj konkretne zdarzenie, flagę pseudo-cron i zadanie systemowe.

Walidacja: Właściwa instalacja, użytkownik i PHP.

Przy niepowodzeniu: Nie uruchamiaj wszystkich eventów w celu testu.

### Krok 2. Sprawdź ostatni wynik
Porównaj dziennik zadania z błędem aplikacji i blokadami.

Walidacja: Świeży sukces albo powtarzalny błąd.

Przy niepowodzeniu: Sama obecność wpisu crontab nie oznacza działania.

### Krok 3. Zaproponuj ograniczoną naprawę
Napraw brakujący scheduler albo kod konkretnego zadania na staging, unikając duplikatów.

Walidacja: Jedna ścieżka wywołań bez podwójnego wykonania.

Przy niepowodzeniu: Rerun operacji biznesowej wymaga osobnej oceny idempotencji.

### Krok 4. Zabezpiecz punkt powrotu
Zachowaj poprzednią konfigurację, wyniki odczytów, zakres i kopię adekwatną do zmiany. Uzgodnij timeout i kryterium sukcesu.

Walidacja: Możliwość odtworzenia, a nie samo istnienie ZIP; obowiązują blokady i zgoda operatora.

Przy niepowodzeniu: STOP przed zapisem przy braku kopii, zgody lub możliwości weryfikacji.

### Krok 5. Sprawdź rezultat i sąsiadów
Powtórz odczyt zmienionego parametru, kontrolę HTTPS i analizę nowych logów. Oceń inne domeny współdzielące komponent.

Walidacja: Oczekiwany stan konfiguracji oraz funkcjonalność; kod 0 procesu nie wystarcza.

Przy niepowodzeniu: Znany błąd: cofaj tylko uzgodniony zakres. Timeout: needs_recovery, bez automatycznego retry.

### Hipoteza `missing_scheduler`: Pseudo-cron wyłączony bez alternatywy

Wszystkie wymagane przesłanki: `cron.disabled=true`; `cron.external_present=false`

Dlaczego: Brakuje mechanizmu wyzwalania zadań.

Warunkowa naprawa: Zaplanuj poprawne zadanie systemowe z tożsamością i blokadą; nie włączaj jednocześnie dwóch schedulerów.

Rollback: Odtwórz poprzednią konfigurację; nie cofa to już wykonanych eventów.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

### Hipoteza `event_error`: Scheduler działa, konkretne zadanie zawodzi

Wszystkie wymagane przesłanki: `cron.external_present=true`; `cron.event_fails=true`

Dlaczego: Problem dotyczy wykonania, nie mechanizmu wyzwalania.

Warunkowa naprawa: Napraw potwierdzony callback/zależność na staging.

Rollback: Wykonane efekty biznesowe mogą być nieodwracalne; wymagają dedykowanej kompensacji.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

Nie stosuj: Uruchom wszystkie zaległe cron; Retry płatności/wiadomości bez idempotencji

Źródła techniczne (referencje, nie archiwum treści):

- [wordpress_docs.wp_config](https://developer.wordpress.org/advanced-administration/wordpress/wp-config/)
- [wordpress_docs.common_errors](https://developer.wordpress.org/advanced-administration/wordpress/common-errors/)

## permalinks — 404 i reguły routingu

404 może być prawidłową odpowiedzią. Flush rewrite nie naprawi złego docroot ani reguł nginx.

Objawy: HTTP_404. Priorytet redakcyjny: 60/100.

### Krok 1. Sprawdź zamierzony URL
Porównaj istniejący zasób, front controller i znaną ścieżkę permalink.

Walidacja: 404 dotyczy zasobu, który powinien istnieć.

Przy niepowodzeniu: Nie traktuj skanów botów jako awarii aplikacji.

### Krok 2. Ustal warstwę routingu
Odczytaj vhost, tryb nginx/Apache i reguły WordPress.

Walidacja: Błąd w konkretnej warstwie, nie zgadywanie .htaccess.

Przy niepowodzeniu: Sprawdź docroot przed rewrite flush.

### Krok 3. Przetestuj najmniejszą korektę
Dla potwierdzonych reguł WP zaplanuj flush; --hard ma skutki dla .htaccess i zależy od środowiska.

Walidacja: Istniejące i nieistniejące URL zachowują oczekiwane kody.

Przy niepowodzeniu: Nie nadpisuj własnych reguł serwera.

### Krok 4. Zabezpiecz punkt powrotu
Zachowaj poprzednią konfigurację, wyniki odczytów, zakres i kopię adekwatną do zmiany. Uzgodnij timeout i kryterium sukcesu.

Walidacja: Możliwość odtworzenia, a nie samo istnienie ZIP; obowiązują blokady i zgoda operatora.

Przy niepowodzeniu: STOP przed zapisem przy braku kopii, zgody lub możliwości weryfikacji.

### Krok 5. Sprawdź rezultat i sąsiadów
Powtórz odczyt zmienionego parametru, kontrolę HTTPS i analizę nowych logów. Oceń inne domeny współdzielące komponent.

Walidacja: Oczekiwany stan konfiguracji oraz funkcjonalność; kod 0 procesu nie wystarcza.

Przy niepowodzeniu: Znany błąd: cofaj tylko uzgodniony zakres. Timeout: needs_recovery, bez automatycznego retry.

### Hipoteza `rewrite_lost`: Front działa, reguł permalink brakuje

Wszystkie wymagane przesłanki: `rewrite.front_works=true`; `rewrite.rules_missing=true`; `paths.vhost_matches=true`

Dlaczego: Mapowanie i aplikacja działają, więc można zawęzić do routingu.

Warunkowa naprawa: Wybierz kontrolowaną naprawę reguł właściwego serwera; flush WP tylko dla jego zakresu.

Rollback: Zachowaj opcje rewrite i .htaccess/custom config, jeżeli są zmieniane. Cofnięcie polecenia flush nie jest uniwersalnie dostępne.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

### Hipoteza `wrong_vhost`: Żądanie trafia do nieprawidłowego mapowania

Wszystkie wymagane przesłanki: `paths.vhost_matches=false`

Dlaczego: Routing aplikacji nie wyjaśni błędu wyboru witryny.

Warunkowa naprawa: Przejdź do document_root i weryfikacji hosta.

Rollback: Nie ma zaplanowanego zapisu; brak rollbacku. Nowa zmiana wymaga własnego preimage, walidacji i zatwierdzenia.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

Nie stosuj: Każdy 404 = flush; Nadpisywanie .htaccess na nginx

Źródła techniczne (referencje, nie archiwum treści):

- [wp_cli.rewrite_flush](https://developer.wordpress.org/cli/commands/rewrite/flush/)
- [wordpress_docs.common_errors](https://developer.wordpress.org/advanced-administration/wordpress/common-errors/)

## dns — DNS i odróżnienie origin od panelu

Plesk może nie zarządzać autorytatywną strefą tej domeny; korekta lokalnej strefy może niczego nie zmienić.

Objawy: DNS_FAILURE. Priorytet redakcyjny: 70/100.

### Krok 1. Ustal autorytet
Odczytaj delegację i mapę CDN/proxy; nie zakładaj bezpośredniego IP origin.

Walidacja: Wiadomo, gdzie rzeczywiście zarządza się rekordem.

Przy niepowodzeniu: Bez uprawnień do tej strefy nie proponuj zapisu.

### Krok 2. Porównaj odpowiedzi
Porównaj autorytatywny i rekursywny resolver, A/AAAA/CNAME, TTL i błąd klienta.

Walidacja: NXDOMAIN, timeout i cache mają oddzielne przyczyny.

Przy niepowodzeniu: Brak sieci diagnosty pozostaje UNKNOWN.

### Krok 3. Zaplanuj minimalną zmianę
Koryguj tylko potwierdzony rekord u właściwego dostawcy, z zachowaniem starego RRset.

Walidacja: Oczekiwane odpowiedzi i poprawny HTTPS po propagacji.

Przy niepowodzeniu: Nie usuwaj całej strefy ani nie wyłączaj DNS Plesk na próbę.

### Krok 4. Zabezpiecz punkt powrotu
Zachowaj poprzednią konfigurację, wyniki odczytów, zakres i kopię adekwatną do zmiany. Uzgodnij timeout i kryterium sukcesu.

Walidacja: Możliwość odtworzenia, a nie samo istnienie ZIP; obowiązują blokady i zgoda operatora.

Przy niepowodzeniu: STOP przed zapisem przy braku kopii, zgody lub możliwości weryfikacji.

### Krok 5. Sprawdź rezultat i sąsiadów
Powtórz odczyt zmienionego parametru, kontrolę HTTPS i analizę nowych logów. Oceń inne domeny współdzielące komponent.

Walidacja: Oczekiwany stan konfiguracji oraz funkcjonalność; kod 0 procesu nie wystarcza.

Przy niepowodzeniu: Znany błąd: cofaj tylko uzgodniony zakres. Timeout: needs_recovery, bez automatycznego retry.

### Hipoteza `wrong_authority_data`: Autorytatywny rekord jest nieprawidłowy

Wszystkie wymagane przesłanki: `dns.authoritative_correct=false`

Dlaczego: Błędna odpowiedź pochodzi ze źródła prawdy DNS.

Warunkowa naprawa: Operator właściwej strefy zmienia pojedynczy RRset po zatwierdzeniu.

Rollback: Odtwórz poprzedni RRset; propagacja i cache mogą opóźnić powrót.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

### Hipoteza `resolver_cache`: Autorytatywna strefa poprawna, resolver ma inne dane

Wszystkie wymagane przesłanki: `dns.authoritative_correct=true`; `dns.recursive_agrees=false`

Dlaczego: Zmiana prawidłowej strefy nie jest pierwszym krokiem.

Warunkowa naprawa: Wyjaśnij TTL/cache/delegację i łączność konkretnego resolvera.

Rollback: Nie ma zaplanowanego zapisu; brak rollbacku. Nowa zmiana wymaga własnego preimage, walidacji i zatwierdzenia.

STOP: Nie wykonuj kolejnej zmiany przy nieznanym wyniku, konflikcie lub pogorszeniu innego tenanta. Zachowaj dziennik i uzgodnij stan.

Nie stosuj: DNS w Plesk zawsze autorytatywny; Brak internetu = rekord nie istnieje

Źródła techniczne (referencje, nie archiwum treści):

- [plesk_docs.logs](https://docs.plesk.com/en-US/obsidian/administrator-guide/server-administration/monitoring-system-and-mail-server-logs.80012/)

## Definicje kontroli i sposób zbierania dowodów

### `identity.confirmed`
Czy potwierdzono obiekt Plesk i jego zakres?

Odczyt: Odczytaj site/subdomain --info oraz metadane właściciela i subskrypcji z uprawnionego API/panelu. Zapisz kod wyjścia; błędy dostępu i timeout traktuj oddzielnie od braku obiektu.

Wynik oczekiwany: Dokładna domena, typ obiektu, parent, konto, subskrypcja i źródło pozytywnej identyfikacji.

Względny koszt: 1/10; nie prognoza czasu/opłat.

### `cli.www_root_supported`
Czy lokalna pomoc dokumentuje -www-root?

Odczyt: Zachowaj plesk bin site --help oraz plesk bin subdomain --help. Użyj capability-check; żadnego próbnego zapisu.

Wynik oczekiwany: Osobny token --update albo -u oraz -www-root, a dla subdomain również -domain; zgodność z danym narzędziem.

Względny koszt: 1/10; nie prognoza czasu/opłat.

### `cli.option_rejected`
Czy poprzednia komenda rzeczywiście odrzuciła opcję?

Odczyt: Sprawdź stderr i exit code konkretnego wywołania. Zachowaj argumenty bez haseł.

Wynik oczekiwany: Unknown/unrecognized option odnoszące się do opcji polecenia, nie wyjątek aplikacji.

Względny koszt: 1/10; nie prognoza czasu/opłat.

### `cli.access_ok`
Czy konto ma dostęp do odczytu Plesk?

Odczyt: Sprawdź kod wyniku polecenia informacyjnego i zgodność roli. Nie zmieniaj roli automatycznie.

Wynik oczekiwany: Odczyt zaakceptowany; permission denied nie jest not found.

Względny koszt: 1/10; nie prognoza czasu/opłat.

### `paths.current_exists`
Czy skonfigurowany docroot istnieje?

Odczyt: Sprawdź dokładny document_root z Plesk przez stat/readlink jako administrator oraz możliwość przejścia po katalogach jako użytkownik witryny.

Wynik oczekiwany: Istnienie katalogu to osobny fakt od prawa jego odczytu.

Względny koszt: 1/10; nie prognoza czasu/opłat.

### `paths.candidate_unique`
Czy znaleziono dokładnie jeden właściwy katalog witryny?

Odczyt: Przeszukaj wyłącznie zatwierdzony katalog subskrypcji. Zestaw pliki core, Toolkit instance ID i site URL; uwzględnij staging.

Wynik oczekiwany: Jedna jednoznacznie związana z domeną instalacja; nie wybieraj pierwszego wyniku find.

Względny koszt: 2/10; nie prognoza czasu/opłat.

### `paths.inside_subscription`
Czy docelowa ścieżka i jej realpath pozostają w subskrypcji?

Odczyt: Porównaj komponenty ścieżki i wynik readlink -e/realpath. Sprawdź symlinki i tożsamość właściciela.

Wynik oczekiwany: Brak wyjścia poza root, traversal i wskazania innego tenanta.

Względny koszt: 1/10; nie prognoza czasu/opłat.

### `paths.wp_layout_confirmed`
Czy potwierdzono układ WordPress i wejście index.php?

Odczyt: Sprawdź wp-load.php, wp-settings.php, wp-admin, wp-includes/version.php i index.php bez uruchamiania PHP. wp-config.php może być wyżej; core może leżeć w podkatalogu.

Wynik oczekiwany: Powiązanie wejścia HTTP z instalacją core; sam wp-config.php nie wystarcza.

Względny koszt: 2/10; nie prognoza czasu/opłat.

### `paths.access_ok`
Czy użytkownik puli i serwera może odczytać katalog?

Odczyt: Sprawdź namei/stat, UID/GID, ACL i polityki MAC na dokładnej ścieżce. Nie używaj chmod 777.

Wynik oczekiwany: Możliwe przejście przez rodziców i odczyt wymaganych plików.

Względny koszt: 1/10; nie prognoza czasu/opłat.

### `paths.vhost_matches`
Czy wygenerowany vhost wskazuje oczekiwany katalog?

Odczyt: Porównaj ustawienia panelu/API z aktywną konfiguracją vhost i hostem żądania, uwzględniając proxy.

Wynik oczekiwany: Zgodność identyfikatora domeny i ścieżki Plesk z konfiguracją serwera.

Względny koszt: 2/10; nie prognoza czasu/opłat.

### `fpm.handler_registered`
Czy handler PHP istnieje i jest przypisany do witryny?

Odczyt: Sprawdź plesk bin php_handler --list, handler ID i powiązaną jednostkę/pulę. Nie zgaduj wersji usługi.

Wynik oczekiwany: Dokładne powiązanie witryna → handler → pula → service → socket.

Względny koszt: 1/10; nie prognoza czasu/opłat.

### `fpm.service_active`
Czy właściwa jednostka FPM jest aktywna?

Odczyt: Odczytaj status jawnie zidentyfikowanej jednostki systemd oraz jej dziennik.

Wynik oczekiwany: Stan konkretnej jednostki; działanie procesu nie potwierdza zdrowia aplikacji.

Względny koszt: 1/10; nie prognoza czasu/opłat.

### `fpm.socket_exists`
Czy istnieje rzeczywisty socket nasłuchującej puli?

Odczyt: Sprawdź typ pliku socket, nasłuch i ścieżkę listen w puli oraz proxy vhost.

Wynik oczekiwany: Socket UNIX lub prawidłowy adres TCP; nie zwykły plik o tej samej nazwie.

Względny koszt: 1/10; nie prognoza czasu/opłat.

### `fpm.socket_matches`
Czy proxy i pula wskazują ten sam endpoint?

Odczyt: Porównaj konfigurację Apache/nginx z listen puli, UID/GID i ACL socketu.

Wynik oczekiwany: Ten sam endpoint i prawo dostępu procesu proxy.

Względny koszt: 2/10; nie prognoza czasu/opłat.

### `fpm.config_valid`
Czy konfiguracja dokładnej wersji PHP-FPM przechodzi test?

Odczyt: Użyj trybu testu konfiguracji właściwego binarnego PHP-FPM po lokalnym --help. Nie restartuj na ślepo.

Wynik oczekiwany: Test konfiguracji bez zastosowania zmian zakończony poprawnie.

Względny koszt: 2/10; nie prognoza czasu/opłat.

### `scope.shared_reviewed`
Czy oceniono wpływ na pozostałe domeny?

Odczyt: Zidentyfikuj inne pule/domeny korzystające z usługi, cache, bazy lub handlera. Uzgodnij okno i monitoring.

Wynik oczekiwany: Lista zależności i zatwierdzony zakres; restart współdzielony wymaga osobnej zgody.

Względny koszt: 3/10; nie prognoza czasu/opłat.

### `load.pool_saturated`
Czy limit puli pokrywa się czasowo z awarią?

Odczyt: Zestaw pm.max_children, aktywne procesy, kolejkę i liczby żądań w tym samym oknie czasu.

Wynik oczekiwany: Spójne pomiary, nie pojedyncza historyczna linia logu.

Względny koszt: 2/10; nie prognoza czasu/opłat.

### `load.slow_dependency`
Czy slowlog/trace wskazuje wolny SQL lub zewnętrzne API?

Odczyt: Skoreluj request ID/czas z PHP slowlog, opóźnieniami bazy i integracji. Ogranicz dane osobowe.

Wynik oczekiwany: Powtarzalny wolny komponent, nie tylko ogólny timeout.

Względny koszt: 3/10; nie prognoza czasu/opłat.

### `load.memory_headroom`
Czy RAM/cgroup ma zapas na proponowaną konfigurację?

Odczyt: Oblicz konserwatywny budżet z RSS pracowników, liczby procesów, RAM innych usług i limitu konta.

Wynik oczekiwany: Nowy limit mieści się w budżecie; brak OOM i presji pamięci.

Względny koszt: 2/10; nie prognoza czasu/opłat.

### `upstream.endpoint_correct`
Czy upstream wskazuje właściwą usługę i port?

Odczyt: Porównaj nginx upstream, konfigurację proxy i rzeczywisty nasłuch. Nie zakładaj, że upstream jest FPM.

Wynik oczekiwany: Zgodne adresy i protokoły; brak pomylenia Apache, FPM i innego backendu.

Względny koszt: 1/10; nie prognoza czasu/opłat.

### `upstream.reachable`
Czy upstream jest osiągalny z procesu proxy?

Odczyt: Sprawdź nasłuch, politykę połączeń i dziennik docelowej usługi. Odróżnij connect refused od timeout.

Wynik oczekiwany: Osiągalność w odpowiednim kontekście konta/sieci.

Względny koszt: 2/10; nie prognoza czasu/opłat.

### `wp.plugin_attributed`
Czy błąd da się powiązać z jedną wtyczką?

Odczyt: Powiąż stack trace, wersję, ostatni deploy i reprodukcję na staging. Nazwa w ścieżce nie jest sama dowodem winy.

Wynik oczekiwany: Jedna wskazana wtyczka i ograniczony, powtarzalny test.

Względny koszt: 3/10; nie prognoza czasu/opłat.

### `wp.recent_deploy`
Czy początek błędów pokrywa się z wdrożeniem?

Odczyt: Porównaj historię wdrożeń i wersji z pierwszym wystąpieniem błędu, nie tylko mtime pliku.

Wynik oczekiwany: Udokumentowane zdarzenie zmiany i korelacja czasowa.

Względny koszt: 1/10; nie prognoza czasu/opłat.

### `wp.php_compatible`
Czy kod i wtyczki wspierają aktywne PHP?

Odczyt: Porównaj jawne wymagania wersji PHP dla core i wskazanych komponentów z wersją handlera.

Wynik oczekiwany: Brak znanej sprzeczności wymagań; test staging nadal potrzebny.

Względny koszt: 2/10; nie prognoza czasu/opłat.

### `wp.maintenance_active`
Czy maintenance jest aktualnie aktywny?

Odczyt: Odczytaj stan maintenance i wiek artefaktu właściwej instalacji; odróżnij WordPress od trybu serwisowego Plesk.

Wynik oczekiwany: Wskazana warstwa faktycznie obsługuje maintenance.

Względny koszt: 1/10; nie prognoza czasu/opłat.

### `wp.update_running`
Czy trwa aktualizacja albo migracja?

Odczyt: Sprawdź zadania Toolkit, deploy, procesy i blokady aktualizacji. Brak widocznego procesu nie zawsze kończy zdalny task.

Wynik oczekiwany: Pozytywne potwierdzenie trwającej pracy albo świeże potwierdzenie jej zakończenia.

Względny koszt: 2/10; nie prognoza czasu/opłat.

### `wp.multisite`
Czy instalacja działa jako multisite?

Odczyt: Sprawdź konfigurację sieci bez ujawniania sekretów oraz zakres konkretnej zmiany.

Wynik oczekiwany: Wartość jawna; brak danych nie oznacza pojedynczej witryny.

Względny koszt: 1/10; nie prognoza czasu/opłat.

### `db.reachable`
Czy serwer bazy odpowiada?

Odczyt: Odczytaj status właściwego endpointu bazy/socketu. Nie wypisuj hasła, nie skanuj innych tenantów.

Wynik oczekiwany: Połączenie transportowe i poprawny endpoint; osobno uwierzytelnienie.

Względny koszt: 2/10; nie prognoza czasu/opłat.

### `db.auth_ok`
Czy właściwe konto bazy ma dostęp do swojej bazy?

Odczyt: Sprawdź lokalnie uwierzytelnienie i grants dla tej aplikacji. Nie resetuj wspólnego hasła.

Wynik oczekiwany: Połączenie i minimalne wymagane uprawnienia bez ujawniania poświadczeń.

Względny koszt: 2/10; nie prognoza czasu/opłat.

### `db.endpoint_matches`
Czy DB_HOST odpowiada zarejestrowanemu serwerowi?

Odczyt: Porównaj host, port/socket i mapę bazy w Plesk. Użyj redagowanych metadanych wp-config.

Wynik oczekiwany: Ten sam zatwierdzony endpoint; localhost/socket i TCP mogą być różne.

Względny koszt: 1/10; nie prognoza czasu/opłat.

### `db.corruption_confirmed`
Czy potwierdzono uszkodzenie tabel?

Odczyt: Oceń wynik kontroli bazy i log silnika w oknie diagnostycznym; wp db check uruchamia mysqlcheck.

Wynik oczekiwany: Konkretny silnik i tabela z błędem, nie tylko ogólny komunikat.

Względny koszt: 4/10; nie prognoza czasu/opłat.

Uwaga: Kontrola może obciążać/ blokować tabele; nie traktuj jej jako bezkosztowej sondy.

### `db.myisam`
Czy uszkodzona tabela jest MyISAM?

Odczyt: Odczytaj silnik konkretnej tabeli. Nie zakładaj go na podstawie wersji WordPress.

Wynik oczekiwany: Potwierdzony silnik; dla InnoDB inna procedura odzyskiwania.

Względny koszt: 1/10; nie prognoza czasu/opłat.

### `backup.restore_tested`
Czy istnieje odpowiednia kopia i sprawdzona procedura odtworzenia?

Odczyt: Sprawdź zakres, integralność, czas kopii oraz próbę restore na odizolowanym staging. Manifest pliku nie dowodzi spójności aplikacji.

Wynik oczekiwany: Odtworzone pliki+baza+konfiguracja lub właściwy preimage dla danej zmiany.

Względny koszt: 5/10; nie prognoza czasu/opłat.

### `storage.bytes_exhausted`
Czy wyczerpały się wolne bajty?

Odczyt: Odczytaj df dla właściwego mountu i limity konta, bez usuwania plików.

Wynik oczekiwany: Brak miejsca na mount powiązanym z błędem.

Względny koszt: 1/10; nie prognoza czasu/opłat.

### `storage.inodes_exhausted`
Czy wyczerpały się inode?

Odczyt: Odczytaj df -i dla właściwego systemu plików.

Wynik oczekiwany: Brak inode, także przy wolnych gigabajtach.

Względny koszt: 1/10; nie prognoza czasu/opłat.

### `storage.quota_exceeded`
Czy limit subskrypcji/użytkownika został przekroczony?

Odczyt: Sprawdź quota konta i limity Plesk, nie myl ich z pojemnością maszyny.

Wynik oczekiwany: Konkretny limit blokujący zapis.

Względny koszt: 1/10; nie prognoza czasu/opłat.

### `storage.mount_healthy`
Czy właściwy mount jest obecny i zapisywalny?

Odczyt: Sprawdź mount, read-only, błędy I/O oraz stan wolumenu przed mkdir lub restore.

Wynik oczekiwany: Brak zaginionego mountu i błędów urządzenia.

Względny koszt: 2/10; nie prognoza czasu/opłat.

### `security.mac_denial`
Czy SELinux/AppArmor odrzuca operację?

Odczyt: Odczytaj ograniczony fragment audytu dla procesu i pliku. Nie wyłączaj całej polityki.

Wynik oczekiwany: Konkretne naruszenie reguły MAC, nie przypuszczenie.

Względny koszt: 2/10; nie prognoza czasu/opłat.

### `security.open_basedir_denial`
Czy PHP open_basedir blokuje wymaganą ścieżkę?

Odczyt: Porównaj komunikat PHP, realpath i wartości PHP dla tej witryny.

Wynik oczekiwany: Wymagana ścieżka poza dozwolonym zakresem danego handlera.

Względny koszt: 1/10; nie prognoza czasu/opłat.

### `waf.limit_hit`
Czy audit WAF potwierdza przekroczenie limitu body?

Odczyt: Porównaj fazę reguły, limit request/response i rozmiar tej samej transakcji.

Wynik oczekiwany: Konkretny limit, faza i identyfikator transakcji; request to nie response.

Względny koszt: 2/10; nie prognoza czasu/opłat.

### `waf.false_positive`
Czy blokowane żądanie jest potwierdzonym poprawnym ruchem?

Odczyt: Odtwórz minimalne legalne żądanie na staging i oceń ID reguły, URI oraz dane bez sekretów.

Wynik oczekiwany: Przejrzany false positive, nie tylko skarga użytkownika.

Względny koszt: 4/10; nie prognoza czasu/opłat.

### `waf.scoped_exception`
Czy wyjątek da się ograniczyć i odwrócić?

Odczyt: Ustal host, URI, ID, czas wygaśnięcia i poprzednią konfigurację. Oceń dostępne mechanizmy wersji WAF.

Wynik oczekiwany: Najmniejszy zakres oraz monitorowanie; bez wyłączenia całej zapory.

Względny koszt: 3/10; nie prognoza czasu/opłat.

### `toolkit.instance_matches`
Czy ID Toolkit wskazuje tę domenę i ścieżkę?

Odczyt: Odczytaj informacje instancji i porównaj dokładny URL, ścieżkę, tenant i subskrypcję.

Wynik oczekiwany: Jednoznaczna zgodność; odkrycie ID nie przyznaje dostępu.

Względny koszt: 1/10; nie prognoza czasu/opłat.

### `toolkit.metadata_stale`
Czy aplikacja działa, lecz metadane Toolkit są nieaktualne?

Odczyt: Porównaj metadane ze stanem plików i kontrolowanym testem aplikacji.

Wynik oczekiwany: Rozbieżność rejestru przy działającej aplikacji, nie uszkodzenie plików.

Względny koszt: 2/10; nie prognoza czasu/opłat.

### `integrity.manifest_trusted`
Czy manifest checksum pasuje do wersji i locale?

Odczyt: Sprawdź pochodzenie lokalnego manifestu, wersję, locale i podpis/hash z zaufanego źródła.

Wynik oczekiwany: Właściwy manifest; jego brak offline to UNKNOWN, nie mismatch.

Względny koszt: 2/10; nie prognoza czasu/opłat.

### `integrity.mismatch_reproduced`
Czy niezgodność jest powtarzalna?

Odczyt: Porównaj pliki z zaufanym manifestem; zachowaj kopię dowodową i metadane.

Wynik oczekiwany: Dokładna lista plików i sum bez nadpisywania.

Względny koszt: 3/10; nie prognoza czasu/opłat.

### `integrity.intentional_change`
Czy zmodyfikowany plik pochodzi z zatwierdzonego deploy?

Odczyt: Porównaj repozytorium/release artefact z plikiem. Brak potwierdzenia nie dowodzi włamania.

Wynik oczekiwany: Pochodzenie zmiany udokumentowane; przegląd bezpieczeństwa pozostaje niezależny.

Względny koszt: 3/10; nie prognoza czasu/opłat.

### `tls.name_matches`
Czy certyfikat pasuje do SNI i nazwy hosta?

Odczyt: Odczytaj certyfikat dla dokładnego SNI, nie samego adresu IP.

Wynik oczekiwany: Host należy do SAN; wildcard ma ograniczony zakres.

Względny koszt: 1/10; nie prognoza czasu/opłat.

### `tls.time_valid`
Czy zegar i okres ważności certyfikatu są prawidłowe?

Odczyt: Sprawdź czas systemu i notBefore/notAfter certyfikatu.

Wynik oczekiwany: Aktualna ważność bez obchodzenia TLS.

Względny koszt: 1/10; nie prognoza czasu/opłat.

### `tls.chain_valid`
Czy klient buduje poprawny łańcuch certyfikatu?

Odczyt: Oceń intermediates i zaufane CA właściwego klienta. Nie stosuj verify=False.

Wynik oczekiwany: Łańcuch poprawny przy aktywnej weryfikacji.

Względny koszt: 2/10; nie prognoza czasu/opłat.

### `url.home_siteurl_correct`
Czy home/siteurl i mapowanie core są zamierzone?

Odczyt: Odczytaj oba URL i ewentualne stałe nadpisujące DB. Uwzględnij core w podkatalogu.

Wynik oczekiwany: Znane i celowe różnice; nierówne home/siteurl nie muszą być błędem.

Względny koszt: 1/10; nie prognoza czasu/opłat.

### `url.proxy_https_consistent`
Czy proxy i aplikacja zgodnie rozpoznają HTTPS?

Odczyt: Porównaj schemat na edge/origin i zaufane nagłówki proxy. Nie ufaj dowolnemu klientowi X-Forwarded-Proto.

Wynik oczekiwany: Spójna decyzja o HTTPS przy ograniczonym zaufaniu.

Względny koszt: 2/10; nie prognoza czasu/opłat.

### `url.loop_reproduced`
Czy łańcuch Location potwierdza pętlę?

Odczyt: Zapisz ograniczoną liczbę odpowiedzi bez cookies/sekretów. Sprawdź każdy host i schemat.

Wynik oczekiwany: Powtarzający się cykl; nie śledź przekierowań bez ograniczeń.

Względny koszt: 2/10; nie prognoza czasu/opłat.

### `cron.disabled`
Czy wyłączono pseudo-cron WordPress?

Odczyt: Odczytaj DISABLE_WP_CRON jako flagę; nie eksportuj wp-config.php.

Wynik oczekiwany: Jawny stan flagi.

Względny koszt: 1/10; nie prognoza czasu/opłat.

### `cron.external_present`
Czy istnieje i działa alternatywny scheduler?

Odczyt: Sprawdź dokładne zadanie systemowe/Toolkit i ostatni sukces, konto, ścieżkę, wersję PHP.

Wynik oczekiwany: Istnienie zadania oraz świeży sukces; sama konfiguracja nie wystarcza.

Względny koszt: 2/10; nie prognoza czasu/opłat.

### `cron.event_fails`
Czy konkretne zadanie nie kończy się poprawnie?

Odczyt: Zestaw listę harmonogramu z dziennikiem błędu. Nie wykonuj wszystkich zaległych eventów testowo.

Wynik oczekiwany: Nazwa zadania, czas i wynik; operacja może wysyłać maile lub pobierać płatności.

Względny koszt: 2/10; nie prognoza czasu/opłat.

### `rewrite.front_works`
Czy działa wejście główne, a nie działają permalink URLs?

Odczyt: Porównaj kontrolowane odpowiedzi kilku zasobów i właściwy vhost. Sam HEAD bywa niemiarodajny.

Wynik oczekiwany: Wzorzec specyficzny dla routingu, nie cała aplikacja.

Względny koszt: 2/10; nie prognoza czasu/opłat.

### `rewrite.rules_missing`
Czy brakuje reguł routingu właściwego serwera?

Odczyt: Odczytaj rewrite i konfigurację nginx/Apache; nie zakładaj użycia .htaccess na nginx.

Wynik oczekiwany: Dokładna brakująca/błędna reguła oraz serwer ją interpretujący.

Względny koszt: 2/10; nie prognoza czasu/opłat.

### `dns.authoritative_correct`
Czy serwer autorytatywny publikuje oczekiwane rekordy?

Odczyt: Porównaj delegację i rekordy autorytatywne z zamierzoną architekturą CDN/proxy.

Wynik oczekiwany: Prawidłowe A/AAAA/CNAME i delegacja; strefa Plesk może nie być autorytatywna.

Względny koszt: 2/10; nie prognoza czasu/opłat.

### `dns.recursive_agrees`
Czy resolver klienta zgadza się z autorytatywnym?

Odczyt: Sprawdź odpowiedzi i TTL wybranych resolverów; nie kasuj strefy.

Wynik oczekiwany: Zbieżność lub wyjaśniony stan cache propagacji.

Względny koszt: 2/10; nie prognoza czasu/opłat.

### `http.health_verified`
Czy test aplikacyjny potwierdza oczekiwaną witrynę?

Odczyt: Użyj ograniczonego, bezpiecznego testu HTTPS: kod, właściwy host/treść, logowanie (302 może być poprawne), kontrola logów i sąsiednich tenantów.

Wynik oczekiwany: Nie tylko 200/strona domyślna. Żadne działanie biznesowe nie jest uruchamiane testem.

Względny koszt: 3/10; nie prognoza czasu/opłat.

