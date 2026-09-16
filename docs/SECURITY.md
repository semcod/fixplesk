# Model bezpieczeństwa

## Granica uprawnień

Zaufani: administrator wdrażający pakiet, właściciel konfiguracji i zainstalowanego
kodu, system operacyjny, właściciel certyfikatu docelowego API. Niezaufani: logi,
HTML źródeł, snapshoty importowane z plików, opisy wtyczek, odpowiedzi LLM i reguły
niezatwierdzone przez operatora. Kod WordPress oraz zainstalowane kolektory Python
mogą być aktywnym kodem i nie są sandboxowane przez tę paczkę.

TOML jest inventory operatora, nie tokenem logowania do usługi. Lokalne CLI nie
może być wrapperem setuid ani poleceniem `sudo fixplesk --config <plik klienta>`.
Root wymaga pliku konfiguracji należącego do root. Plik musi mieć 0600, nie może
być symlinkiem; zapisywalne przez inne konta katalogi nadrzędne są odrzucane
(z wyjątkiem sticky /tmp, przy zachowaniu ochrony własnego podkatalogu).
Nie instaluj fixplesk ani jego zależności z katalogu zapisywalnego przez klienta
hostingowego. Nie przekazuj klientowi prawa edycji kodu lub globalnego inventory.

Rola user wymaga zgodności `tenant_id`, dokładnej nazwy domeny oraz opcjonalnie
subskrypcji. REST Plesk, CLI Plesk, WP Toolkit, logi globalne i journald wymagają
administratora. Własne poświadczenia API i uprawnienia systemowe pozostają
ostateczną granicą: wpisanie `admin` w TOML nie tworzy dostępu w Plesk.

Administrator odpowiada za poprawność ścieżek, właścicieli, mapowania ID i
aktualizację inventory po transferze konta. Pakiet nie utrzymuje autonomicznej
synchronizacji ACL z Plesk. Źródła discover nie zmieniają allowlist.

## Wykonanie

Każdy krok jest walidowany i przygotowany przed uruchomieniem pierwszej operacji.
Domyślny dry-run nie wykonuje procesów/HTTP i nie inicjalizuje stanu SQLite.
Wykonanie wymaga pełnego SHA-256 kanonicznego JSON planu, aktualnego czasu planu,
związanego tenanta/subskrypcji oraz zgód właściwych narzędziu. Zmiana zaufanego
inventory między przeglądem a wykonaniem unieważnia inventory_digest planu.
Hash wiąże dane konfiguracji celów, principal i transport, nie cały system ani kod
zewnętrznych binariów. Domyślne wyjaśnienie odróżnia kontrole static od live.

Zmiany wymagają allow_mutations, warunków po zmianie i określonej procedury odzyskiwania.
Wybrane operacje wymagają manifestu lokalnej kopii: sprawdzamy zakres, wiek,
uprawnienia, rozmiar i SHA-256 bajtów, ale nie odtwarzamy ani nie potwierdzamy spójności.
Kompensacje plugin/maintenance przywracają tylko flagi. Pozostałe operacje wymagają
manual_recovery i --accept-manual-recovery. Nie ma transakcji obejmującej WP/Plesk.
Po utracie potwierdzenia wynik jest nieznany; brak retry oraz automatycznego rollbacku
mogącego ścigać zdalny proces. Dziennik started poprzedza dispatch. Nierozliczony
zakres blokuje nowe plany; globalny obejmuje wszystkie domeny. Szczegóły: RECOVERY.md.

Globalne usługi PHP-FPM/nginx/Apache są zawsze administracyjne. Brak zgadywania
nazwy jednostki z wersji PHP; operator podaje pełną `*.service`. Zmiana PHP jest
ograniczona listą handlerów celu. Klon wymaga osobnej dozwolonej domeny staging,
zgody na zmiany także w celu i nigdy nie dodaje `--force-overwrite`.

## WordPress

WP-CLI lokalnie jest uruchamiane jako wskazany właściciel Unix, nigdy UID 0 ani
z `--allow-root`. Wrapper WP Toolkit uruchamia się przez administratora Plesk;
zależymy od jego mechanizmu wykonywania WP-CLI. Przed odczytem/wykonaniem wrappera
sprawdzane jest powiązanie ID instancji z domeną. Nieznany format `--info` powoduje
odmowę, a nie zgadywanie.

`--skip-plugins --skip-themes` **nie wyłącza mu-plugins, drop-ins ani kodu wp-config**.
Nawet komenda odczytu może uruchamiać kod witryny lub zapis samego WordPress.
Oznaczenie read-only opisuje intencję komendy, nie pełną izolację skutków PHP.
Nie uruchamiaj WP-CLI na podejrzanej witrynie z poświadczeniami/API w środowisku
operatora. Lokalny runner usuwa środowiskowe sekrety przed uruchomieniem procesu,
ale zdalne sshd/sudo i środowisko właściciela są osobnym obszarem zaufania.

Zmiany multisite są domyślnie blokowane. Kontrola live odczytuje jawny stan MULTISITE;
wynik nieznany jest błędem. `allow_multisite_changes=true` to zgoda na wpływ na
całą sieć, nie izolacja pojedynczego bloga. Zapis search-replace w takim trybie
pozostaje zablokowany. Cztery operacje z kompensacją wymagają single-site także przy opt-in sieci. Native `--dry-run` search-replace nadal uruchamia WP-CLI
i wymaga `--execute` planu; domyślny dry-run fixplesk nie uruchamia nawet tej komendy.
Search-replace pomija kolumnę GUID, korzysta z obsługi serializacji WP-CLI i nie
wykonuje arbitralnego SQL.

`wp cache flush` może dotyczyć współdzielonego cache. Do wykonania wymagane jest
`dedicated_object_cache=true`, będące potwierdzeniem operatora. Nie ma automatycznego
wykrywania izolacji Redis/Memcached. `wp_toolkit.clear_cache` deleguje obsługę cache do WP Toolkit; nie jest bezpośrednim poleceniem flush Redis. Zakres trzeba potwierdzić w używanej wersji Toolkit.

Agent ma tylko odczyt, wymaga HTTPS i `manage_options`, a w multisite dodatkowo
`manage_network_options`. Nie udostępnia haseł DB, saltów, plików ani logów.
Hasła aplikacji WordPress przejmują zakres konta; samo istnienie read-only endpointu
nie ogranicza użycia tego hasła w innych endpointach WordPress.

## I/O, HTTP i SSH

Odczyt plików wymaga allowlist katalogów; każdy komponent jest otwierany przez
`openat`/`O_NOFOLLOW`. Symlinki i FIFO są odrzucane. Logi mają limit bajtów,
wierszy i długości próbki. Zwykły log czytany jest z końca, `.gz` z ograniczonego
początku, bez pełnej dekompresji. Parser wp-config odczytuje wyłącznie literalne
metadane z whitelisty; nie wykonuje PHP ani nie wnioskuje o wartościach z include.
Odczyt statyczny nie jest dowodem stanu w runtime.

Procesy używają argv bez lokalnej powłoki, z timeoutem i ograniczonym wyjściem.
SSH wymaga BatchMode, known_hosts i StrictHostKeyChecking. Zdalny sshd używa
powłoki; argumenty są cytowane przez `shlex.join`, nie konkatenowane z logów.
Zabicie lokalnego klienta SSH **nie gwarantuje** zakończenia zdalnego procesu.
Pakiet nie generuje nieograniczonego pliku sudoers; politykę sudo ustala operator.

TLS jest sprawdzany, nie ma opcji `verify=False`. Poświadczenia API nie idą za
przekierowaniem. Odczyty mogą mieć ograniczony retry, mutacje nie są ponawiane.
Adresy API/sondy/agentów pochodzą wyłącznie z zaufanego inventory i mogą wskazywać
prywatny serwer. Źródła wiedzy mają osobną ochronę SSRF: tylko wbudowany katalog,
HTTPS, publiczne IP, pojedyncze rozwiązanie DNS z przypięciem IP, bez redirectów,
bez proxy/ciasteczek. Błąd pobrania pozostaje błędem, nie „przeczytaną dokumentacją”.

## Dane, LLM i audyt

Na granicy LLM obowiązuje privacy_mode=strict: wybór wyłącznie walidowanych
faktów technicznych, pseudonimy HMAC per-request, brak surowych logów/użytkowników,
domen, ścieżek i swobodnych opisów; końcowy leak guard. Alternatywny redacted
jest jawny i heurystyczny, nie gwarantuje rozpoznania wszystkich osób/sekretów.
To minimalizacja/pseudonimizacja, nie nieodwracalna anonimizacja. Lokalne raporty
mogą pozostać identyfikujące. Oba backendy wymagają preferencji ZDR/data_collection=deny;
retencja usługodawcy, ustawienia konta i zewnętrzna telemetria wymagają osobnego
przeglądu. Nie wyłączamy polityki przy fallbacku. Szczegóły: PRIVACY.md.

LLM nie dostaje wykonywalnych tool-calls. Odpowiedź musi przejść walidację JSON,
DSL, narzędzi i identyfikatorów źródeł. To nie eliminuje błędów merytorycznych ani
prompt injection na poziomie rekomendacji. Operator jest ostatnim etapem decyzji.

SQLite i katalog stanu są prywatne (0600/0700). Audyt tworzy łańcuch hashy i wykrywa
zmianę pojedynczych wpisów, ale administrator może przepisać cały łańcuch lub
usunąć jego koniec. Dla silniejszej kontroli zapisuj `head` audytu poza serwerem.
Sprawdzenie wersji przed kompensacją nie jest atomowym compare-and-swap. Inne narzędzia mogą zmienić stan między odczytem i zapisem. Blokady obejmują tylko współpracujące procesy z tym samym state_dir; inne narzędzia,
inny host czy inny katalog stanu nie są nimi zatrzymywane. Brak automatycznej
retencji/usuwania historii — politykę kopii i retencji ustala operator.

## Przed produkcją

Zweryfikuj realne wersje CLI i JSON, właścicieli, separację dwóch testowych kont,
restore kopii, tryb multisite/cache, prawa agenta, TLS/SSH oraz zachowanie po
zerwaniu procesu. Nie zastępuj tych sprawdzeń wynikiem testów z atrapami.
