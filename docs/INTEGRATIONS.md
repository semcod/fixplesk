# Integracje i wdrożenie

## Macierz metod zbierania

| `methods` | Wymagania | Kanał i ograniczenia |
|---|---|---|
| `files` | prawdziwe lokalne ścieżki + `allowed_roots` | pliki zwykłe i gzip; bez symlinków; nie działa przez SSH |
| `wp_cli` | WP-CLI, docroot, właściciel Unix | polecenia jako właściciel, lokalnie lub przez SSH |
| `wp_toolkit` | administrator, Toolkit, zatwierdzone `instance_id` | `--wp-cli -instance-id ID -- ...`, kontrola domeny `--info` |
| `plesk_cli` | administrator i Plesk CLI | informacje domeny, konfiguracja serwera; nie wymaga klucza REST |
| `plesk_rest` | klucz administratora, HTTPS | odczyt `/api/v2/domains`; schemat zależy od serwera |
| `plesk_xml` | login/hasło konta z prawami API | `site`/`webspace`; prawa również po stronie Plesk |
| `agent` | dołączona wtyczka + hasło aplikacji | tylko metadata WordPress, tylko HTTPS |
| `journal` | administrator, journald | jednostki z inventory; tylko wiersze skorelowane domeną |
| `http` | jawny `probe_url` | HEAD bez śledzenia redirectów; nie pełny test renderowania |

Kolejność `methods` ma znaczenie przy sprzecznych wartościach. REST/XML nie są
używane do wykonania ogólnych poleceń serwera. Nie ma niepublicznego „WP Toolkit
REST API”, automatycznego czytania bazy SQLite Toolkitu lub hasła root z Plesk DB.

## API Plesk

```bash
# Ustaw wartości przez menedżer sekretów/chronione środowisko, nie w repozytorium:
export PLESK_API_KEY
export PLESK_LOGIN
export PLESK_PASSWORD
fixplesk discover --method plesk_rest
fixplesk discover --method plesk_xml
```

Konfiguracja `plesk.base_url="https://panel.example.com:8443"` nie ma ścieżki.
Klucz REST jest przesyłany nagłówkiem `X-API-Key`; XML używa `HTTP_AUTH_LOGIN`
i `HTTP_AUTH_PASSWD`. Dodatkowy zaufany CA ustawiasz przez `ca_bundle`. Nie ma
przełącznika pomijającego certyfikat. Klienta z `role=user` blokuje warstwa REST;
XML dodatkowo podlega prawom konta Plesk i filtrom inventory.

Na swoim serwerze sprawdź `plesk version`, `plesk ext wp-toolkit --help`,
`plesk bin subscription --help`, `wp cli info` oraz `/api/v2/openapi.yml`.
Nie zakładaj zgodności dowolnego wydania Onyx/Obsidian z formatem tego adaptera.
Odrzucenie nieznanego formatu jest zamierzone. Zapisz próbki bez sekretów do
testów integracyjnych własnego wdrożenia.

## Agent WordPress

Zainstaluj ZIP `fixplesk-agent-0.2.0.zip` w panelu WordPress i aktywuj wtyczkę.
Alternatywnie skopiuj `integrations/wordpress/fixplesk-agent` do `wp-content/plugins`.
Dla konta z prawami administratora wygeneruj osobne hasło aplikacji. Nie używaj
zwykłego hasła panelu w konfiguracji. W multisite wymagane są prawa administratora
sieci; agent nie udostępnia globalnego inventory zwykłemu administratorowi bloga.

```toml
# Na najwyższym poziomie TOML:
methods = ["agent"]

# W odpowiednim [[targets]]:
agent_url = "https://example.com"  # z podkatalogiem, jeżeli tam jest WordPress
agent_user_env = "FIXPLESK_WP_USER"
agent_password_env = "FIXPLESK_WP_APPLICATION_PASSWORD"
```

```bash
export FIXPLESK_WP_USER='konto-diagnostyczne'
read -r -s -p 'WordPress application password: ' FIXPLESK_WP_APPLICATION_PASSWORD; echo
export FIXPLESK_WP_APPLICATION_PASSWORD
fixplesk collect --domain example.com --output agent-snapshot.json
```

Endpoint: `GET /wp-json/fixplesk/v1/snapshot`. Nie ma zapisu/napraw w tym API.
WordPress musi poprawnie rozpoznawać TLS (`is_ssl()`). Przy reverse proxy popraw
konfigurację tylko na zaufanej warstwie; agent nie ufa dowolnemu nagłówkowi
`X-Forwarded-Proto`. Jeżeli pretty permalinks/custom REST prefix nie są dostępne,
ustaw je lub użyj WP-CLI — ten adapter nie obsługuje wariantu `?rest_route=`.
Po awarii core lub REST agent może być niedostępny; metody plikowe/CLI są niezależne.

## Rozszerzenie Plesk

ZIP ma korzeń `meta.xml`, `htdocs`, `plib`, `var`, a nie dodatkowy katalog z nazwą.
Zainstaluj na serwerze testowym jako administrator:

```bash
plesk bin extension -i /sciezka/fixplesk-plesk-extension-0.2.0.zip
```

Czytnik jest dostępny jako rozszerzenie `fixplesk`, zwykle pod
`/modules/fixplesk/`. Ma tylko odczyt raportów. Nie instaluje Pythona, nie dodaje
zadania cron i nie przyjmuje poleceń od użytkownika panelu.

W inventory wymagane są aktualne `domain_id` i `plesk_client_id`. Po diagnozie:

```bash
fixplesk --config /etc/fixplesk/config.toml diagnose \
  --domain example.com --output /var/lib/fixplesk/raport.json
fixplesk --config /etc/fixplesk/config.toml export-plesk \
  --report /var/lib/fixplesk/raport.json \
  --output-dir /usr/local/psa/var/modules/fixplesk/reports
```

Podana ścieżka jest przykładem dla standardowego `PRODUCT_ROOT_D`; autorytatywną
ścieżkę daje `pm_Context::getVarDir()` na docelowym Plesk. Nie eksportuj do `htdocs`.
Eksport zawiera identyfikator domeny, bieżącego właściciela, datę i opisy rozpoznań,
bez surowych logów/ścieżek/poświadczeń/propozycji LLM. Pliki powstają z 0640.

Operator tworzy chroniony katalog i nadaje **właściwej grupie procesu Plesk** prawo
odczytu/przejścia, nie zapisu. Nie podano automatycznego `chown` na zgadywaną nazwę
użytkownika. Sprawdź właściciela/grupę PHP panelu, użyj odpowiednio grupy lub ACL,
praw 0750 dla katalogu i 0640 dla plików. Grupa docelowa musi być dziedziczona
(np. setgid lub ACL), gdy eksport atomowo zastępuje plik. Żaden klient hostingu
nie może zapisywać katalogu raportów.

Viewer sprawdza sesję i `hasAccessToDomain`, a następnie domenę i bieżącego właściciela
w samym raporcie. Nieprawidłowy/stary raport jest pomijany. Zwykły klient widzi
swoje domeny; ten minimalny viewer nie obiecuje pełnej hierarchii portfela resellera.
Każdy tekst jest HTML-escaped. Brak publicznego endpointu raportów i akcji zmiany.
Planowanie cyklicznych odczytów dodaje operator w cron/systemd; nie uruchamiaj
`apply --execute` automatycznie na podstawie raportu LLM.

## SSH

Dodaj sekcję `[ssh]` według przykładu konfiguracji. Weryfikuj fingerprint klucza
hosta poza tym narzędziem i przygotuj known_hosts. Nie wyłączaj host key checking.
Jeżeli zdalny login różni się od właściciela WordPress, wrapper użyje
`sudo -n -u WŁAŚCICIEL -- ...`; konieczna jest niezależnie zaprojektowana, minimalna
polityka uprawnień. Blokada w lokalnym state_dir nie zastępuje blokady między
kilkoma maszynami uruchamiającymi SSH do tego samego serwera.

## Status testów

PHP lint i testy kontraktów nie sprawdzają routingu konkretnego Plesk, instalatora
ZIP, konfiguracji kont/systemu, wszystkich wersji PHP, API WordPress ani licencji
Toolkit. Żadna integracja live nie została faktycznie wdrożona podczas budowy tej
paczki. Przeprowadź testy z dwoma kontami i próbą odczytu cudzej domeny na staging.
