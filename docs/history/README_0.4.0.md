# fixplesk 0.4.0

**Asystent diagnostyki Plesk + WordPress: prywatność LLM, wyjaśnialne plany,
kontrolowane wykonanie i jawne odzyskiwanie po awarii.**

Kontynuacja `pleskme 0.1.0`. Nowa dystrybucja, import i komenda: **`fixplesk`**.
Python **3.11+**, Linux/POSIX. Wydanie rozwojowe, nie certyfikowany produkt Plesk.
Nie opublikowano tego artefaktu w PyPI. Przed zmianami produkcyjnymi: staging,
sprawdzona kopia, przegląd uprawnień i procedury odzyskiwania.

## Instalacja i demonstracja bez serwera

Z rozpakowanego katalogu `fixplesk`:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install ./dist/fixplesk-0.4.0-py3-none-any.whl
fixplesk --version
fixplesk demo --format html --output raport.html
fixplesk demo --snapshot-out snapshot.json --output raport.json
fixplesk llm-preview --snapshot snapshot.json --output llm-payload.json
fixplesk rules validate
```

Instalacja zależności wymaga internetu albo własnego wheelhouse. Demo, analiza
zapisanego snapshotu, podgląd LLM i wyjaśnienie planu nie potrzebują sieci ani klucza.
Z kodu źródłowego można instalować `python -m pip install .`.

## Nowe w 0.4.0: diagnostyka baz danych i bezpieczeństwa offline

**23 nowe procedury, 20 narzędzi w katalogu reuse i 36 źródeł pierwotnych.**
Nowa ścieżka analizuje zapisane obserwacje baz, poczty, procesów, WordPressa i ocen
podatności. Importuje wybrane pola JSON Grype/Trivy oraz agreguje zapisany
`postqueue -j`. Nie uruchamia skanerów, nie łączy się z SQL lub LLM, nie synchronizuje
baz luk i nie wykonuje nowych napraw security. Pozostałe narzędzia są opisanymi
kandydatami integracji, a nie pozornie działającymi adapterami.

```bash
fixplesk security demo --output security-demo.json
fixplesk security triage --input security-demo.json --output security-report.md
fixplesk security triage --input security-demo.json --format json --output security-report.json
fixplesk security catalog --output security-catalog.json
fixplesk security safe-summary --input security-demo.json --output security-summary.json
fixplesk security schema --output security-bundle.schema.json
```

Demo jest syntetyczne i nie przedstawia rzeczywistych CVE. Dane produkcyjne trzeba
pozyskać osobno, a nie zastępować demo nazwą własnej domeny. Domyślna polityka
uznaje obserwacje za świeże do 1 godziny, inventory i bazę do 24 godzin. Przyszłe,
przestarzałe, sprzeczne i niepełne dane nie prowadzą do deklaracji bezpieczeństwa.

Do wyboru wariantu użyj konkretnego identyfikatora `findings[].id` z raportu:

```bash
# Zastąp ID_Z_RAPORTU rzeczywistym id. To wyłącznie dokument doradczy.
fixplesk security plan --input security-demo.json --finding ID_Z_RAPORTU --output wybrana-procedura.json
```

Wyniku `security plan` nie można przekazać do `fixplesk apply`; nie jest wykonawczym
modelem Plan. Cofanie hasła, malware albo niezweryfikowanej kolejki jest zabronionym
założeniem projektu. Lokalny raport pozostaje prywatny; `safe-summary` zawiera tylko
ustalone kategorie i liczniki, niczego nie wysyła.

Import istniejącego raportu skanera wymaga kontekstu z prawdziwą datą skanu i datą
bazy (jeżeli znana). Importer nie ustawia `identity_verified=true`:

```bash
fixplesk security schema --kind import-context --output context.schema.json
fixplesk security import-scanner --format grype --input scan.json --context context.json --output imported.json
fixplesk security queue-summary --input kolejka.ndjson --output kolejka-summary.json
```

Opis i ograniczenia: `docs/security-research/REPORT_PL.md`. Katalog kroków:
`docs/security-research/RUNBOOKS.md`. Zakres testów: `docs/security-research/TESTING_0.4.0.md`.
Wcześniejszy projekt rozbudowanej diagnostyki live i pełnych adapterów wersjonowania
nie został w całości zaimplementowany przy tej zmianie. Wydanie nie certyfikuje
bezpieczeństwa starej ścieżki live; przed produkcją nadal potrzebny jest jej audyt.

## Funkcje z 0.3.0: rozbudowana diagnostyka bez LLM

22 lokalne procedury, 52 konkurencyjne hipotezy, 61 kontroli i ślad dowodów.
Rozróżniane są TRUE/FALSE/UNKNOWN/STALE/CONFLICT. Zapisany błąd wybiera procedurę,
nie uprawnia do zmiany. Brak LLM nie usuwa uzasadnienia ani planu rollbacku.

```bash
fixplesk diagnose --offline --snapshot snapshot.json --format html --output raport-offline.html
fixplesk triage --snapshot snapshot.json --format markdown --output procedury.md
fixplesk runbooks list
fixplesk runbooks search 'AH01075 PHP FPM socket'
fixplesk runbooks show document_root
fixplesk runbooks validate

# Przykłady SYNTHETYCZNE z aktualnym czasem, nie odczyty Twojego serwera:
python scripts/make_offline_examples.py
fixplesk triage --snapshot examples/offline/snapshot.json \
  --evidence examples/offline/evidence.json --format markdown --output triage.md
fixplesk docroot-plan --input examples/offline/docroot-input.json --format markdown --output docroot.md
```

`docroot-plan` analizuje tożsamość, ścieżki, lokalną pomoc i świeżość deklaracji.
Wymaga udokumentowanego `-www-root`, nie zgaduje `--httpdocs`/`--hgroup`.
**Generuje tylko propozycję i warunkową odwrotną komendę; nie wykonuje zmiany docroot.**
Niekompletne dane, wiele nierozstrzygniętych kandydatów i symlinki blokują propozycję.
Wpisana nazwa źródła nie jest uwierzytelnionym odczytem. Dowody produkcyjne wymagają
rzeczywistego zebrania, nie zmiany timestampów. Pełna procedura: `docs/DOCROOT.md`.

Opcjonalne, nie-LLM backendy:

```bash
# Niepotrzebne do podstawowej diagnostyki. Instalacja zależności wymaga sieci/mirroru.
python -m pip install '.[graphs,analysis]'
fixplesk workflow-order --backend networkx
fixplesk runbooks search 'PHP FPM socket' --backend sklearn
fixplesk metrics-check --input examples/offline/metrics.json
fixplesk protocol-simulate --events '["checks_pass","approve","start_write","timeout"]'
```

Backend Z3 jest dostępny przez `.[solver]` i `docroot-plan --backend z3`; to prosty
audyt bramek, nie optymalizator ani dowód prawdy o serwerze. Jego test runtime
pominięto tutaj z powodu braku zależności. NetworkX i scikit-learn zostały uruchomione
w testach. Pozostałe porównane biblioteki nie są pozornymi integracjami — ich analizę
zawiera `docs/NON_LLM_LIBRARIES.md`.

Dokumentacja nowych funkcji: `docs/OFFLINE.md`, `docs/DOCROOT.md`,
`docs/RUNBOOK_CATALOGUE.md`, `docs/NON_LLM_LIBRARIES.md`.

## Zachowane mechanizmy z 0.2.0

| Obszar | Działanie |
|---|---|
| Prywatność LLM | Obowiązkowa granica wysyłki; domyślny ścisły wybór pól; pseudonimy HMAC osobne dla każdego żądania; końcowa kontrola wycieku |
| Wyjaśnianie | `explain` / `apply --dry-run`: krok, przesłanki, dowody, argv, warunki, ryzyko, zakres rollbacku i zachowanie po błędzie |
| Kontrole live | Osobne `preflight`, tożsamość WP/WP Toolkit, multisite, preconditions, postconditions, porównanie stanu i wersji |
| Zatwierdzanie | Hash planu obejmuje politykę awarii i kontrole; plan zmian związany z inventory i transportem |
| Odzyskiwanie | Trwały zamiar przed zapisem, brak ponawiania mutacji, kwarantanna nieznanego wyniku, jawne `recovery status/reconcile` |
| Kompensacja | Aktywacja/dezaktywacja pojedynczej wtyczki i maintenance: zapis stanu przed zmianą, odwrotna kolejność, kontrola wersji, sprawdzenie odtworzonej flagi |
| Kopie | Sprawdzenie bajtów lokalnego artefaktu: SHA-256, rozmiar, właściciel, zakres i wiek manifestu; **nie** tworzenie kopii ani automatyczny restore |
| Laboratoria | HTTP twin z 2 tenantami, rolami WP i kontrolowanymi awariami; Compose dla symulatora oraz rzeczywistego WordPress + MariaDB |
| URI-twin | Niezależny adapter odczytowych faktów zgodny z opisanymi trasami repozytorium; bez nadawania uprawnień lub uruchamiania komend |

Zachowane: 9 metod zbierania danych, 30 sygnatur plus kody HTTP, 32 reguły YAML,
35 źródeł wiedzy, CLI, graf JSON/DOT, raporty HTML/Markdown/JSON, agent WordPress
oraz viewer raportów w Plesk. Rejestr ma **52 wpisy: 49 adapterów i 3 pozycje
jawnie niedostępne**. Dostępność adaptera nie potwierdza programu/licencji na serwerze.

## Konfiguracja rzeczywistego celu

```bash
fixplesk init
fixplesk doctor
```

Konfiguracja: `~/.config/fixplesk/config.toml` (0600). Stan:
`~/.local/state/fixplesk` (0700). `examples/config.toml` pokazuje format,
nie dane Twojego serwera. Zweryfikuj ścieżki, właściciela Unix, tenant/subskrypcję,
ID WP Toolkit, metody, TLS/SSH i uprawnienia. Zmiany są domyślnie wyłączone.
Sekrety są nazwami zmiennych środowiskowych, nie wartościami w TOML.

```bash
fixplesk --config /etc/fixplesk/config.toml collect \
  --domain example.com --output snapshot-live.json
fixplesk --config /etc/fixplesk/config.toml diagnose \
  --domain example.com --plan-out plan-diagnozy.json --output raport-live.json
```

`--config` jest opcją globalną: **przed podkomendą**. Rola w TOML nie nadaje praw
w systemie ani Plesk. Klient nie może edytować inventory wykonywanego jako root.

## Plan krok po kroku

Poniżej przykład wyłączenia konkretnej, wcześniej zidentyfikowanej wtyczki.
`bad-plugin` i `example.com` są przykładami — nie rozpoznaniem Twojej awarii.
Cel musi mieć `allow_mutations=true`, właściwy backend WP i `probe_url` HTTPS.

```bash
fixplesk make-plan --domain example.com --tool wp_cli.plugin_deactivate \
  --args '{"plugin":"bad-plugin"}' \
  --reason 'Kontrolowana izolacja wskazanej wtyczki; po zmianie sprawdzę jej stan i odpowiedź HTTP.' \
  --failure-policy rollback_verified \
  --postconditions '[{"call_tool":"checks.http_status","args":{"expected":200}}]' \
  --output plan.json

# Żadnych komend, połączeń z serwerem ani zapisów do SQLite.
fixplesk explain --plan plan.json --format markdown --output plan-opis.md
fixplesk apply --plan plan.json --dry-run --format text

# Osobny, jawny odczyt serwera. Nie udaje wykonania warunków po zmianie.
fixplesk preflight --plan plan.json --output preflight.json
fixplesk plan-digest plan.json
```

`PASSED/static` nie oznacza sprawnego serwera ani przetestowanej kopii. Każdy
krok opisuje też niewykonane sprawdzenia. Odczyty WP mogą uruchamiać bootstrap,
mu-plugins i kod konfiguracji; nie jest to sandbox PHP.

Dopiero po przeglądzie, realnym backupie i przygotowaniu jego manifestu:

```bash
fixplesk apply --plan plan.json --execute \
  --approve PELNY_SHA256_PRZEJRZANEGO_PLANU \
  --backup-manifest /bezpieczna/sciezka/backup-manifest.json \
  --output wykonanie.json
```

Placeholder hash należy zastąpić dokładną wartością po przeglądzie, nie automatycznie
zatwierdzać nieznanego planu. Plan jest ważny domyślnie godzinę. Zmiana kontroli,
polityki lub inventory unieważnia zatwierdzenie. Plan wyprowadzony offline można
powiązać z inventory przez `bind-plan`; nie odnawia to jego czasu ważności.

**Automatyczna kompensacja nie odtwarza całego WordPressa.** Przywraca wyłącznie
zaobserwowaną flagę wtyczki/maintenance. Hooki mogą zmienić bazę lub pliki.
Dla aktualizacji, napraw DB, zmian PHP/WAF i pozostałych zapisów wymagane są
mierzalne postconditions, `manual_recovery`, polityka `stop` i świadome
`--accept-manual-recovery`. Usługi współdzielone wymagają też `--allow-server-wide`.
Pełne przykłady i manifest: `docs/RECOVERY.md`.

## Gdy coś przestanie działać

| Sytuacja | Reakcja |
|---|---|
| Warunek wstępny niezaliczony | Bieżący zapis nie startuje; następne kroki zatrzymane |
| Znany błąd po zmianie | `stop`: kontrola ręczna; `rollback_verified`: odwracanie obsługiwanych zmian od ostatniej |
| Timeout / utrata odpowiedzi | `needs_recovery`, bez retry i bez wyścigu z potencjalnie trwającą operacją |
| Konflikt wersji/stanu przy rollbacku | `rollback_failed`; brak dalszego automatycznego nadpisywania wykrytego konfliktu |
| SIGINT / SIGTERM | Próba utrwalenia `interrupted`, bez następnych zapisów |
| SIGKILL / awaria procesu | Zostaje trwałe `running/started`; kolejny plan przecinającego się zakresu jest blokowany |
| Awaria LLM / blokada prywatności | Diagnoza lokalna pozostaje; brak nowej propozycji LLM, status częściowy |

```bash
fixplesk recovery status --digest SHA256_PRZERWANEGO_PLANU
```

Nie ma komendy „wznów w ciemno”. `reconcile` wymaga świeżego snapshotu,
notatki operatora, potwierdzenia zakończenia procesu i dokładnego hash.
Nie sprawdza za człowieka faktycznego zakończenia zdalnego procesu ani zdrowia aplikacji.
Po uzgodnieniu nadal potrzebne są nowy plan i nowe zatwierdzenie.

## Dane wysyłane do LLM

```toml
[llm]
backend = "openrouter"  # lub litellm po instalacji dodatku .[llm]
api_key_env = "OPENROUTER_API_KEY"
profile = "fast"
privacy_mode = "strict"
require_zdr = true
include_log_samples = false
max_attempts = 2

[llm.profiles]
fast = []  # Uzupełnij aktualne ID: openrouter/<dostawca>/<model>.
```

W trybie `strict` nie trafiają do promptu surowe logi, konta WP, adresy email,
prawdziwa domena, ścieżki, adresy IP, opisy wtyczek, tytuły/treść usterek ani
pobrane dokumenty. Pozostają wybrane, walidowane fakty techniczne i pseudonimy.
To **minimalizacja i pseudonimizacja**, nie zapewnienie nieodwracalnej anonimizacji.
Rzadki zestaw wersji może być identyfikujący. Tryb `redacted` jest jawnie opt-in
i heurystyczny; nie rozpoznaje wszystkich nazw osób w dowolnym tekście.

```bash
fixplesk llm-preview --snapshot snapshot-live.json --output przed-wyslaniem.json
# Klucz ustaw bez zapisywania w historii powłoki:
read -r -s -p 'OpenRouter API key: ' OPENROUTER_API_KEY; echo
export OPENROUTER_API_KEY
fixplesk diagnose --domain example.com --llm --allow-remote --output raport-llm.json
```

Podgląd nic nie wysyła. Pseudonimy powstają od nowa przy kolejnym żądaniu;
podgląd nie jest zatwierdzonym skrótem przyszłego requestu i nie pobiera korpusu KB.
Oba backendy wymuszają `provider.data_collection=deny`, `zdr=true`,
`require_parameters=true`. Brak zgodnego endpointu nie wyłącza ochrony.
Nie konfigurujemy zewnętrznych callbacków/telemetrii SDK; rozszerzenia środowiska
operatora pozostają poza tą granicą. Szczegóły: `docs/PRIVACY.md`.

## Testy Docker i digital twin

```bash
# Ze źródeł; wymagają Docker Engine + Compose v2 i sieci podczas budowania.
bash scripts/test_offline_docker.sh   # nowy profil runtime network_mode: none
bash scripts/test_twin_docker.sh
bash scripts/test_wordpress_docker.sh

# Te same scenariusze symulatora można uruchomić bez Dockera:
python -m pip install -e '.[dev]'
python -m pytest tests/twin -q
```

Nowy profil offline uruchamia testy procedur i stanowy model docroot w pamięci, bez
sieci i bez Pleska. Starsze laboratorium HTTP ma izolowaną sieć, 2 tenantów, model Plesk/WP Toolkit,
użytkowników WordPress i kontrolowane błędy. Profil WordPress uruchamia rzeczywisty
WordPress, PHP, WP-CLI i MariaDB z celowo wadliwą wtyczką oraz trzema rolami.
Żadne nie jest pełnym, licencjonowanym Pleskiem. Skrypty usuwają po testach wyłącznie
nazwane wolumeny laboratorium. Wyniki zapisują do `test-results/`.

**W tym środowisku wykonano testy lokalne, w tym serwer HTTP twin. Docker nie był
dostępny; testów uruchomionych w Dockerze ani pięciu testów rzeczywistego WordPressa
nie przedstawiamy jako zaliczonych.** Wyniki i zakres: `docs/TESTING.md`.

Repozytorium wskazane w zadaniu jest mapą obserwacji/usług, a nie emulatorem Pleska.
Adapter nie zastępuje jego podpisanego resolvera. Szczegóły, źródła i opcjonalny
test zgodności po dokładnym SHA commita: `docs/DIGITAL_TWIN.md`.

## Migracja, dokumentacja, budowanie

Nie ma aliasu `import pleskme` ani automatycznego przenoszenia stanu.
Przeczytaj `docs/MIGRATION.md`; nie uruchamiaj równolegle starej i nowej wersji
w różnych katalogach blokad. Dodatki PHP są również przemianowane. W 0.4.0 nie zmieniono ich kodu ani wersji; pozostają oddzielnym wydaniem 0.3.0.

Dokumentacja security: `docs/security-research/`. Dokumentacja wcześniejszych funkcji: `OFFLINE`, `DOCROOT`, `RUNBOOK_CATALOGUE`,
`NON_LLM_LIBRARIES`. Zachowana dokumentacja: `PRIVACY`, `RECOVERY`, `DIGITAL_TWIN`, `SECURITY`, `DSL`,
`ARCHITECTURE`, `INTEGRATIONS`, `TOOLS`, `REQUIREMENTS_MATRIX`, `TESTING` w `docs/`.
Oryginały zachowano bez zmian w `docs/specification/`.

```bash
python -m pytest --cov=fixplesk --cov-report=term-missing
PYTHONPATH=src python scripts/generate_reference.py
python scripts/build_release.py
```

Dodatki: WordPress agent jest tylko odczytowy; rozszerzenie Plesk jest viewerem
raportów, nie webowym terminalem root. Reguły LLM są wyłącznie propozycjami.
Kody CLI: 0 sukces/prawidłowy dry-run, 2 odmowa/błąd wejścia, 3 wynik częściowy
lub zablokowany dry-run, 4 nieudane wykonanie (także `compensated`), 130 przerwanie. `docroot-plan` zwraca 3
dla zablokowanej propozycji; `triage` zwraca 0 dla poprawnie wykonanej analizy,
także gdy wszystkie hipotezy wymagają dowodów — nie oznacza to zgody na naprawę.
