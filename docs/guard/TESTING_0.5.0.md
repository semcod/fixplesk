# Weryfikacja fixplesk 0.5.0

## Wynik

**658 zaliczonych, 6 pominiętych, 0 nieudanych, 0 błędów testu. 664 unikatowe przypadki.**
Nowy moduł assurance: **118 zaliczonych**. Pokrycie instrukcji Python całej paczki: **87,48%** (5198/5942). To nie jest pokrycie gałęzi, procent odporności na atak ani certyfikacja produkcyjna.

Testy wykonano w Pythonie 3.13.5 na Linuksie, w pięciu rozłącznych partiach; XML i pokrycie scalono, kontrolując duplikaty przypadków. Zakres: assurance 118; offline/secops/e2e 288 zaliczonych + 6 skip; moduły główne 197; kontrakty/transport 31; HTTP twin 24. Pełne logi i surowe raporty: `docs/validation`.

Dwa monolityczne przebiegi i jeden przebieg bazowy zostały przerwane przez limit narzędzia wykonawczego przed końcem. Nie przedstawiamy ich jako zakończonych. Zaliczone liczby dotyczą kompletnych, późniejszych partii. Wyłączono automatyczne ładowanie niepowiązanych pluginów pytest; dołączono jawnie pytest_cov.

W dwóch testach rzeczywistego fork+SIGKILL Python zgłosił DeprecationWarning o fork w wielowątkowym procesie pomiaru pokrycia. Testy zakończyły się sukcesem. Nie jest to użycie fork w produkcyjnym silniku; testowy harness wymaga dalszej izolacji dla przyszłych wersji Pythona.

## Naprawdę wykonane

- Odczyt i skan syntetycznych plików; brak podążania za symlinkami/hardlinkami i odczytu FIFO; limity, różnice i brak surowych sekretów w wyniku.
- Rzeczywiste wygenerowanie i wykonanie read-only Pythona przez sealed memfd; akceptacja hash, odmowa zmienionego skryptu, manifest i trwałe kopie.
- Rzeczywisty lokalny `fchmod`, cofnięcie po jawnej zgodzie, odmowa przy konflikcie oraz nierozliczonym stanie. Sondy HTTP i usług w tych testach są atrapami.
- Rzeczywisty SIGKILL procesu testowego przed zmianą praw i po niej; trwały write_intent i blokada kolejnego planu. Dodatkowo zachowano starszy test zabicia procesu Executora.
- Parsery i cache KEV, EPSS, Wordfence, sum WP, HIBP i wskaźników SHA-256; HTTPX MockTransport, błędy autoryzacji/limitów/redirectów i niezgodne formaty.
- Porównanie podzbioru numerycznych wersji z rzeczywiście uruchomionym lokalnym PHP `version_compare`; wersje beta i inne nierozpoznane postacie nie są zgadywane.
- Nowe CLI i regresja wcześniejszych funkcji; lokalny HTTP twin. Demo `scripts/demo_guard.py` wykonało odczyt skryptem i zmiany praw, używając jawnie syntetycznych baz i obserwacji.

## Pominięte i niepotwierdzone

5 testów wymaga uruchomionego WordPressa w Dockerze; 1 wymaga opcjonalnego Z3. Docker/podman nie były dostępne. Dodano profil `docker/compose.guard.yml` z runtime bez sieci, ale go NIE uruchomiono. Obraz nie zawiera PHP; testy porównujące PHP mają prawo zostać pominięte również w tym profilu.

Nowy klient HTTPS próbował pobrać KEV i sumy WP; oba odczyty zakończyły się błędem transportu. Nie obniżono wymagań TLS i nie włączono niezweryfikowanych proxy. Nie było udanych live transferów przez klient tego wydania. `docs/guard/feed-live-smoke.json` przechowuje rzeczywisty wynik.

Nie wykonano płatnych wywołań Wordfence/HIBP/LLM, zapytań dla rzeczywistych adresów lub haseł, testu produkcyjnego Pleska/SSH/SMTP/IMAP, SQL, restore całej bazy ani zmian w witrynie użytkownika. Wersje minimalne 3.11/3.12 nie zostały osobno uruchomione w tej sesji. Integracje PHP zachowują wersję 0.3.0 i nie otrzymały nowej integracji kontroli haseł.

## Odtworzenie pomiaru

```bash
python -m pip install '.[dev]'
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python -m pytest -p pytest_cov tests/assurance --cov=fixplesk
python scripts/demo_guard.py --output-dir /tmp/fixplesk-guard-demo-new
bash scripts/test_guard_docker.sh
```

Ścieżka demo musi być nowa; demo odmawia nadpisania istniejącego drzewa. Build wymaga zaufanych zależności albo repozytorium lokalnego. Weryfikacja wheel poza źródłami i statyczne kontrole są opisane w aktualnych `docs/validation/wheel-smoke.json` i `static-checks.json`.

## Dystrybucja

Wheel zainstalowano offline przez `--no-index --no-deps` w osobnym venv. Zależności z przygotowanego środowiska udostępniono jawnie przez `.pth`; pierwszy odczyt bez tej ścieżki zgłosił brak Pydantic. Nie jest to test czystej instalacji wszystkich zależności z internetu. Dziewięć komend uruchomiono spoza źródeł i potwierdzono import z zainstalowanego wheel. Sprawdzono składnię trzech plików PHP, sześć schematów JSON i warunki profilu Docker statycznie. Ruff nie był zainstalowany i nie wykonano tego lintera.
