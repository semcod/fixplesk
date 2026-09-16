# Wyniki weryfikacji fixplesk 0.2.0

Data rzeczywistego uruchomienia: **2026-09-15T15:19:21.058230+00:00**. Środowisko: Linux,
Python **3.13.5**. Nie deklarujemy uruchomienia macierzy CI dla Pythona 3.11 i 3.12.

## Testy wykonane

**252 zaliczonych, 0 nieudanych, 0 błędów wykonania, 5 pominiętych.**
Zebrano 257 testów. Czas pytest: 16.165s. **Pokrycie instrukcji Python:
86.36% (2799/3241).**
To nie pokrycie wszystkich gałęzi ani dowód gotowości produkcyjnej.

Wśród zaliczonych są **24 scenariusze stanowego twin HTTP**:
Dwóch tenantów i trzy role WordPress, izolacja zakresów po obu stronach, brak efektów dry-run,
preflight/preconditions, udana zmiana i postcheck, cofanie odwrotną kolejnością,
błąd przed/po efekcie, utrata odpowiedzi po zapisie, konflikt wersji, nieudany rollback,
kill switch, zapis przerwania i kwarantanna, multisite i kontrolowane uzgodnienie.
Osobny test naprawdę zabija proces SIGKILL po zatwierdzonym wpisie journal i sprawdza
blokadę po ponownym otwarciu bazy. Nie zabija on prawdziwej komendy Plesk/WP.

Testy prywatności obejmują tryby strict/redacted, dane osobowe/sekrety w logach
oraz strukturach, HMAC per-request, brak niebezpiecznego fallbacku i obydwie ścieżki
wysyłki. HTTP i SDK dostawcy są atrapami, nie realnym API. Zachowano i uruchomiono
testy regresyjne pierwotnych kolektorów, DSL, transportów, zakresów i dodatków PHP.

Dodatkowo wykonano cztery scenariusze pokazowe przez rzeczywisty lokalny serwer HTTP,
z zapisanymi raportami: succeeded, compensated, needs_recovery i rollback_failed.
Stan drugiego tenanta pozostał niezmieniony. To osobne asercje demonstracji, nie
cztery dodatkowe testy doliczane do pytest. Raporty: twin-execution-examples.json.

## Inne wykonane kontrole

Sprawdzono składnię czterech plików PHP/PHTML, czterech skryptów Bash, skryptu Node oraz compileall
Python dla src/tests/lab/scripts. Parsowanie YAML obu Compose i obu workflow CI
zakończyło się poprawnie; to **nie** uruchomienie Docker Compose ani walidacja jego
modelu usług przez engine. Sprawdzono też brak portów hosta, privileged i docker.sock
w definicjach usług. Wyniki: validation/static-checks.json.

## Pominięte i niewykonane

Pięć skipów to **testy rzeczywistego WordPress + MariaDB w Dockerze**.
Docker CLI/daemon nie był dostępny. Nie wykonano budowania obrazów, compose up,
ani instalacji realnego WordPressa. Przygotowane profile i workflow nie są dowodem
ich wykonania. Uruchomienie na hoście z Dockerem:

```bash
bash scripts/test_twin_docker.sh
bash scripts/test_wordpress_docker.sh
```

Nie połączono się z rzeczywistym Pleskiem/WP Toolkit/SSH; nie wdrożono dodatków PHP
w panelu, nie wykonano płatnego żądania LLM ani pełnego restore kopii. Nie potwierdzono
podpisu Ed25519 upstream URI-twin i nie uruchomiono jego npm test (brak sieci w runtime).
Kod i dokumentacja wskazanego repozytorium zostały odczytane przez WWW.
Nie uruchomiono Ruff (brak modułu), audytu zależności ani niezależnego audytu bezpieczeństwa.
Nie gwarantujemy rozpoznania wszystkich danych osobowych w alternatywnym redacted.

## Powtarzanie testów lokalnie

```bash
python -m pip install -e '.[dev]'
python -m pytest -q --junitxml=docs/validation/pytest.xml \
  --cov=fixplesk --cov-report=json:docs/validation/coverage.json
PYTHONPATH=src:. python scripts/run_twin_showcase.py
PYTHONPATH=src python scripts/write_validation_summary.py
```

Pełne dowody: validation/pytest.xml, pytest-output.txt, coverage.json, summary.json,
static-checks.json i twin-execution-examples.json. Skipped nie oznacza passed.

## Instalacja z wheel

Sprawdzono instalację lokalnego wheel w osobnym venv z już dostępnymi zależnościami
(udostępnionymi przez plik .pth z istniejącego środowiska), poza katalogiem źródeł i bez PYTHONPATH. Nie była to sieciowa
instalacja zależności od zera. CLI --version/demo/rules/llm-preview/schematy/dry-run
przeszły smoke test; import wskazuje site-packages/fixplesk, nie kod źródłowy.
Wyniki poleceń są w validation/wheel-smoke.json.
