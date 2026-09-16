> Bieżące wydanie 0.6.0: [wyniki](TESTING_0.6.0.md). Poniżej historyczny raport 0.3.0.

# fixplesk 0.3.0 — wyniki weryfikacji

Data: 15 września 2026. Wyniki odnoszą się do dołączonego kodu, nie do serwera
użytkownika. Wydanie rozwojowe; zaliczenie testów nie jest certyfikacją Pleska ani
potwierdzeniem, że każda naprawa będzie odpowiednia na produkcji.

## Wykonany pełny przebieg

```text
438 passed, 6 skipped in 24.07s
```

444 zebrane przypadki: 438 zaliczonych, 6 pominiętych, 0 nieudanych.
W tym 186 zaliczonych nowych testów w `tests/offline` oraz 1 pominięty test Z3.
Bazowe 252 testy wydania 0.2.0 pozostają zaliczone. Zmieniono oczekiwanie numeru
wersji i liczby reguł zgodnie z wydaniem, nie usunięto zabezpieczeń regresji.

Pokrycie instrukcji Python pakietu: **87,32%**, tj. 3332 z 3816 instrukcji;
484 niepokryte, 3 wyłączone. To pokrycie instrukcji/wierszy, **nie pokrycie gałęzi**,
nie procent spełnienia specyfikacji ani dowód braku błędów. Katalogi `lab`, testy
i skrypty nie są w mianowniku `--cov=fixplesk`.

Odtworzenie w środowisku z przygotowanymi zależnościami:

```bash
PYTHONPATH=src pytest -q -o faulthandler_timeout=25 \
  --junitxml=docs/validation/pytest.xml \
  --cov=fixplesk --cov-report=json:docs/validation/coverage.json \
  --cov-report=term-missing
```

Surowe wyniki: `docs/validation/pytest.txt`, `pytest.xml`, `coverage.json`.
Historyczne wyniki 0.2.0 znajdują się w `docs/validation-v0.2.0` i
`docs/TESTING-0.2.0.md`; nie są przedstawiane jako pomiar bieżącego wydania.

## Nowa diagnostyka i decyzje offline

Przetestowano 22 procedury, 52 hipotezy oraz pokrycie katalogiem 30 nazwanych
sygnatur i kodów HTTP 403/404/500/502/503/504. Testy hipotez sprawdzają zarówno
komplet wymaganych faktów, jak i odwrócenie przesłanki. Katalog obejmuje 61 kontroli.

Testy obejmują: strict bool bez cichej konwersji, brak informacji, sprzeczność,
nieaktualność, obserwacje z przyszłości, nieudany nowszy odczyt, granice TTL,
izolację tenant/subscription, deterministyczny raport dla zadanego czasu i
niedopuszczanie eksportu nowej diagnozy jako wykonywalnej naprawy. Zmiana katalogu
przez jednego wywołującego nie wpływa na innych mimo cache danych w procesie.
Cache dotyczy wyłącznie dołączonego katalogu; nie obejmuje faktów tenantów.

Dla docroot sprawdzono zapisane definicje `--help`, kod błędu odczytu, właściwe
`-www-root`, `--update` albo rzeczywiście wykryte `-u`, rozróżnienie site/subdomain,
rodzica, zakres ścieżek, symlinki, niejednoznaczne kopie, poprzednią wartość,
blokowanie opcji z przykładu wejściowego i dopuszczenie wp-config poziom wyżej.
Układ niestandardowy pozostaje ręczny, a nie uznany automatycznie za uszkodzony.

Nowe CLI offline uruchamiano z atrapami, które zgłaszają błąd przy próbie połączenia,
startu procesu, live Collectora, odczytu konfiguracji LLM albo wywołania modelu.
Test regresji potwierdza, że nowe swobodne treści raportu nie trafiają do ścisłego
payloadu LLM. Wyjście raportu może zawierać lokalne dane operacyjne; to nie obietnica
anonimowości wszystkich plików na dysku.

## Algorytmy bez LLM

Rzeczywiście uruchomiono graphlib oraz NetworkX: zgodność kolejności, cykle,
brakujące i zduplikowane węzły. Rzeczywiście uruchomiono lokalne wyszukiwanie TF-IDF
w scikit-learn. Przetestowano medianę/MAD, zerową dyspersję, wartości niefinitywne,
limity danych i zakresy arytmetyki. Nie jest to benchmark jakości klasyfikacji.

Wbudowane bramki przetestowano m.in. dla wszystkich 27 kombinacji trzech stanów
bool/unknown. Adapter Z3 obsługuje brak zależności, ale **nie uruchomiono solvera**.
Jedyny test runtime Z3 jest pominięty. Nie twierdzimy, że Z3 optymalizuje plany:
obecny adapter jest prostą alternatywną oceną ograniczeń bool.

## Symulacje awarii i zachowane testy

Nowy model docroot to stanowy obiekt w pamięci, nie serwer Plesk ani WordPress.
Wykonane przypadki obejmują: brak zmian w dry-run, sukces, błąd przed zapisem,
błąd po znanym zapisie, negatywny health-check, utratę odpowiedzi, zmianę obcego
operatora, nieudany rollback, dryf przed zapisem i brak naruszenia drugiego tenanta.
Osobny test sprawdza, że kompensacja odnosi się do wybranego kandydata, a nie do
pierwszego elementu listy. Dziennik tego modelu jest wyłącznie w pamięci.
`examples/offline/docroot-twin-scenarios.json` zawiera wykonane demonstracje;
nie doliczono ich ponownie do liczby testów.

Zachowane 24 scenariusze starszego HTTP twin zostały uruchomione przez lokalny
serwer HTTP. Sprawdzają m.in. role WordPress, izolację tenantów, naprawę wtyczki,
kompensacje, utratę odpowiedzi i kontrolę nierozliczonego stanu. Pozostałe testy
regresji obejmują rzeczywiste SIGKILL lokalnego procesu po zapisie dziennika SQLite.
Nie są to odczyty ani operacje rzeczywistego Pleska/WP Toolkit/SSH.

## Docker i pozostałe granice

**Docker nie był dostępny.** Nie budowano i nie uruchamiano żadnego z trzech profili:
HTTP twin, WordPress+MariaDB oraz nowego runtime offline z `network_mode: none`.
Pięć testów prawdziwego WordPressa pominięto z tego powodu. Suma pominiętych:
5 WordPress + 1 Z3 = 6. Dołączone workflow CI są konfiguracją, nie dowodem ich
wykonania przez GitHub Actions.

Sprawdzono statycznie YAML Compose/CI, politykę nowego profilu offline (brak
sieci runtime, brak portów/montowań hosta, read-only, cap_drop ALL), składnię pięciu
skryptów Bash, parserem AST 69 plików Python oraz `php -l` czterech plików PHP/PHTML.
Nie jest to walidacja konfiguracji przez silnik Docker. Wyniki w
`docs/validation/static-checks.json`.

Nie wykonywano płatnych wywołań LLM, zmian docroot na produkcji, pełnego restore
backupu, testów wszystkich wersji Pythona z deklarowanego zakresu ani audytu
zewnętrznych zależności. Sieć może być potrzebna do pobrania zależności/obrazów na
etapie instalacji, mimo że późniejsza analiza zapisanych danych działa offline.

Środowisko wykonania: Python 3.13.5, pytest 9.0.2, pytest-cov 7.0.0,
Pydantic 2.13.4, httpx 0.28.1, PyYAML 6.0.3, NetworkX 3.6.1,
scikit-learn 1.8.0, setuptools 82.0.1. To wersje użyte tutaj, nie gwarancja, że są
najnowszymi dostępnymi wydaniami.

## Budowanie i test instalowalnego pakietu

Zbudowano wheel i sdist przez backend setuptools w przygotowanym środowisku,
bez pobierania zależności podczas budowania. Wheel zainstalowano przez
`pip --no-index --no-deps --target` do osobnego katalogu. Z `/tmp`, bez `src` w
PYTHONPATH, sprawdzono wersję, walidację reguł i procedur, schemat docroot, triage,
propozycję docroot, NetworkX, wyszukiwanie scikit-learn oraz medianę/MAD.
Generator przykładów działa również z zainstalowanym wheel i laboratorium z
archiwum źródłowego. Wyniki: `docs/validation/wheel-smoke.json`.
To **nie** test instalacji zależności na czystym komputerze.
