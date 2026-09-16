# Architektura 0.2.0

## Przepływ

```text
zaufany TOML -> autoryzacja celu -> Collector -> Snapshot + provenance + warnings
                                               |
                                           Normalizer
                                               |
                                    RuleEngine (YAML/JSON)
                                               |
                             findings + Plan + graph + reports
                                               |
          opt-in: catalogue/cache -> OutboundPrivacy -> LLM proposal (oddzielny plik, nie wykonanie)
                                               |
                 operator -> dokładny digest -> Executor -> nazwane adaptery
                                               |
                         blokady + SQLite + audyt + weryfikacja
```

`Snapshot`, `RuleSet`, `Plan` i `DiagnosticReport` to publiczne kontrakty Pydantic
ze `schema_version=1`, `extra="forbid"` i schematami eksportowanymi przez CLI.
Zdarzenia to objawy, nie dowody przyczyn. Pole `provenance` odróżnia konfigurację
wprowadzoną przez operatora od odczytu. Konflikt źródeł generuje ostrzeżenie;
ostatnia skuteczna metoda wygrywa. Brak źródła nie jest raportowany jako zdrowie.

Reguły `error.*` wiążą wszystkie warunki z tym samym zdarzeniem. Nie łączą
przypadkowej linii AH01075 z niezależnym kodem 503. Graf pokazuje relacje
instancja–konfiguracja–zdarzenie–reguła–narzędzie, bez wnioskowania o przyczynowości
lub statystycznej korelacji czasowej. Parser nie wyznacza wiarygodnej osi czasu
ze wszystkich formatów logów; analizuje ograniczony wycinek.

## Moduły

`config.py` — inventory i role; `security.py` — I/O, redakcja, granice plików.
`transport.py` — lokalny subprocess, OpenSSH i HTTP; `providers/` — adaptery.
`collector.py` — scalanie źródeł i batch; `normalizer.py` — sygnatury.
`dsl.py` — zamknięty interpreter; `tools.py` — rejestr operacji; `executor.py`
— zatwierdzenie i wykonanie. `store.py` — stan; `sources.py` — cache/FTS;
`llm.py` — propozycje; `diagnostics.py` — API offline; `reports.py`, `graph.py`,
`cli.py` — interfejsy użytkownika.

## Rozszerzanie

Kolektor zewnętrzny może zarejestrować entry point:

```toml
[project.entry-points."fixplesk.collectors"]
my_collector = "my_package:collect"
```

Funkcja `collect(config, target)` zwraca słownik z sekcjami `plesk`, `wordpress`,
`logs`, `observations`, `warnings`. Operator jawnie dodaje `plugins=["my_collector"]`
na najwyższym poziomie TOML. Brak automatycznego ładowania wszystkich pluginów.
To natywny zaufany kod Python — nie sandbox dla pluginów od klienta lub LLM.

Nowe narzędzie w API Python wymaga `ToolSpec`, modelu argumentów dziedziczącego
po `BoundArgs` i `ToolRegistry.register`. Nie można nadpisać istniejącej nazwy.
CLI nie ładuje przypadkowego kodu z plików DSL. Dodatkowy DSL ładowany przez
`--rules` zastępuje, a nie niejawnie łączy zestaw domyślny.

## Ograniczenia implementacyjne

Jeden wpis inventory = jedna instancja na dokładną nazwę domeny. Kilka instalacji
w różnych podkatalogach tej samej domeny wymaga rozszerzenia klucza celu w kolejnej
wersji. Identyfikatory subskrypcji są częścią deklaracji operatora, nie są
pozyskiwane z niezweryfikowanego snapshotu. Aktualizacja inventory po transferze
własności jest obowiązkiem operatora. Żaden proces HTTP rozszerzenia nie przyjmuje
konfiguracji root od klienta. Blokady są lokalne dla jednego wspólnego `state_dir`,
nie rozproszone między hostami. CLI nie jest daemonem ani kolejką zadań.

## Dodatkowe granice 0.2.0

privacy.py — strict/redacted, HMAC i leak guard; explain.py — wyjaśnienia statyczne;
recovery.py — inventory binding i ograniczone kompensacje; backup.py — lokalny
manifest i hash artefaktu; operations.py — ręczne uzgodnienie; twin.py — fakty
obserwacyjne bez uprawnień. Executor ma trwały dziennik przed dispatch, osobne
pre/postconditions, globalne/przecinające się zakresy i brak retry mutacji.

lab/ i tests/ nie wchodzą do produkcyjnego wheel. HTTP laboratorium nie osłabia
wymagania HTTPS produkcyjnych transportów. URI-twin nie staje się źródłem ACL.
Schemat planu zachowuje schema_version=1 z polami addytywnymi, ale hash i bramki
wykonania zmieniły kontrakt; stare zatwierdzenia trzeba odtworzyć po przeglądzie.


## Rozszerzenie 0.3.0

Nowy offline.py dołącza analizę procedur do DiagnosticReport.offline. docroot.py analizuje zapisane dowody i pomoc CLI, nie wywołuje Executora. local_analysis.py zawiera alternatywne backendy grafu/wyszukiwania, audyt bramek i MAD. workflow.py jest czystym modelem do testów, nie produkcyjnym schedulerem. lab/docroot_twin.py to stanowa symulacja w pamięci. Rdzeń Executor/Store i obowiązkowa granica LLM pozostają odrębne. Szczegóły i granice: OFFLINE.md, DOCROOT.md, NON_LLM_LIBRARIES.md.
