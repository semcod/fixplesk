# Biblioteki zamiast LLM: decyzje, orkiestracja i analiza danych

**Stan przeglądu: 15 września 2026.** Opisy możliwości poniżej wynikają z dokumentacji
projektów. Dobór do fixplesk, wymagania bezpieczeństwa i kolejność wdrażania są
rekomendacją projektową, a nie zapewnieniem autorów bibliotek o naprawianiu Pleska.
Przegląd dokumentacji nie oznacza benchmarku, audytu podatności ani uruchomienia
wszystkich bibliotek. Nie dodano ich wszystkich jako zależności.

## Wniosek projektowy

Nie potrzebujemy jednego „zamiennika mózgu LLM”. Dzielimy zadanie na elementy,
które mają różne wymagania: poprawne dane, wiedzę dziedzinową, rozstrzyganie warunków,
planowanie kolejności, bezpieczne wykonanie i trwałość. Żadna sama biblioteka nie
zapewnia wszystkich sześciu. Dopiero kontrakty pomiędzy nimi pozwalają wyjaśnić,
dlaczego dany krok ma sens i co oznacza jego niepowodzenie.

Dla obecnego rozmiaru fixplesk rekomenduję podstawę: Pydantic + lokalne reguły YAML,
jawne stany dowodów, graphlib i istniejący Executor/SQLite. Opcjonalnie NetworkX do
złożonych zależności, scikit-learn do wyszukiwania, Z3 do sprawdzania rozbudowanych
ograniczeń. Pełny system rozproszony dodaj dopiero po wykazaniu takiej potrzeby.

## Porównanie rozwiązań i status w wydaniu

| Biblioteka / mechanizm | Do czego przydaje się w tym projekcie | Główne ograniczenie | Status 0.3.0 |
|---|---|---|---|
| Pydantic | Kontrakty snapshotów i dowodów, ścisłe bool, zakaz obcych pól | Waliduje kształt, nie autentyczność faktu | Używany i testowany |
| Własny DSL + YAML | Znane hipotezy, wymagania, naprawa, rollback, uzasadnienie | Katalog trzeba przeglądać i utrzymywać | Używany: 32 reguły + 22 procedury |
| graphlib | Kolejność wynikająca z zależności i wykrywanie cykli | Nie wykonuje kroków ani nie utrwala stanu | Używany, testowany |
| NetworkX | Większe grafy zależności, analiza węzłów współdzielonych | Graf nie jest pozwoleniem na restart | Opcjonalny adapter kolejności, testowany |
| scikit-learn TF-IDF | Lokalne wyszukiwanie podobnego błędu/procedury | Podobieństwo nie ustala przyczyny | Opcjonalny adapter, testowany |
| statistics / MAD | Prosta, odporna analiza odchylenia pojedynczej metryki | Brak sezonowości i związku przyczynowego | Własna funkcja, testowana |
| Z3 | Spełnialność formalnych ograniczeń planu | Solver nie rozpoznaje kłamliwych obserwacji | Prosty opcjonalny adapter; test runtime pominięty |
| transitions | Czytelne automaty stanów, warunki i warianty hierarchiczne | Sam automat nie daje trwałości po awarii | Przegląd, bez integracji |
| durable_rules | Dopasowanie wielu faktów i reguł przez RETE | Zgodność/build i obsługa skutków wymagają oceny | Przegląd, bez integracji |
| Temporal Python SDK | Trwała koordynacja dłuższych procesów i obsługa błędów | Serwer, operacje, idempotencja i jawne polityki retry | Przegląd, bez integracji |
| Tenacity | Limitowane ponawianie wybranych przejściowych błędów odczytu | Nie rozwiązuje nieznanego wyniku zapisu | Przegląd, bez integracji |
| Drain3 | Grupowanie nowych i powtarzalnych komunikatów logów | Template/maska nie dowodzą diagnozy ani anonimowości | Przegląd, bez integracji |
| Polars | Agregacje większych zbiorów i analiza okien czasu | Nadal trzeba zdefiniować poprawne metryki/okna | Przegląd, bez integracji |
| DuckDB | Lokalne analityczne SQL nad zbiorem zdarzeń | To nie magazyn blokad produkcyjnego Executora | Przegląd, bez integracji |
| pgmpy | Modele zależności probabilistycznych i wnioskowanie | Potrzebne dane, kalibracja i uzasadnione priory | Przegląd, bez integracji |
| Ansible check/diff | Przegląd skutków istniejących playbooków administratora | Zależy od obsługi konkretnego modułu; nie uniwersalny rollback | Przegląd, bez integracji |

## 1. Kontrakty i reguły: Pydantic, lokalny DSL, RETE

Pydantic udostępnia ścisłą walidację ograniczającą konwersje typów. W fixplesk
wykorzystano `StrictBool`: brak katalogu musi być jawnym `false`, a nie pustą listą
albo napisem interpretowanym jak boolean. To użyteczne przed każdym silnikiem reguł.
Źródło: [Strict mode](https://docs.pydantic.dev/latest/concepts/strict_mode/).

Własny DSL jest tutaj rozsądniejszy od przepisywania całości do nowego frameworka:
22 procedury mają jawne przesłanki, trace, kontrprzykłady i STOP. Łatwo wskazać,
która dana zablokowała decyzję. Wadą jest koszt ręcznego utrzymania wiedzy — nie
należy go ukrywać za stwierdzeniem, że system „sam rozwiązuje wszystko”.

durable_rules to kandydat, gdy liczba współzależnych faktów i zdarzeń znacznie wzrośnie.
Projekt dokumentuje silnik RETE z rdzeniem w C i API Pythona do faktów/zdarzeń.
Nie wdrożyłem go: dla obecnego katalogu zysk nie uzasadnia dodatkowej warstwy.
Przed adopcją potrzebne są testy zgodności Pythona, budowania, wygaszania faktów
i uzyskiwania śladu decyzji. Sama nazwa „durable” nie zastępuje projektu dziennika
skutków zdalnych. Źródło: [repozytorium durable_rules](https://github.com/jruizgit/rules).

## 2. Kolejność i zależności: graphlib oraz NetworkX

`TopologicalSorter` w standardowej bibliotece Pythona porządkuje zadania według
poprzedników; cykle oznaczają brak pełnej kolejności. Dla fixplesk oznacza to np.
`identity → path_scope → layout → backup → approval → revalidate_live → write → verify`.
Nasza walidacja jest celowo ostrzejsza: nie dopisuje automatycznie brakujących
węzłów zależności i odrzuca cały graf z cyklem, zamiast wykonywać jego część.
Źródło: [graphlib](https://docs.python.org/3/library/graphlib.html).

NetworkX oferuje topologiczne generacje, przodków i potomków grafu. Nadaje się do
analizy, które witryny dzielą usługę lub od czego zależy dany test. W 0.3.0 dodano
**tylko alternatywny backend kolejności** z kontrolą cykli i testem zgodności
z graphlib. Nie dodano automatycznej równoległości napraw ani wykrywania całego
rzeczywistego grafu Pleska. Źródło: [DAG algorithms](https://networkx.org/documentation/stable/reference/algorithms/dag.html).

Przykładowe działające polecenia:

```bash
fixplesk workflow-order
fixplesk workflow-order --backend networkx
```

## 3. Jawny stan procesu: transitions i Temporal

transitions jest lekkim automatem stanów z rozszerzeniami. Nadaje się do modelowania
stanów `validated`, `approved`, `writing`, `verifying`, `needs_recovery` i do blokowania
nielegalnych przejść. Nie wolno utożsamiać stanu obiektu w pamięci z trwałym zapisem,
że zdalna komenda została albo nie została wykonana.
Źródło: [transitions](https://github.com/pytransitions/transitions).

W wydaniu 0.3.0 użyto prostego własnego modelu przejść, bez nowej zależności.
`protocol-simulate` nie uruchamia poleceń. Produkcyjny `Executor + Store` z 0.2.0
pozostaje osobny i zachowuje trwałe zapisy przed dispatch. Nie ma pozornego nowego
orchestratora opartego jedynie na zmiennej `state`.

Temporal jest uzasadniony dla procesów trwających dłużej, wymagających wielu workerów,
trwałych timerów lub ręcznych akceptacji poza pojedynczym CLI. Dokumentacja SDK
opisuje błędy, timeouty i retry. Dla napraw nadal trzeba zaprojektować idempotencję,
limit próśb, uzgodnienie wyniku i kompensację. Nie wolno bezrefleksyjnie owinąć
`plesk ... --update` aktywnością z domyślnymi ponowieniami. Wymagany byłby także
osobny serwer i procedura jego utrzymania; dlatego nie dodano integracji.
Źródło: [Temporal Python error handling](https://docs.temporal.io/develop/python/best-practices/error-handling).

## 4. Ograniczenia: Z3 zamiast „model uznał, że będzie dobrze”

Z3 sprawdza formuły i zależności logiczne; bindings Pythona pozwalają opisać np.
wymóg jednego celu, limity współbieżności, ograniczenia budżetu i brak jednoczesnych
zmian współdzielonej usługi. Poprawność formuły nie dowodzi prawdziwości danych.
Źródło: [Z3](https://github.com/Z3Prover/z3).

W 0.3.0 adapter jest celowo niewielki: audytuje koniunkcję bramek boolean i porównuje
wynik z referencyjnym wariantem built-in. To **nie optymalizator planów napraw**,
nie model przyczynowy i nie zastępstwo kontroli uprawnień. UNKNOWN nie daje zgody.
Brak biblioteki albo nieokreślony wynik solvera daje jawny błąd, bez fallbacku
osłabiającego wymagania. Test rzeczywistego backendu jest pominięty w tym środowisku,
gdzie Z3 nie był zainstalowany; test odmowy przy braku backendu został wykonany.

```bash
# Opcjonalne: wymaga przygotowanych zależności.
python -m pip install '.[solver]'
fixplesk docroot-plan --input examples/offline/docroot-input.json --backend z3
```

Dla kilku warunków prosty `all(value is True ...)` pozostaje czytelniejszy. Korzyść
z solvera pojawi się dopiero przy rzeczywistych, złożonych ograniczeniach.

## 5. Logi i wyszukiwanie: Drain3 oraz scikit-learn

Drain3 uczy się szablonów komunikatów, grupuje podobne linie i oferuje maskowanie
zmiennych oraz utrwalanie stanu wydobytych wzorców. Może pomóc zmniejszyć szum
w dużych logach Pleska/PHP, zanim człowiek dopisze nową regułę. Nowy klaster nie
staje się automatycznie diagnozą. Źródło: [Drain3](https://github.com/logpai/Drain3).

Szczególnie ważne: template może początkowo zawierać literalną nazwę użytkownika,
ścieżkę lub token. Maski usprawniają grupowanie, ale nie zapewniają pełnej anonimizacji.
Nie podłączono Drain3 do granicy LLM i nie uznano wyników jego uczenia za zaufany kod.
W przyszłej integracji potrzebne byłyby limity klastrów, izolacja tenantów, kontrola
retencji i manualny przegląd nowych wzorców.

scikit-learn TF-IDF jest prostym sposobem zamiany tekstu na wektory do lokalnego
wyszukiwania. W 0.3.0 działa opcjonalny indeks znakowych n-gramów 3–5 nad **katalogiem
procedur**, a nie nad pełnym prywatnym korpusem. Trening wektoryzatora następuje
lokalnie przy zapytaniu; nie pobiera embeddingów ani modelu z internetu.
Źródło: [Feature extraction](https://scikit-learn.org/stable/modules/feature_extraction.html).

```bash
python -m pip install '.[analysis]'
fixplesk runbooks search 'AH01075 PHP FPM socket' --backend sklearn
```

Wynik podobieństwa 0–1 służy rankingowi dokumentów. Nie należy opisywać go jako
prawdopodobieństwa, że FPM jest przyczyną awarii. Domyślny backend tokenowy działa
bez scikit-learn i również nie autoryzuje zmian.

## 6. Metryki: MAD, Polars, DuckDB i modele anomalii

W 0.3.0 dodano `metrics-check`: medianę, medianowe odchylenie bezwzględne (MAD)
i opisowe odchylenie nowych wartości. Przy zerowym MAD wynik jest nieokreślony,
nie „nieskończona pewność” ani automatyczny sukces. Odrzucane są stringi, booleany,
NaN, nieskończoności i przepełnienie arytmetyki. Nie ma pobierania metryk live.

```bash
fixplesk metrics-check --input examples/offline/metrics.json
```

Polars nadaje się do agregacji danych w większych zbiorach i optymalizacji leniwych
zapytań. Można nim przygotować serie liczby 503, czasów odpowiedzi i wykorzystania
puli na wspólnej osi czasu. Źródło: [Polars lazy usage](https://docs.pola.rs/user-guide/lazy/using/).

DuckDB udostępnia SQL i relacyjne API wewnątrz procesu Pythona; to kandydat do
lokalnej analizy zbiorów zdarzeń. Rozdzieliłbym bazę analityczną od transakcyjnego
Store odpowiedzialnego za blokady i journal napraw. Nie otwierałbym z CLI dowolnego
SQL dostarczanego przez LLM/użytkownika z uprawnieniami do plików systemu.
Źródło: [DuckDB Python API](https://duckdb.org/docs/current/clients/python/overview).

IsolationForest/LOF i podobne metody scikit-learn mogą później sygnalizować anomalie
wielowymiarowe. Wymagają sprawdzenia danych treningowych, rozkładu obciążenia,
sezonowości i liczby fałszywych alarmów; nowość nie jest automatycznie błędem.
Nie zaimplementowano tych modeli w wydaniu. Źródło:
[Outlier/novelty detection](https://scikit-learn.org/stable/modules/outlier_detection.html).

## 7. Wnioskowanie probabilistyczne: pgmpy

pgmpy oferuje grafowe modele probabilistyczne i metody wnioskowania. Przykładowy
przyszły model mógłby łączyć `mount failure`, `missing socket`, `pool saturation`
i obserwowany HTTP 503. Źródło: [pgmpy](https://pgmpy.org/).

Bez uzasadnionych rozkładów warunkowych i danych z incydentów taki model tylko
opakowałby intuicję w liczby. Dlatego 0.3.0 nie drukuje „92% pewności” i nie ma
integracji pgmpy. Priorytety procedur i pokrycie przesłanek są jawnie heurystyczne.
Do wdrożenia potrzebne byłyby m.in. podział czasowy danych, walidacja poza próbką,
analiza kalibracji oraz oddzielenie tenantów i rodzajów instalacji.

## 8. Ponawianie i istniejące narzędzia operacyjne

Tenacity daje kontrolę liczby prób, czasu, opóźnień i jitter. Jest użyteczne dla
wybranych, bezpiecznych operacji o przejściowych awariach. W fixplesk reguła projektowa
brzmi: retry nie może zmienić NIEZNANEGO wyniku mutacji w „spróbuj jeszcze raz”.
Źródło: [Tenacity](https://tenacity.readthedocs.io/en/latest/).

Przykładowa przyszła polityka to najwyżej kilka prób obserwacji HTTP przy błędzie
połączenia, lecz nigdy retry zapisu przy niepewnym skutku. Błąd autoryzacji, konflikt
wersji i błąd składni nie są przejściową awarią do maskowania. Nawet odczyt WP-CLI
może uruchamiać kod instalacji; wymaga oceny backendu, nie tylko etykiety „read”.
W tej wersji nie dodano zależności Tenacity ani dekoratorów wokół mutacji.

Ansible check/diff może uzupełniać istniejące procedury administratora, ale dokumentacja
wyraźnie uzależnia wynik od wsparcia konkretnego modułu. Nie jest to ogólne sandboxowanie
komend ani automatyczny rollback. Integracja musiałaby traktować playbook jako
przeglądany adapter z własną wersją i skutkami ubocznymi, nie arbitralny plik od modelu.
Źródło: [Ansible check/diff](https://docs.ansible.com/projects/ansible/latest/playbook_guide/playbooks_checkmode.html).

## Kolejność dalszego rozwoju — propozycja, nie funkcje obecnego wydania

Najpierw dodałbym uwierzytelnione kolektory EvidenceBundle z czasem źródłowym,
pozytywną identyfikacją i testami zakresów. Następnie adapter docroot do produkcyjnego
Executora: parsowanie realnych odczytów Pleska, preimage, blokada, mierzalne postchecki,
kontrola dryfu i kompensacja parametru. Dopiero potem analizę większych logów przez
Polars/Drain3 i złożony solver albo Temporal, jeżeli skala faktycznie tego wymaga.

Przed każdą taką integracją: testy na niepowodzenie, brak danych, zmienioną wersję
narzędzia, sprzeczny wynik, zanik połączenia po efekcie, restart procesu i konflikt
z drugim operatorem. Osobno trzeba utrzymywać granicę danych wysyłanych na zewnątrz.
Żadna nowa biblioteka nie może jej omijać przez callback, telemetrykę lub automatyczne
pobranie kontekstu.
