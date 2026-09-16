# Silnik decyzji bez LLM — fixplesk 0.3.0

## Co zmieniono względem dostarczonej specyfikacji

Materiały źródłowe zakładały moduły Collector → Normalizer → Rule Engine/DSL → Tools Executor,
a następnie LLM dopisujący objaśnienia i propozycje reguł. Zachowano ten podział, ale
rozbudowana warstwa objaśniająca nie wymaga już modelu: to lokalny katalog procedur,
warunków i uzasadnień. Jest to rozwinięcie specyfikacji, nie twierdzenie, że oryginały
zawierały gotowy silnik dowodowy. Oryginalne pliki są w `specification/` bez zmian.

Wydanie ma 22 procedury, 52 hipotezy i 61 kontroli. Katalog `data/runbooks.yml` jest
częścią wheel, nie jest pobierany z internetu. Normalizer rozpoznaje 30 nazwanych
sygnatur i dodatkowo kody HTTP. Zwykły DSL ma 32 reguły; nie należy dodawać do siebie
liczby reguł i hipotez i przedstawiać ich jako 84 automatyczne naprawy.

## Trzy różne poziomy „bez LLM”

1. `diagnose --offline --snapshot ...`, `triage`, `docroot-plan` i wyszukiwanie procedur:
   analizują pliki lokalne, nie zbierają danych z serwera, nie wywołują API i nie tworzą
   podprocesów. Użycie `--offline` razem z flagami LLM, pobierania źródeł lub domeny
   live jest odrzucane, zamiast po cichu uruchamiać kolektor.
2. `collect`, `preflight`, diagnoza `--domain`: LLM nadal nie jest potrzebny, ale
   operator jawnie dopuszcza odczyt serwera/HTTP. To nie jest tryb bez sieci.
3. `apply --execute`: wykorzystuje wcześniejszy Executor i trwały Store. Model LLM
   nie jest potrzebny do wykonania poprawnego, ręcznie zatwierdzonego planu. Zasady
   zakresu, backupu, rollbacku i nieznanego wyniku nie zależą od dostępności modelu.

Instalacja paczki i opcjonalnych zależności może wymagać sieci. Na hoście całkowicie
odciętym użyj przygotowanego wheelhouse. Ten ZIP nie zawiera wszystkich wheel zależności
ani obrazów kontenerowych. Znajdujący się w katalogu spis źródeł nie jest pełnym
lokalnym archiwum dokumentacji Pleska/WordPressa.

## Przepływ decyzji

```text
snapshot i logi
  → rozpoznane objawy (nie przyczyny)
  → właściwe procedury i konkurencyjne hipotezy
  → jawne fakty w zakresie domena + tenant + subskrypcja
  → TRUE / FALSE / UNKNOWN / STALE / CONFLICT
  → ślad sprawdzenia każdej przesłanki
  → najpotrzebniejsze odczyty lub warunkowa propozycja
  → osobne zatwierdzenie, executor, postcheck i odzyskiwanie
```

Każdy fakt ma `key`, ściśle boolean `value` albo null, `source`, czas ze strefą,
TTL oraz opcjonalny kod błędu. `"false"` i `0` nie są faktami FALSE. Pusty wynik,
permission denied i timeout nie są dowodem braku obiektu. Bieżąca nieudana obserwacja
nie jest pomijana tylko dlatego, że stara obserwacja miała wygodny wynik.

Sprzeczne świeże źródła dają CONFLICT nawet przy przewadze liczebnej jednego z nich.
Dane przeterminowane i dane z przyszłości nie mogą potwierdzać hipotezy. Raport
pokazuje źródła oraz liczby obserwacji. Nie interpretuje wpisanej nazwy źródła jako
podpisu, prawa dostępu ani dowodu, że odczyt faktycznie został przeprowadzony.

Wynik hipotezy to `needs_evidence`, `contradicted` albo
`supported_by_supplied_evidence`. Ostatni oznacza spełnienie warunków **według danych
wejściowych**, a nie zdalną walidację prawdy o serwerze. Nie ma wymyślonych procentów
pewności; licznik pokrycia przesłanek jawnie nie jest prawdopodobieństwem.

Odczyty są uszeregowane według redakcyjnego priorytetu procedury, liczby hipotez,
które mogą rozstrzygnąć, oraz względnego kosztu 1–10. To heurystyka planowania,
nie wyliczona Bayesowska wartość informacji. Koszt nie jest prognozą czasu ani
opłat. Brak dopasowanej procedury nie oznacza sprawnego systemu.

## Uruchomienie

```bash
fixplesk diagnose --offline --snapshot snapshot.json --format html --output diagnoza.html
fixplesk triage --snapshot snapshot.json --format markdown --output triage.md
fixplesk triage --snapshot snapshot.json --evidence evidence.json \
  --format json --output triage.json --plan-out plan-opisowy.json
fixplesk runbooks list
fixplesk runbooks show document_root
fixplesk runbooks validate
fixplesk runbooks search 'AH01075 PHP FPM socket'
fixplesk schema evidence --output evidence.schema.json
```

Plan eksportowany przez `triage --plan-out` składa się wyłącznie z `suggest`.
Nie zawiera `call_tool` ani `verify`, nie nadaje zgody na zmianę. Pełne rozgałęzienia,
rollback i ślad dowodów znajdują się w raporcie triage; plan opisowy jest skrótem
procedur, nie automatycznym wyborem jednej hipotezy.

## Co raport objaśnia krok po kroku

Dla każdego kroku: cel, czynność, co ma zostać zweryfikowane i co zrobić po błędzie.
Dla każdej hipotezy: wymagane fakty, status poszczególnych przesłanek, dlaczego dana
zmiana mogłaby pomóc, minimalną warunkową naprawę, zakres rollbacku i STOP.
Dla całej diagnozy: identyfikator i hash katalogu, hash wejścia, brakujące kontrole,
nieobsługiwane sygnatury oraz reakcję na awarię LLM/transportu/rollbacku.

Pełny katalog do czytania: `RUNBOOK_CATALOGUE.md`. To autorskie procedury operacyjne
z referencjami do dokumentacji, nie potwierdzenie, że każdą naprawę przetestowano na
Plesku. Zmiany niewspierane przez Executor pozostają ręczne.

## Przykłady interpretacji

**AH01075 + HTTP 503:** najpierw ustal, czy problem dotyczy mapowania, socketu,
życia puli, przeciążenia czy WordPressa. Sam kod nie daje zgody na restart.
Przy braku danych raport wyliczy odczyty. Gdy mount jest niezdrowy, odrębna hipoteza
każe zatrzymać zmiany aplikacji, zamiast tworzyć katalog albo przełączać docroot.

**PHP Fatal error we wtyczce:** identyfikator wtyczki w stack trace jest tropem,
nie dowodem, że odinstalowanie naprawi wszystko. Zbierz zgodność wersji,
świeżość wystąpień i aktywność komponentu. Ewentualna izolacja pojedynczej wtyczki
musi mieć osobny plan i postcheck. Kompensacja flagi nie cofa jej hooków.

**No space left on device:** rozróżnij bloki, inody, quota i błędy I/O. Nie usuwaj
uploads, bazy ani backupów w ciemno. Zwolnienie zajętości jest odrębną, zatwierdzaną
operacją; skasowania danych nie cofnie odwrócenie flagi.

**ModSecurity:** brak rule ID lub brak potwierdzenia false positive nie zezwala na
wyłączenie ochrony. Procedura wymaga ograniczenia zmiany do właściwego zakresu,
sprawdzenia legalnego żądania oraz powrotu do poprzedniej polityki.

## Granice bezpieczeństwa

Nowe pliki dowodów i raporty mogą zawierać identyfikatory, ścieżki i dane operacyjne.
Przechowuj je prywatnie. Nie są wysyłane do LLM automatycznie; tryb strict z 0.2.0
pozostaje granicą wysyłki, a nowe arbitralne pola nie trafiają do jego allowlist.
Nie ma automatycznego uczenia reguł ze znalezionego logu ani wykonywania treści
artykułu. Zaufany katalog aktualizuj jako przeglądany kod/dane i uruchamiaj testy.

`DocrootInvestigation` jest osobnym formatem od `EvidenceBundle` i inventory.
Nie dodano automatycznego konwertera, który podnosiłby ręczną deklarację `true`
do uwierzytelnionego odczytu serwera. Konfiguracja przyszłych kolektorów faktów
wymaga osobnego projektu autoryzacji, pochodzenia i świeżości.
