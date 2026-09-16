# Plan, walidacja i odzyskiwanie

## Co jest zatwierdzane

Hash kanonicznego planu obejmuje kroki, argumenty, `rationale`, `preconditions`,
`postconditions`, `manual_recovery`, `failure_policy`, tenant/subskrypcję i
`inventory_digest`. Ten ostatni wiąże wszystkie cele inventory, rolę, polecenia,
konfigurację Plesk i transport SSH. Nie jest hashem całego serwera ani sekretów
ze środowiska. Zmiana kodu narzędzia lub zewnętrznego programu wymaga niezależnego
przeglądu wdrożenia. Trwałe zatwierdzenie używa pełnego SHA-256, nie skrótu prefiksu.

`explain` i domyślny `apply` przygotowują argv i walidują schemat, rejestr, role,
zakres, TTL i wymagane kontrole. Nie wykonują procesów, HTTP, preimage ani testu
kopii. `preflight` jawnie czyta serwer i oznacza kontrole `live`; nie wykonuje
warunków po planowanej zmianie. Tuż przed zapisem kontrola tożsamości jest ponawiana.

Warunki `ReadCheck` mogą używać tylko narzędzi oznaczonych odczytowo. Można
porównać kod wyjścia, dokładny tekst stdout albo podzbiór obiektu JSON:

```json
{"call_tool":"wp_cli.plugin_info","args":{"plugin":"bad-plugin"},
 "expected_returncode":0,"json_contains":{"status":"active","version":"1.0.0"}}
```

Kod0 jest jedynie kontraktem polecenia; HTTP200 też nie potwierdza działania
koszyka/logowania. Operator dobiera kontrole do konkretnego celu biznesowego.

## Kompensacje zaimplementowane

`wp_cli.plugin_activate`, `wp_cli.plugin_deactivate`,
`wp_cli.maintenance_activate`, `wp_cli.maintenance_deactivate`.

Przed zmianą pobierany jest stan. Dla wtyczki musi pasować nazwa, niepusta wersja
i status active/inactive. Status network/mu/nieznany powoduje odmowę.
Maintenance wymaga działającego core oraz jednoznacznego wyniku is-active.
Multisite dla tych czterech operacji jest blokowane nawet z ogólnym opt-in sieci.
Stan jest zapisany w trwałym dzienniku przed dispatch. Po zapisie ponowny odczyt
musi potwierdzić oczekiwany stan i wersję; następnie wykonywane są postconditions.

`failure_policy=rollback_verified`: przy znanym niepowodzeniu kompensacje idą
w odwrotnej kolejności. Każda sprawdza, czy bieżący stan odpowiada efektowi planu,
a następnie używa zarejestrowanego narzędzia odwrotnego i porównuje z preimage.
Gdy stan już odpowiada preimage, nie wykonuje ponownego zapisu. Wykryta zmiana
wersji/stanu, błąd odczytu lub błąd odwrotnej komendy zatrzymują także starsze cofnięcia.

**Status `compensated` oznacza przywrócenie projekcji stanu, nie całej aplikacji.**
Flaga active/inactive nie obejmuje efektów hooków aktywacji/dezaktywacji,
zawartości bazy, plików ani pierwotnego timestampu pliku maintenance.
Wyjście CLI nadal ma kod4, bo zamierzona naprawa nie zakończyła się sukcesem.
Przywrócenie wcześniejszej aktywnej wadliwej wtyczki może przywrócić także awarię;
celem kompensacji jest uzgodniony stan, nie obietnica zdrowia witryny.

Kontrola wersji jest optymistyczna, nie atomowym compare-and-swap. Współpracujące
procesy z jednym state_dir są blokowane, ale zmiana z panelu/innego hosta między
odczytem i zapisem nadal może spowodować wyścig. W oknie napraw wstrzymaj inne wdrożenia.

## Operacje bez automatycznej kompensacji

Aktualizacje core/plugins/themes, naprawy DB, search-replace, klony, zmiany PHP/WAF,
restarty i inne narzędzia nie otrzymują zgadywanej „komendy rollback”. Plan zmian
musi zawierać mierzalne postconditions i konkretną procedurę `manual_recovery`;
polityka to `stop`, a wykonanie wymaga `--accept-manual-recovery`.
Procedura jest tekstem do przeglądu, nigdy powłoką wykonywaną automatycznie.
Przykład dla aktualizacji powinien określać backup DB+plików, odtworzenie na staging,
odcięcie ruchu podczas restore, walidację wersji i testy funkcjonalne.

## Manifest kopii: co naprawdę sprawdzamy

`--backup-manifest` (alias `--backup-ref`) przyjmuje plik JSON, nie dowolny numer
zgłoszenia. Przykład struktury, wartości trzeba wyliczyć dla własnej kopii:

```json
{
  "schema_version": 1,
  "domain": "example.com",
  "tenant_id": "tenant-a",
  "created_at": "2026-09-15T12:00:00+00:00",
  "restore_tested_at": "2026-09-14T12:00:00+00:00",
  "artifact": "/srv/private-backups/example.com.tar.gz",
  "sha256": "WSTAW_64_ZNAKI_SHA256_RZECZYWISTEGO_PLIKU",
  "size_bytes": 123456,
  "coverage": ["database", "files", "configuration"],
  "restore_instructions": "Odtwórz na staging, potwierdź spójność DB/plików, wersje oraz logowanie i zamówienie; następnie wykonaj zatwierdzoną procedurę produkcyjną."
}
```

Daty i rozmiar powyżej są przykładowe. Manifest i artefakt muszą mieć prywatne
uprawnienia, poprawnego właściciela i nie być symlinkami. Ścieżka artefaktu musi
być absolutna. Kontrole: ten sam tenant/domena, wiek kopii ≤24h, deklaracja testu
restore ≤90 dni, rozmiar 1..2GiB, hash wszystkich bajtów, niezmienność pliku podczas
odczytu. W tej wersji większe backupy wymagają innej, ręcznie ocenionej procedury.
Artefakt musi być lokalny na hoście fixplesk; nie pobieramy go dowolnym URL.

`restore_tested_at` i `coverage` są deklaracjami operatora. Program nie odtwarza
kopii, nie potwierdza rzeczywistego wykonania restore i nie wie, czy archiwum
obejmuje całą instalację. Hash nie zastępuje testu odtworzenia. Nie ma automatycznej
walidacji formatu SQL/tar ani spójności biznesowej. Laboratoria używają tylko
syntetycznych danych i jasno oznaczonej deklaracji fixture.

## Trwały dziennik i awarie

SQLite `synchronous=FULL`: claim planu, kontekst i stany kroków `prepared`,
`started`, `verified`/`failed`/`unknown` oraz stany kompensacji. Zamiar `started`
jest zatwierdzony przed uruchomieniem mutacji. To nie protokół rozproszonej
transakcji ani gwarancja trwałości przy uszkodzonym storage.

| Zdarzenie | Stan i reakcja |
|---|---|
| Precheck/identyfikacja nie przeszły | Bez bieżącego zapisu; znane wcześniejsze zmiany rozliczane według polityki |
| Kod błędu / nieudany postcheck | Stop; przy rollback_verified próba kontrolowanej kompensacji |
| Rozłączenie, timeout, błąd adaptera po dispatch | Wynik nieznany, needs_recovery, bez retry i bez automatycznego cofania ścigającego zdalny proces |
| Błąd kompensacji / konflikt | rollback_failed, brak kolejnych automatycznych zmian |
| SIGINT/SIGTERM | Obsłużone przerwanie i próba zapisania interrupted; następne kroki nie ruszają |
| SIGKILL/zanik procesu | Brak możliwości handlera; trwałe running/started blokuje dalszy plan |
| Plik STOP w state_dir | Odmowa przed startem albo zatrzymanie przed następnym krokiem; nie zabija zdalnej komendy |

Blokada obejmuje domenę i cel klonu. Nierozliczona operacja współdzielona blokuje
wszystkie domeny. Nowa operacja współdzielona czeka na rozliczenie wszystkich
nierozwiązanych zakresów. Legacy wpis bez metadanych zakresu jest konserwatywnie
traktowany jako globalny. Blokady nie obejmują narzędzi zewnętrznych ani innego state_dir.

## Uzgodnienie przez operatora, nie automatyczne wznowienie

```bash
fixplesk recovery status --digest SHA256_PLANU --output stan-przerwania.json
# Najpierw sprawdź procesy zdalne, dziennik, stan aplikacji i ewentualnie odtwórz kopię.
fixplesk collect --domain example.com --output snapshot-po-kontroli.json
fixplesk recovery reconcile --digest SHA256_PLANU --approve SHA256_PLANU \
  --snapshot snapshot-po-kontroli.json --confirm-quiescent \
  --note 'Opis rzeczywiście wykonanej kontroli: proces zakończony, porównany stan, wykonana procedura odzyskiwania i jej wynik.'
```

Wymagany snapshot z ostatnich 5 minut, nowszy od wpisu przerwania, ten sam zakres,
co najmniej jedno udane źródło; niezmienione inventory; odpowiednie uprawnienia
wszystkich celów; dla zakresu globalnego admin. `--confirm-quiescent` jest
**oświadczeniem**, nie pomiarem procesu. Audyt zapisuje tę różnicę. Nie używaj tej
komendy tylko w celu usunięcia blokady. Po uzgodnieniu stary hash pozostaje
jednorazowy; utwórz nowy plan po nowej diagnozie.
