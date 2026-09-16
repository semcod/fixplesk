# Architektura 0.5.0: dowody, skrypty i ograniczona naprawa

## Granice modułów

`assurance/common.py` zapewnia ograniczone odczyty i prywatne zapisy przez deskryptory katalogów,
bez podążania za dowiązaniami. `feeds.py` przechowuje dane, nie kod. `breaches.py` ma osobną ścieżkę
sekretu w pamięci i nie korzysta z LLM. `filesystem.py` wyznacza metadane i heurystyki bez wykonywania plików.
`wpdata.py` analizuje wybrane jawnie wyeksportowane pola, nie łączy się z SQL i nie interpretuje serializacji PHP.
`runtime.py` kompiluje skończony DSL do zamkniętego skryptu odczytowego. `permissions.py` wykonuje
jeden jawny prymityw `fchmod`, współdzieląc Store i blokady z dotychczasowym Executorem.

Nowe moduły nie deklarują realizacji całego wcześniejszego projektu capabilities, pełnego Digital Twin,
telemetrii live wszystkich usług ani resolvera każdej wersji Pleska. Te prace pozostają w roadmapie.

## Wiarygodność wyniku

Mocne dowody pomiarowe to np. konkretny mode/inode oraz pełny SHA-256 odczytanego pliku.
Dopasowanie feedu stanowi twierdzenie określonego dostawcy o wersji; to nie potwierdzenie exploitu.
Własny plik z `identity_verified=true` jest deklaracją operatora, nie podpisem hosta.

Duży plik, pusty index.php, base64, iframe, wysoka entropia i znacznik PHP mogą być legalne.
Znaczenie zależy od roli pliku, znanej wersji, historii i konfiguracji wykonania.
Nie usuwamy danych na podstawie tych sygnałów. Własna pierwsza baza nie jest automatycznie „czysta”.
Symlink do innego obszaru nie jest odczytywany; raport opisuje lukę, a nie rezultat skanu celu.
Przy limitach i błędach odczytu brak pliku nie jest pewnym dowodem jego usunięcia.

## Cache źródeł

```
~/.cache/fixplesk/feeds/
  wordfence/
    <sha256>.data
    <observation-id>.manifest.json
    current.json
  cisa-kev/...
  epss/...
  wp-checksums-<wersja>-<locale>/...
```

Nowy plik trafia pod nazwę odpowiadającą SHA-256 dopiero po walidacji. Wskaźnik `current` przełącza się po
zapisie i kontroli. Błąd nie kasuje starego rekordu. Data pozyskania i data publikacji są oddzielne.
Dla Wordfence daty pojedynczych rekordów nie są dowodem świeżości całego feedu; wynik ujawnia brak
takiego znacznika. Dla KEV/EPSS znacznik źródła jest oceniany osobno.
SHA-256 nie chroni przed sprawcą, który może podmienić jednocześnie blob i manifest; nie jest podpisem producenta.
Nie ma jeszcze rotacji cache według limitu dysku ani uwierzytelnionego zdalnego katalogu wersji.

Komparator Wordfence obsługuje wyłącznie numery rozdzielone kropkami. Nie dodaje brakujących zer;
w używanym podzbiorze `1.0 < 1.0.0`. `beta`, `rc`, `v`, `+build` i wersje dostawców nie są obcinane.
Niepasujący format daje `needs_verification`. Linux i Plesk nadal korzystają z wcześniejszego
importu ocen skanerów/producentów w `secops`, a nie porównań PEP440 lub zgadywanych CPE.

## Sesja skryptów

```
/tmp/fixplesk-<uid>-<losowy-id>/
  session.json
  events.ndjson
  scripts/read-<hash>.py
  rollbacks/read-<hash>.py
  results/read-<hash>-<run-id>.json
  observations/<hash>.json
```

Katalogi mają 0700, dane 0600, a wygenerowany skrypt/rollback 0400. Skrypt odczytowy ma rollback
„not applicable” — nie udajemy, że odczyt wymaga naprawy plików.
Prywatne kopie manifestów, skryptów i wyników pozostają w `state_dir/guard-sessions`.
Hash i przebieg trafią do audytu SQLite. `origin=llm` oznacza deklarowane pochodzenie propozycji,
nie jej uwierzytelnienie. Nie wolno umieszczać sekretów w polu `purpose`.

Przed każdym wykonaniem generator ponownie wyznacza bajty skryptu i porównuje je z plikiem.
Po akceptacji dokładnego skrótu zweryfikowane bajty są uruchamiane przez Python `-I` z sealed memfd,
bez shella i odziedziczonych kluczy API. Szablon dopuszcza tylko metadata/hash jednego pliku pod root inventory.
Timeout kończy odczyt; nie uruchamia alternatywnego polecenia. Arbitralny Python/bash z LLM jest odrzucony.

To nie jest sandbox dla dowolnego kodu. Dla przyszłych rozszerzeń potrzebna jest odrębna izolacja
procesów, systemu plików, sieci, zasobów oraz modelu uprawnień. Nie należy „odblokowywać” szablonu przez usunięcie walidacji.

## Przebieg fchmod

Statyczny dry-run nie łączy się z serwerem i nie tworzy Store. Utworzenie planu odczytuje preimage.
Wykonanie wymaga zgody, świeżego planu, właściwego inventory i wspólnych blokad.
Nie jest procesem autonomicznie planowanym przez nową ścieżkę LLM.

Przed zapisem powstają baseline HTTP/usług i cursory logów. Operacja odmawia przy ACL, hardlinku,
zmianie właściciela, treści, inode, katalogu głównego lub poprzednim nierozliczonym wykonaniu.
Journal `write_intent` jest trwały przed zmianą. `fchmod` modyfikuje otwarty deskryptor, nie wyszukuje ponownie ścieżki przez shell.
Sprawdzana jest również zgodność aktualnej ścieżki z tym inode przed i po akcji.

Po zapisie wykonywane są te same sondy i analiza przyrostu logów. Nowe rozpoznane błędy lub luka logów
blokują uznanie zakresu za poprawny; korelacja z konkretnym requestem nie jest jeszcze wdrożona,
więc sam wzrost licznika nie dowodzi, że zmiana była przyczyną. Nie archiwizujemy surowych treści logów.

Zwykły HTTP200 nie zastępuje wymaganej treści. Body hash ujawnia różnicę bez utrwalania odpowiedzi.
Treść dynamiczna wymaga jawnej zgody na drift; różnica jest nadal raportowana.
PID/stan wskazanych usług ma pozostać zgodny. Pozostałe usługi są **niezaobserwowane**, nie automatycznie zdrowe.

Dla niepowodzenia po znanym zapisie stare prawa można odtworzyć tylko po wcześniejszej zgodzie na tę regresję
security i przy nienaruszonym preimage. Nieznany skutek, przerwanie lub konflikt oznacza STOP i nierozliczony zakres.
Nie ma ponawiania `chmod` na ślepo. Reconciliation wykonuje odczyty, nie wznawia komendy.
Zmian obcych procesów, całej aplikacji i skutków ubocznych żądań HTTP nie cofamy poprzez zmianę mode.

## Ograniczenia bezpieczeństwa operacyjnego

Zaufany operator i integralny system operacyjny są częścią modelu. Aktywny napastnik z root może
podmienić wszystkie dane, proces i audyt lokalny. Zatrzymaj automatyzację i wykorzystaj procedurę
odzyskiwania z zaufanego środowiska przy utracie zaufania do hosta.
Blokady obejmują współpracujące procesy fixplesk; nie blokują Pleska, deployera i napastnika.
Kontrole wykrywają wiele konfliktów, ale nie tworzą transakcji atomowej dla całego serwera.

Nie uruchamiaj równolegle wersji z różnymi `state_dir`. Używaj tego samego wspólnego Store,
aby nierozliczone zakresy poprzednich wersji rzeczywiście blokowały nowe akcje.
Nie dodano automatycznej migracji agentów PHP; ich wersja pozostała 0.3.0.

## Różnice zamierzone a niezmienniki

Obecna polityka obserwacji porównuje te same warunki HTTP i usług przed i po operacji. Nie opisuje jeszcze różnych oczekiwanych statusów typu 200 przed blokadą / 403 po blokadzie. Sam fchmod nie dowodzi zamknięcia dostępu HTTP. Całościowe reguły oczekiwanych zmian funkcjonalnych należą do roadmapy. `session capture` zapisuje jawne punkty pomiarowe; nie jest nieprzerwanym sensorem wszystkich zdarzeń kernela i wszystkich logów.
