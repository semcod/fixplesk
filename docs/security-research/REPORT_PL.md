# fixplesk 0.4.0 — bazy danych i bezpieczeństwo operacyjne

Stan badania: **15 września 2026**. Dokument odróżnia kod dostarczony w tym wydaniu od narzędzi proponowanych do integracji. Identyfikatory S01–S36 wskazują źródła pierwotne w `SOURCES.md`. Nie jest to ocena rzeczywistego serwera użytkownika ani lista potwierdzonych luk na nim.

## Co działa teraz

Nowy moduł `fixplesk.secops` analizuje zapisane obserwacje bez sieci, LLM, SQL i wykonywania programów. Ma 23 lokalne procedury, 20 pozycji katalogu reuse oraz 36 referencji. Działa jako odrębna ścieżka CLI `security`, bez inicjalizacji konfiguracji serwera, Collectora live i Executora.

Obsługuje walidowane obserwacje bazy/poczty/procesów/WordPressa, import wybranych pól zapisanego JSON Grype i Trivy SchemaVersion 2 oraz podsumowanie zapisanej kolejki `postqueue -j`. Raport Markdown/JSON wskazuje powiązane dowody, brakujące dane, konflikty, proponowane odczyty, naprawę warunkową, sprawdzenie wyniku i granice odzyskiwania. Operator wybiera identyfikatory problemów do osobnego dokumentu `security_advisory_only`.

**Nie dostarczono**: synchronizatora feedów, pełnej bazy CVE, uruchamiania skanerów, parsera dowolnych logów Dovecot/MySQL/osquery, agentów EDR, SQL collectora live, automatycznego rozpoznawania wszystkich zakresów wersji ani wykonawcy nowych napraw security. Dokument planu nie jest modelem `Plan` i nie trafia do `apply`. Importowane wyniki nie otrzymują automatycznie statusu zweryfikowanego inventory. Nie wdrożono też całej wcześniejszej mapy rozwoju live z poprzedniego opracowania.

## 1. Dwie różne bazy: dane aplikacji i wiedza o lukach

Awaria połączenia MySQL, błędne uprawnienia, znana podatność pakietu i faktyczne przejęcie konta są odrębnymi kategoriami. Zbieżność czasu lub numeru wersji nie dowodzi wspólnej przyczyny. Proponowany docelowy przepływ to: zweryfikowane inventory → ocena źródła podatności → niezależne dowody zachowania → ograniczony plan → zgoda → kontrolowana realizacja → test i obserwacja nawrotu.

Obecne wydanie wykonuje część analityczną na dostarczonych danych. Nie podnosi statusu źródła tylko dlatego, że w pliku wpisano `authority: vendor` lub `identity_verified: true`. W każdym raporcie pozostają `source_authenticity_verified: false` i `clean_server_claim: false`. Pierwsza flaga nie oznacza, że źródło jest fałszywe; oznacza, że moduł go nie uwierzytelnił.

## 2. Źródła podatności i dopasowanie wersji

| Obszar | Preferowane źródło | Co sprawdzić przed wykorzystaniem |
|---|---|---|
| WP core, wtyczki, motywy | WP Toolkit, Wordfence Intelligence v3, Patchstack; WPScan na właściwych warunkach | Slug/pochodzenie, rzeczywista wersja, zakres affected, warunek eksploatacji, poprawione gałęzie; nie tylko nazwa katalogu [S01–S04,S30] |
| Plesk i rozszerzenia | Advisory i changelog producenta | Build/update panelu oddzielnie od Toolkit, rozszerzeń i pakietów Plesk PHP; nie zakładać pełnego pokrycia w generycznym skanerze [S03] |
| Debian | Debian Security Tracker | Wydanie, pakiet źródłowy/binarny, epoch i rewizja; dane Debiana nie certyfikują zmodyfikowanego pakietu z obcego repozytorium [S34] |
| Ubuntu | OVAL i USN Canonical | Właściwe wydanie i pakiet Ubuntu; status wspieranej dystrybucji nie przenosi się na inny system [S35] |
| Red Hat | Security Data, CSAF/VEX | Dokładny produkt/pakiet, status podatności i pochodzenie; nie automatyczny status dowolnego klona RHEL [S36] |
| Pozostałe pakiety/obrazy | Syft/Grype lub Trivy oraz właściwe advisory ekosystemu | Baza skanera, zakres skanu, matcher, źródło, wyjątki i VEX; skaner nie dowodzi wykorzystania luki [S05,S06,S29] |
| Priorytet | CISA KEV, FIRST EPSS | KEV oznacza wykorzystanie w świecie, nie na naszym hoście; EPSS jest datowaną prognozą 30-dniową, nie prawdopodobieństwem przejęcia konkretnego serwera [S07,S08] |
| Uzupełnienie | NVD i OSV | Nie traktować CPE lub podobnej nazwy jako dokładnego dopasowania; nie każda płatna wtyczka jest objęta bazą [S24,S25] |

**Backporty:** dystrybucja może naprawić lukę bez podniesienia wersji upstream. Dlatego nie zamieniamy wersji `epoch:upstream-revision` na sam `upstream` i nie porównujemy wszystkiego przez Python PEP 440. Trivy opisuje wybór źródła dystrybucji jako mechanizm ograniczający takie fałszywe alarmy [S05]. Zainstalowany pakiet jądra i faktycznie uruchomione jądro to osobne elementy inventory.

W kodzie 0.4.0 nie ma nowego uniwersalnego matchera wersji. Moduł przyjmuje ocenę dokonaną wcześniej przez skaner/producenta i wymaga **identycznego `assessed_version` i wersji komponentu**, sprawdza deklarowaną tożsamość, datę inventory i datę bazy. Niezgodność, brak daty, przyszły timestamp lub sprzeczne oceny dają wynik wymagający weryfikacji. Pole `fixed_versions_reported` jest listą kandydatów z raportu, a nie automatycznym wyborem wersji do instalacji. `fix.state = fixed` w raporcie Grype nie jest traktowane jako dowód zainstalowania poprawki.

Przyjęte domyślnie TTL to 1 godzina dla obserwacji i 24 godziny dla inventory oraz bazy wiedzy. Są polityką projektu, nie gwarancją aktualności vendor feedu. Udokumentowany synchronizator powinien w przyszłości rozdzielać czas publikacji, odczytu, generacji bazy i ostatniej udanej synchronizacji; uwzględniać odwołane CVE, błędy HTTP i źródła wyłączone. W trybie offline nie da się stwierdzić, że po ostatniej synchronizacji nie opublikowano nowych luk. Nie wolno „odświeżać” dat bez rzeczywistego odczytu.

### Bieżące ograniczenia gotowych rozwiązań

Wordfence Intelligence v3 jest osobnym API wymagającym Bearer tokenu. Dokumentacja opisuje bezpłatny feed do zastosowań osobistych i komercyjnych pod warunkami producenta, z obowiązkami dotyczącymi oznaczeń i referencji [S01]. Nie jest to to samo co Wordfence CLI: jego repozytorium ogłosiło brak nowych licencji oraz koniec Free **14 października 2026**; Premium ma być obsługiwane do końca obecnego okresu [S27]. Dlatego CLI nie stało się nową obowiązkową zależnością.

Strona API WPScan zabrania cache i trwałego przechowywania na standardowych warunkach, a eksporty opisuje oddzielnie dla Enterprise [S02]. Nie dołączono mirroru WPScan ani kopii komercyjnej bazy. Warunki konkretnego konta trzeba sprawdzić przed planowaniem offline cache.

Aqua opisała incydent supply-chain z **19 marca 2026**, obejmujący Trivy 0.69.4 i powiązane Actions [S26]. Przed uruchomieniem skanera wymagane są sprawdzenie bieżącego komunikatu producenta, pochodzenia artefaktu, integralności oraz przypięcie zweryfikowanej wersji. Samo `latest` lub hash pobrany z tego samego niezweryfikowanego miejsca nie stanowią pełnej weryfikacji. Nowy moduł tylko czyta zapisany JSON — nie pobiera i nie uruchamia binariów Trivy.

## 3. Problemy baz danych: nie wszystko naprawia REPAIR

Osiem procedur rozdziela łączność/uwierzytelnienie, blokady, pojemność, storage, uszkodzenie InnoDB, MyISAM/Aria, nieautoryzowane uprawnienia oraz mechanizmy trwałego utrzymania dostępu w bazie.

Najpierw trzeba zidentyfikować rzeczywistą instancję i silnik, endpoint lub socket, schemat przypisany do witryny, sposób uwierzytelnienia, wersję oraz uprawnienia diagnostyczne. Lokalna MariaDB obok panelu nie musi obsługiwać badanej witryny. Hasła, rekordy klientów i pełne SQL nie trafiają do modelu dowodów. Konto diagnostyczne powinno mieć minimalny zakres, a kolektor korzystać z ustalonych szablonów, limitów czasu i wyniku, nie z dowolnego SQL wygenerowanego przez model.

Dla blokad celem jest powiązanie blokowanego zapytania z transakcją blokującą i scenariuszem użytkownika. MySQL 8.4 udostępnia `performance_schema.data_lock_waits`; stary MySQL lub MariaDB wymagają własnego adaptera, nie podstawienia identycznej nazwy tabeli [S09]. Nie należy zabijać wszystkich połączeń ani zwiększać globalnych limitów na podstawie pojedynczego błędu. `pt-query-digest` warto wykorzystać do lokalnej analizy kopii logu i grupowania wzorców [S12]. To nie oznacza, że moduł secops już go uruchamia.

**REPAIR TABLE nie naprawia InnoDB.** Narzędzia MySQL/MariaDB mają odrębne wsparcie zależne od silnika, a kontrole i operacje utrzymaniowe mogą blokować dostęp lub obciążać system [S10,S11]. Przy objawach uszkodzenia należy najpierw zabezpieczyć dowody i kopię, rozstrzygnąć problemy storage i sprawdzić odtworzenie w odizolowanym środowisku. Nie ma automatycznego `innodb_force_recovery`, usuwania redo/ibdata ani `wp db repair` dla wszystkich tabel.

**EXPLAIN ANALYZE wykonuje badane zapytanie**, więc nie jest statycznym dry-run [S28]. Również prefiks `SELECT` nie jest wystarczającym sandboxem dla dowolnego zapytania. Diagnostyka nie powinna odtwarzać podejrzanego payloadu SQL na produkcji.

Przy podejrzeniu kompromitacji badamy niezatwierdzone konta i granty, zmiany triggerów/events, zawartość opcji oraz powiązanie z zmianami administratorów WordPressa. Niezwykły wpis nie jest automatycznie malware: wymagane są historia i kontekst aplikacji. Usunięcie rekordu nie rozwiązuje wektora wejścia; masowe search-replace może uszkodzić dane, w tym serializację. Cofnięcie musi chronić legalne zmiany wykonane po punkcie kopii.

## 4. Skrzynki, spam i dostarczanie poczty

Sześć procedur odróżnia próby logowania, podejrzenie przejętego konta, wysyłkę skryptem witryny, niezatwierdzone przekierowanie, zator dostaw oraz podszywanie się pod nadawcę. Plesk opisuje różnicowanie SMTP i skryptów jako podstawowy element ustalenia źródła [S13].

Docelowy kolektor powinien ustalić rzeczywisty MTA i wersję, Dovecot lub inny serwer dostępu, SASL, webmail, limity Pleska i właściciela skrzynki. Nie stosujemy parsera Postfix do qmail/SmarterMail ani konfiguracji Dovecot 2.3 do dowolnego wydania [S15]. Nie włączamy logowania haseł.

Przykładowe dochodzenie operatora: zachowaj ograniczone okno metadanych logów, ustal sesję uwierzytelnienia SMTP i jej konto, skoreluj kolejkę z przyjętymi wiadomościami i anomalią wysyłki, sprawdź rozpoznanie aktywności przez właściciela, porównaj z legalną kampanią i dopiero potem oceń ograniczenie wysyłki. IP za NAT/VPN lub sam nagłówek From nie dowodzą tożsamości. Moduł nie dowodzi tej korelacji samodzielnie: wymaga przekazanego identyfikatora korelacji wspólnego dla odpowiednich obserwacji.

Jeżeli źródłem jest proces PHP witryny, reset hasła skrzynki może nie usunąć przyczyny. Analiza powinna powiązać użytkownika Unix, proces/pool, żądanie lub zadanie cron i kolejkę. Wysyłka przez zewnętrzny SMTP/API może omijać lokalną kolejkę i kontrolę Pleska [S14]. Duża kolejka może wynikać także z awarii DNS, TLS, limitów odbiorcy lub legalnego ruchu. Podsumowanie jednej migawki nie jest liczbą dostarczonych wiadomości ani klasyfikatorem spamu [S33].

Po potwierdzeniu incydentu procedura przewiduje zachowanie dowodów, selektywne ograniczenie zatwierdzonego konta/źródła, wymianę narażonych sekretów, osobne uzgodnienie istniejących sesji, kontrolę reguł przekierowania i aplikacji klienta. Nie zakładamy, że sama zmiana hasła natychmiast kończy wszystkie sesje. Limity i reguły muszą odpowiadać wersji i właścicielowi konfiguracji.

Nie ma automatycznego `postsuper -d ALL`, globalnego czyszczenia, ponownego wypuszczenia całej kolejki ani restartu wszystkich usług. Legalne wiadomości wymagają zachowania, a nie hurtowego kasowania. Testy dostarczania wykorzystują wyłącznie zatwierdzony odbiornik testowy, z limitem, bez rozsyłania spamu do osób trzecich. Rollback ograniczenia nie przywraca przejętego hasła i nie wypuszcza ponownie niezweryfikowanych wiadomości.

## 5. Podejrzane procesy i integralność

Cztery procedury procesowe obejmują łańcuch aplikacja→shell→połączenie, anomalię CPU, trwałe mechanizmy uruchomienia i nieoczekiwany port. Oddzielne procedury obejmują WordPress checksums, nowego administratora, sygnaturę malware, utratę zaufania do hosta i blokadę WAF.

Proponowane integracje to istniejący Wazuh do FIM/inventory, osquery do danych i zdarzeń procesów, Falco do zachowania runtime oraz psutil do ograniczonych snapshotów [S16–S19,S22]. Nie potrzeba instalować wszystkich naraz. Należy sprawdzić konflikty backendów audytu, zgodność kernela, uprawnienia, zakres danych innych tenantów i to, czy sensor działał w czasie incydentu. Snapshot nie odtwarza utraconej historii procesu.

Identyfikacja powinna obejmować host, boot ID, PID i czas startu, UID, rodzica, cgroup/pool, ścieżkę i integralność wykonywanego pliku. Nazwa procesu jest tylko poszlaką. Wysokie CPU może oznaczać legalny backup, import lub przetwarzanie obrazów. Usunięty plik wykonywalny może być następstwem aktualizacji. Nie ma automatycznego `killall php` ani kwarantanny na podstawie samego obciążenia.

YARA-X i ClamAV są kandydatami do skanowania ograniczonej kopii artefaktów [S20,S21]. Dobre wyniki wymagają kontroli wersji skanera i sygnatur, limitów, błędów odczytu oraz false positives. Brak dopasowania przy błędzie/timeout nie jest wynikiem clean. Nie przesyłamy plików do VirusTotal ani nie usuwamy ich automatycznie. Weryfikacja checksums WP wymaga właściwej wersji i locale i nie certyfikuje całego drzewa aplikacji [S23]. Na podejrzanym hoście arbitralne uruchamianie PHP/WP-CLI może wykonać niezaufany kod.

Przy wiarygodnych oznakach przejęcia roota należy użyć telemetrii spoza hosta i zaufanego środowiska analizy; celem jest odbudowa zaufania, nie jedynie usunięcie widocznego procesu. Ta procedura jest zaleceniem projektowym, nie zaimplementowanym automatycznym przebudowaniem serwera.

## 6. Ochrona danych, decyzje i odzyskiwanie

Model przyjmuje tylko nazwane fakty oraz ograniczone metadane. Nie ma pól raw log, treść wiadomości, hasło, SQL body, environment ani załącznik. Lokalny raport nadal może zawierać nazwy pakietów i referencje operacyjne i wymaga ochrony. Domyślne zapisy przez CLI mają uprawnienia 0600; terminal/stdout jest odpowiedzialnością operatora.

`security safe-summary` tworzy agregaty z ustalonych nazw kategorii i statusów, bez kopiowania identyfikatorów, domen, adresów, wersji, CVE i swobodnego tekstu. Nie wysyła ich do LLM. Nawet zagregowane liczby mogą ujawnić charakter incydentu; nie jest to gwarancja formalnej anonimizacji. Nie należy ominąć tej ścieżki, wklejając prywatny raport do promptu starego modelu.

Wynik `supported_hypothesis` oznacza spełnienie warunków procedury **w dostarczonych deklaracjach**, nie potwierdzone włamanie. Świeże sprzeczne dane blokują wniosek; świeży błąd odczytu nie jest ukrywany przez wcześniejszy sukces. Utrzymujemy stan `needs_evidence` i kontrolę pokrycia. Kodeks wyjścia 0 oznacza zakończoną analizę, a nie brak problemów.

Plan wybranych problemów podaje również niewybrane pozycje. Zmiana wymaga osobnego, przyszłego adaptera, wiarygodnego inventory i zgody. Przy timeout po rozpoczętym zapisie nie wolno ponawiać ani cofać w ciemno — potrzebne jest uzgodnienie wyniku. Rollback nie może automatycznie przywracać malware, starych przejętych haseł, niezweryfikowanego backupu lub znanej podatności. Ograniczony rollout i izolacja mogą być bezpieczniejsze niż literalne cofnięcie do poprzedniego stanu.

## 7. Granice weryfikacji

Wykonano testy modelu, importerów na syntetycznych formatach, CLI i regresji istniejącego projektu; szczegółowe liczby są w `TESTING_0.4.0.md`. Nowe testy blokują sieć, procesy i inicjalizację Executora podczas ścieżki offline. Żaden test nowego modułu nie wysyła prawdziwej poczty, nie uruchamia malware ani nie skanuje serwera.

Profil Docker secops jest dołączony jako konfiguracja; nie był uruchomiony w środowisku wykonania bez Dockera. Nie uruchomiono Grype, Trivy, Wazuh, Falco, YARA-X, ClamAV ani płatnych API. Nie wykonano napraw bazy, testu restore ani realnej izolacji skrzynki. Część źródeł opisuje narzędzia gotowe do ponownego wykorzystania, nie istniejące integracje kodowe fixplesk.
