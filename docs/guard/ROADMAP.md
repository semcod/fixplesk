# Plan dalszego rozwoju po 0.5.0

Poniższe etapy są **planem, nie zaimplementowanymi funkcjami**. Kryterium ukończenia to powtarzalny test i opis granic działania, a nie sama obecność komendy. Wersje kolejnych etapów nie są obietnicą terminu.

## Fundament dostępny w 0.5.0

Zachowane kolektory i Executor poprzednich wydań; nowy lokalny skan plików, wersjonowany cache czterech źródeł, ograniczone dopasowanie Wordfence, kontrola HIBP, wybrane eksporty WP, jawne read-only skrypty DSL, obserwacje i ograniczenie praw pojedynczego pliku. Automatyzacja aktualizacji aplikacji, dowolne skrypty modelu, nowa kwarantanna malware i pełny sensor live NIE są ukończone.

## Etap A — wiarygodna tożsamość i wersje

1. Resolver domena / subdomena / alias / multisite z pozytywnym potwierdzeniem i konfliktami źródeł; rzeczywisty proces PHP-FPM, pool, socket oraz PHP CLI jako osobne byty.
2. Manifest capabilities Plesk i WP Toolkit: lokalna pomoc i komendy, dokładne wersje rozszerzeń, uprawnienia, tryby działania, zgodność z zapisanymi kontraktami.
3. Adaptery porównań wersji RPM/Debian/WordPress/PHP; backporty i pochodzenie pakietów. Nie rozszerzać numerycznego komparatora przez zgadywanie sufiksów.
4. Wersja komponentu z rzeczywistego pomiaru i jej wiązanie z domeną; brak danych nie oznacza braku podatności. Zastąpić deklarację identity_verified jawnie udokumentowanym łańcuchem pomiarów.

**Testy akceptacyjne:** dwa PHP na hoście, stary Toolkit bez komendy, różne subskrypcje, alias na inną witrynę, niezgodność danych panelu i runtime, backport z poprawką mimo starego numeru upstream.

## Etap B — jakość i aktualizacja danych

1. Oddzielny proces pobierania danych z kontem bez dostępu do witryn, ograniczeniem dysku, retencją, ETag, kontrolą wieku, limitami i monitorowaniem błędów.
2. Weryfikacja podpisów/metadanych producenta tam, gdzie są dostępne; oceniona integracja TUF/Sigstore zamiast traktowania SHA-256 jako podpisu. Przypięcie pochodzenia binariów skanerów.
3. Wiarygodne źródła advisory dystrybucji i rozszerzeń Pleska; uzgodnienie konfliktów oceny. Licencje i dozwolone cache osobno dla każdego źródła.
4. Sumy wtyczek i motywów z oficjalnych repozytoriów; źródła sum dla komercyjnych rozszerzeń tylko za zgodą dostawcy. Brak sum = luka pokrycia.
5. Wersjonowane, zaufane baselines z procesu wdrożenia. Pierwszy skan przejętej witryny nie może sam zatwierdzić się jako „czysty”.
6. Legalny korpus Pwned Passwords indeksowany lokalnie przez partycje prefiksów, z potwierdzeniem kompletności. Obecny skan liniowy celowo ma limity i może zwrócić wynik niepełny.

**Testy akceptacyjne:** replay starej bazy, podpis niezgodny, przerwana aktualizacja, brak miejsca, zły zegar, zmiana formatu, zerwany transfer, wygasły token i sprzeczne advisory. Żaden nie może generować fałszywego „bezpieczny”.

## Etap C — pomiar incydentu, nie ogólny alarm

1. Reużycie Wazuh/osquery/Falco/OpenTelemetry do zdarzeń plików i procesów, rotacji logów oraz ich checkpointów; własny kod tylko jako normalizacja i polityka.
2. Adaptery Gitleaks, YARA-X, ClamAV z przypiętymi wersjami/regułami, limitami i testami false-positive. Przechowywać odwołanie do dowodu, nie sekret. Nie uruchamiać podejrzanego PHP.
3. Pomiar DNS/TLS/origin/cache, żądania GET i scenariusze Playwright, sesje testowe SMTP/IMAP i jawne testy bazy. Korelacja przez request ID wymaga faktycznej propagacji i obecności w logach.
4. Niezależne baseline/po zmianie/po rollbacku, profil dopuszczalnych zmian dynamicznych i zestaw testów dla konkretnej usługi. Nie obiecywać niezmienności wszystkich usług po kilku sondach.
5. Skan wybranych danych WordPressa przez niskouprawniony adapter: opcje, role, zadania cron i konkretne treści; bez kopiowania całych baz klientów, haseł i kluczy do LLM.
6. HIBP dla zweryfikowanej domeny z właściwymi uprawnieniami i warunkami planu. Opcjonalny lokalny hook zmiany hasła w WordPressie może sprawdzać dobrowolnie wpisywane hasło, ale nie przesyła user_pass i nie buduje bazy par e-mail–hasło. Nowy hook wymaga osobnego projektu bezpieczeństwa i testów wersji.

**Testy akceptacyjne:** błąd wyłącznie GET/AJAX, cache ukrywający origin, plik poza docroot przez alias, log obcej witryny z tym samym błędem, symlink swap, legalny zaszyfrowany backup, incydent bez znanej sygnatury i niepełna telemetria.

## Etap D — więcej ograniczonych napraw

1. Wspólny broker uprawnień dla poleceń Plesk/WP Toolkit/WP-CLI; żadnego ogólnego roota dla modelu.
2. Jawnie zatwierdzona kwarantanna jednego artefaktu: zachowanie dowodu, pewne źródło odtworzenia, metadane i walidacja funkcjonalna. Nie przywracać malware tylko dlatego, że jego brak zepsuł stronę.
3. Naprawy konfiguracji wyłącznie przez właściciela konfiguracji; atomowe zmiany, test składni, odczyt stanu, wykrycie konfliktu, minimalny zasięg i dostępne obejście.
4. Aktualizacje WordPressa/wtyczek na klonie lub stagingu, z backupem plików ORAZ bazy, przetestowanym restore i wykrywaniem migracji. Cofnięcie plików nie cofa migracji SQL.
5. Plesk/Linux tylko w oddzielnym planie współdzielonych usług. Potwierdzenie zakresu, maintenance window, canary i stan po utracie odpowiedzi. Timeout zapisu nie uruchamia automatycznego retry inną metodą.
6. Samoaktualizacja fixplesk dopiero po weryfikacji dystrybucji, izolowanym środowisku, smoke testach i atomowym przełączeniu; możliwość uruchomienia poprzedniego Executora i odczytu dziennika. Nie aktualizować aktywnego procesu w połowie naprawy.

**Testy akceptacyjne:** błąd po zapisie, SIGKILL, restart systemu, nieudany rollback, zmiana operatora równoległa z narzędziem, utrata bazy stanu, przerwana migracja i działający proces z inną wersją kodu.

## LLM i tryb deterministyczny — te same uprawnienia

W obu trybach identyczna walidacja, granice tenantów, dowody, zgoda i Executor. LLM może proponować intencję i operacje ze znanego katalogu; nie ustanawia dowodów, wersji ani uprawnień. Propozycje nowych skryptów wymagają przeglądu, testu w izolacji i nowego kontraktu, a nie tylko dopuszczenia tekstu Pythona. Tryb bez LLM buduje taki sam DSL z formularza i reguł. Niedostępność modelu nie może powodować mniej restrykcyjnych zasad.

## Polityka automatyzacji

Automatyczne pobranie danych po jawnej konfiguracji: dopuszczalne. Automatyczne skanowanie własnego inventory z budżetem: osobna polityka. Zapis konfiguracji/aktualizacja: tylko dla zatwierdzonego katalogu operacji z walidacją i planem odzyskiwania. Destrukcyjne działanie na podstawie heurystyki: zabronione. Rozliczenie nieznanego wyniku: odczyt i decyzja operatora, nie powtórzenie operacji w ciemno.
