# Docroot i błędna składnia Plesk — analiza oraz plan bez LLM

Weryfikacja dokumentacji: 15 września 2026. To instrukcja oceny planu; nie odczytano
rzeczywistej konfiguracji domeny wymienionej w zgłoszeniu.

## Korekty przykładu wejściowego

Źródłem zgłoszenia był tekst proponujący `--httpdocs`/`--hgroup`, automatyczne uznanie
obiektu za subdomenę po błędzie `domain --info`, wybór katalogu po `wp-config.php`
i restart ogólnej usługi PHP-FPM. Poniższe korekty wynikają z zewnętrznej weryfikacji,
a nie z niejawnego założenia, że przesłany tekst był poprawny.

Oficjalne dokumentacje `site` i `subdomain` dla Plesk Obsidian na Linuksie opisują
`-www-root` (jeden myślnik). Jest to ścieżka względem katalogu subskrypcji, nie
niezweryfikowana ścieżka absolutna systemu. `subdomain --update` przyjmuje nazwę
względną subdomeny i wymaga `-domain` wskazującego rodzica. Dokumentacja `--info`
pokazuje FQDN. Nie zakładamy, że każda wersja i każdy wrapper lokalnego CLI ma
identyczną składnię; dlatego analizowany jest również zapis lokalnego `--help`.

Źródła: [site CLI](https://docs.plesk.com/en-US/obsidian/cli-linux/using-command-line-utilities/site-sites.67067/)
i [subdomain CLI](https://docs.plesk.com/en-US/obsidian/cli-linux/using-command-line-utilities/subdomain-subdomains.38941/).

Wniosek operacyjny: nieudana komenda informacyjna nie potwierdza typu obiektu.
Możliwe są m.in. brak prawa odczytu, niewłaściwy serwer, nieobsługiwany interfejs,
brak obiektu albo timeout. Wymagamy pozytywnej identyfikacji domeny, rodzica,
właściciela oraz subskrypcji przez uprawniony odczyt. Kropki w FQDN nie rozstrzygają,
w jakim obiekcie Plesk przechowuje witrynę.

WordPress dopuszcza `wp-config.php` jeden poziom ponad instalacją; core może też
znajdować się w innym katalogu niż główne wejście HTTP. Zatem sam plik konfiguracji
nie wyznacza docroot. Wskazanie katalogu nadrzędnego może ujawnić pliki, które nie
miały być publiczne. Źródła: [Hardening WordPress](https://developer.wordpress.org/advanced-administration/security/hardening/),
[Giving WordPress Its Own Directory](https://developer.wordpress.org/advanced-administration/server/wordpress-in-directory/).

## Procedura operacyjna

### 1. Tożsamość i uprawnienia

Zapisz nazwę hosta zarządzającego, wersję, kod wyjścia i wynik odczytu. Przykładowe
odczyty (tylko na własnym, uprawnionym serwerze):

```bash
plesk bin site --help
plesk bin subdomain --help
plesk bin site --info joanna.energiemam.pl
plesk bin subdomain --info joanna.energiemam.pl
```

Nie traktuj niepowodzenia pierwszego odczytu jako sukcesu drugiego. Zakres API/panelu
musi pozytywnie potwierdzić konto i subskrypcję. `capability-check` nie robi tych
odczytów: analizuje plik `CapabilityCapture` zapisany przez operatora.

### 2. System plików

Ustal faktyczny root subskrypcji. Zbadaj, czy wolumen jest zamontowany, czy występują
błędy I/O, czy obecny katalog istnieje oraz czy użytkownik witryny może przejść przez
wszystkich rodziców i odczytać pliki. Zbieraj metadane, nie sekrety z wp-config.
Nie twórz pustych katalogów jako zastępstwa brakującego mountu.

Przeszukuj tylko zatwierdzony zakres, z ograniczeniem rozmiaru/czasu. Zestaw indeks
HTTP z plikami core, URL witryny i instance ID WP Toolkit. Oddziel staging, backupy
i stare kopie. Dwa pasujące katalogi nie oznaczają, że pierwszy jest poprawny.

### 3. Warunki dopuszczenia propozycji

`docroot-plan` sprawdza spójność dostarczonych danych: pozytywną tożsamość, wiek
dowodów, poprzednią wartość, zdrowy mount, dopuszczalny typ, zakres obu ścieżek,
lokalną pomoc i jednoznacznego kandydata. Ścieżki porównuje po komponentach, nie
przez `startswith`; `/tenant-a-evil` nie jest potomkiem `/tenant-a`.

Kandydat wymaga potwierdzonych: katalogu, odczytu jako użytkownik witryny, właściciela,
powiązania z instancją, rzeczywistej ścieżki oraz standardowych markerów:
`index.php`, `wp-load.php`, `wp-settings.php`, `wp-admin`, `wp-includes/version.php`.
`wp-config.php` w docroot nie jest warunkiem. Układ z core w osobnym katalogu jest
możliwy w WordPressie, ale ten adapter **nie wyprowadza automatycznie mapowania**;
wymaga przeglądu ręcznego. Symlinki, także w dozwolonym zakresie, również pozostają
ręczne z powodu wariantów wdrażania i TOCTOU.

Nieznany drugi kandydat blokuje wybór. Dodatkowy katalog można odrzucić jako obcy
względem tej instancji tylko na podstawie świeżego, jawnego `matches_instance=false`.
To nadal założenia wejściowe, nie skan przeprowadzony przez analizator.

### 4. Przykładowy zapis — dopiero po potwierdzeniu danych

WYŁĄCZNIE gdy potwierdzono subdomenę `joanna`, parent `energiemam.pl`, root subskrypcji
`/var/www/vhosts/energiemam.pl` i właściwą instalację w podkatalogu
`joanna.energiemam.pl/httpdocs`, udokumentowany wzorzec ma postać:

```bash
plesk bin subdomain --update joanna \
  -domain energiemam.pl \
  -www-root joanna.energiemam.pl/httpdocs
```

Dla pozytywnie potwierdzonego obiektu `site` wariantem jest:

```bash
plesk bin site --update joanna.energiemam.pl \
  -www-root joanna.energiemam.pl/httpdocs
```

Nie wykonuj obu komend „na próbę”. Nie ustalono, który wariant odpowiada Twojemu
serwerowi ani czy podany katalog istnieje. Samo dopasowanie do dokumentacji nie
zastępuje pomocy z konkretnej instalacji i praw operatora.

### 5. Sprawdzenie po zmianie

Porównaj parametr docroot z planem i z aktywnym vhostem. Sprawdź właściwy host przez
HTTPS, tożsamość strony, stronę logowania/admin i nowe logi. HTTP 200 z domyślnej
strony serwera albo strony błędu PHP nie jest sukcesem. Kod 0 procesu również nie
potwierdza sprawnej aplikacji. Oceń sąsiednie domeny, gdy uczestniczy komponent wspólny.

Nie dodawaj rutynowo `systemctl restart plesk-php-fpm`. Gdy występują objawy awarii
FPM, potrzebny jest osobny plan z rzeczywistym handlerem, jednostką, pulą i zakresem.
W przypadku rozjazdu vhosta rozważ oddzielną diagnostykę/regenerację konkretnej
domeny przez udokumentowaną procedurę Plesk, a nie globalną naprawę wszystkiego.

`plesk repair ... -n` jest własnym trybem diagnostycznym Pleska; to uruchomienie
narzędzia na serwerze i możliwe obciążenie, nie zerowy podproces naszego dry-run.
Zweryfikuj opcje lokalnej wersji i zakres przed jego użyciem. Źródła:
[Repair Utility](https://docs.plesk.com/en-US/obsidian/administrator-guide/plesk-administration/plesk-repair-utility.74649/),
[Web repair](https://docs.plesk.com/en-US/obsidian/administrator-guide/plesk-administration/plesk-repair-utility/plesk-repair-utility-web.74654/).

### 6. Rollback i utrata odpowiedzi

Przed zmianą zachowaj poprzedni parametr, własne dyrektywy, mapę instancji i kopię
adekwatną do ryzyka. Propozycja zawiera odwrotne argv, ale nie wykonuje go.

Cofnięcie parametru ma sens tylko po potwierdzeniu zakończenia procesu i świeżym
odczycie porównawczym: bieżąca wartość musi nadal odpowiadać temu planowi, a nie
nowszej zmianie innego operatora. Odtworzenie starego, uszkodzonego docroot nie
przywróci zdrowia. Nie usuwaj automatycznie katalogów powstałych przy operacji ani
nie odtwarzaj bazy w ramach „cofnięcia docroot”.

Przy timeout/zerwaniu SSH: wynik NIEZNANY, `needs_recovery`, brak retry i brak
równoległej kompensacji. Sprawdź dziennik i faktyczny stan po zakończeniu procesu.
Przy konflikcie zatrzymaj plan; nie nadpisuj nowszej wartości. Kolejna zmiana wymaga
nowego planu i świadomego zatwierdzenia.

## Interfejs i granice implementacji

```bash
fixplesk capability-check --input help-capture.json
fixplesk docroot-plan --input docroot-input.json --format markdown --output docroot.md
fixplesk docroot-plan --input docroot-input.json --format json --output docroot.json
fixplesk schema docroot --output docroot.schema.json
```

`proposal_only` oznacza poprawną propozycję według świeżych deklaracji. `blocked`
nie pokazuje komendy zapisu ani inverse. `no_change` oznacza ten sam parametr, nie
zdrową aplikację. Domyślny TTL to 900 sekund. Nie odświeżaj timestampów rzeczywistych
obserwacji bez ponownego odczytu.

**Nie ma adaptera wykonywania zmiany docroot w Executorze 0.3.0.** Wynik nie jest
modelem `Plan`, więc nie da się podać go do `apply` jako autoryzowanej naprawy.
Produkcja wymaga operatora; nowy model twin służy tylko testowaniu protokołu.
