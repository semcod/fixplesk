# Kontrola ekspozycji kont — semantyka wyniku

## Cztery różne ustalenia

1. **Adres znaleziony w metadanych wycieku.** Nie oznacza przejęcia obecnej skrzynki.
2. **Podana wartość hasła znaleziona w korpusie hashy.** Nie ustala, komu służyła ta wartość.
3. **To jest aktualne hasło konkretnego konta.** Pakiet 0.5.0 tego nie uwierzytelnia. `--assert-current` zapisuje wyłącznie deklarację użytkownika.
4. **Nastąpiło nieautoryzowane logowanie.** Wymaga odrębnych dowodów z logów/sesji. Wynik HIBP ich nie zastępuje.

Nie łączymy automatycznie wyniku (1) i (2) w twierdzenie „wyciekło obecne hasło tego adresu”.
Nie udostępniamy parsera par e-mail:hasło, pobierania skradzionych list kont ani prób logowania wykradzionymi danymi.
Nie odwracamy ani nie łamiemy hashy WordPressa/Pleska. Hash z bazy nie jest automatycznie porównywalny z SHA-1 korpusu.

Dokumentacja HIBP rozdziela kontrolę e-maili i haseł; API nie zwraca haseł powiązanych z użytkownikiem.
Oficjalny downloader umożliwia przygotowanie korpusu hashy offline. Referencje: [S1] i [S2].
WordPress 6.8 zmienił domyślny mechanizm hashowania na bcrypt [S3]; paczka nie zakłada, że wszystkie istniejące konta mają ten sam format.

## Własności implementacji 0.5.0

W nowym CLI wartość wpisywana jest tylko przez ukryty prompt lokalnego TTY.
API Python przyjmuje ją w pamięci — aplikacja integrująca odpowiada za własne logi i telemetry.
Nie trafia do argv, SQLite, pliku wyniku ani LLM. Prefiks nie trafia do wyniku ani wyjątku sieciowego.
Usuwamy referencję do obiektu po kontroli, ale CPython nie gwarantuje wyzerowania niezmiennych stringów,
pamięci crash dump ani swapu. Nie uruchamiaj tej funkcji na hoście, któremu już nie ufasz.

Tryb e-mail wymaga klucza HIBP w środowisku i planu obsługującego endpoint k-anon.
Brak uprawnień/limitu/sieci to błąd/nieznany wynik, nie „brak wycieku”. Nie ma automatycznego przełączenia na jawny e-mail.
Wyłącznie rekord pasujący do podanego konta jest zachowany; nie zapisujemy ani nie eksportujemy innych kont odpowiedzi range.
Nie korzystamy z metadanych wycieku jako instrukcji do wykonania.

Korpus offline ma format `SHA1:count`. Puste, wadliwe lub częściowo przeczytane dane nie dają wyniku bezwarunkowo negatywnego.
Znalezienie wartości w starej bazie nadal jest przydatnym ostrzeżeniem; brak trafienia w starej bazie jest słabą informacją.
Pełny korpus może być ogromny; skan strumieniowy jest ograniczony budżetem i nie zastępuje indeksu na bardzo dużych zbiorach.
Nie dołączono korpusów haseł ani danych prawdziwych użytkowników do paczki.

## Reakcja operatora

Przy ekspozycji podanej wartości: wybierz unikalne nowe hasło na zaufanym urządzeniu, sprawdź MFA i sesje.
Dla potencjalnie przejętej poczty stosuj wcześniejsze procedury `security`: ustalenie źródła, sesji,
przekierowań i wysyłki SMTP/skryptów. Reset hasła sam nie potwierdza usunięcia przyczyny.
Nowy moduł niczego nie resetuje i nie odtwarza starego hasła w rollbacku.
