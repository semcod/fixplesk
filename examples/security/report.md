# fixplesk — analiza bezpieczeństwa i baz danych

Analiza dostarczonych obserwacji, nie skan serwera ani dowód włamania. Walidacja schematu nie uwierzytelnia źródła. Brak dopasowań nie oznacza bezpieczeństwa. Nie wykonano komend, zapytań SQL, połączeń ani zmian.

Dane syntetyczne: True. Liczba luk pokrycia: 6.

## DB-LOCK.dabd2bc88e5e — Blokady i wolne zapytania

Obszar: database; status: **supported_hypothesis**; poziom: high.

Lock wait jest objawem; należy zidentyfikować blokującą transakcję i operację aplikacji.

Dowody: evidence-4

### Co zweryfikować

1. Sprawdź silnik oraz dostępność data_lock_waits/odpowiedniego widoku MariaDB w tej wersji.
2. Zachowaj relację waiting → blocking, czas transakcji i fingerprint zapytania; treść SQL pozostaw prywatnie.

### Proponowana procedura

1. Przeanalizuj lokalnie ograniczoną kopię slow log przez pt-query-digest.
2. Sprawdź źródło zapytania, indeks i granice transakcji na stagingu; anulowanie zapytania wymaga osobnej decyzji.

### Kryteria wyniku

1. Powtórz identyczny scenariusz; porównaj liczbę oczekiwań, czasy i poprawność danych.

### Odzyskiwanie / cofnięcie

1. Cofnięcie wdrożenia jest osobne od rollbacku transakcji. DDL może nie być odwracalne przez ROLLBACK.

### Warunki STOP

1. Brak zgody na wskazany zasób, konflikt dowodów lub zmiana poza tenantem: STOP.
2. Timeout po zapisie: ustal rzeczywisty stan; nie ponawiaj operacji w ciemno.

Źródła: S09, S12, S28 (katalog security-research/SOURCES.md).

## MAIL-ACCOUNT.e1031bb2c646 — Podejrzenie nadużycia uwierzytelnionego konta SMTP

Obszar: mail; status: **supported_hypothesis**; poziom: critical.

Skorelowane nadużycie konta jest hipotezą; nie wynika tylko z pola From ani geolokalizacji IP.

Dowody: evidence-1, evidence-2, evidence-3

### Co zweryfikować

1. Powiąż autorytatywne logi uwierzytelnienia, sesję SMTP i przyjęte wiadomości z tym samym kontem.
2. Zlicz unikalne przyjęte wiadomości i ich statusy, nie linie logu ani ponowienia; sprawdź legalną wysyłkę.

### Proponowana procedura

1. Zachowaj logi i metadane wybranych wiadomości; nie czytaj masowo treści skrzynek.
2. Po zatwierdzeniu ogranicz wysyłkę tego konta, wymień sekret i unieważnij właściwe sesje oraz poświadczenia aplikacyjne.
3. Sprawdź reguły przekierowań, webmail, urządzenia klienta i granice SASL; nie zakładaj, że reset hasła zamyka każdą sesję.

### Kryteria wyniku

1. Test kontrolnej wiadomości wyłącznie do własnego sinka; sprawdź brak dalszej niezatwierdzonej wysyłki w kilku oknach.

### Odzyskiwanie / cofnięcie

1. Przywróć legalną wysyłkę stopniowo; nie przywracaj starego hasła ani nie zwalniaj całej kolejki.

### Warunki STOP

1. Brak zgody na wskazany zasób, konflikt dowodów lub zmiana poza tenantem: STOP.
2. Timeout po zapisie: ustal rzeczywisty stan; nie ponawiaj operacji w ciemno.

Źródła: S13, S14, S15, S31 (katalog security-research/SOURCES.md).

## PROC-CHAIN.5e740899577b — Podejrzany łańcuch procesu WWW i połączenia wychodzącego

Obszar: process; status: **supported_hypothesis**; poziom: critical.

Shell uruchomiony przez WWW i niezatwierdzone połączenie wymagają wyjaśnienia; nie stanowią samodzielnej atrybucji ataku.

Dowody: evidence-5, evidence-6

### Co zweryfikować

1. Potwierdź boot ID, PID z czasem startu, rodzica, UID, cgroup i tożsamość pliku; wyklucz zadanie wdrożeniowe.

### Proponowana procedura

1. Zabezpiecz metadane i dostępne logi przed zatrzymaniem; odizoluj zakres tylko po zatwierdzeniu.
2. Sprawdź reguły trwałości i źródło uruchomienia na kopii; nie uruchamiaj podejrzanego pliku.

### Kryteria wyniku

1. Obserwuj brak ponownego procesu i połączeń oraz prawidłowe działanie witryny.

### Odzyskiwanie / cofnięcie

1. Nie wznawiaj złośliwego procesu; przywróć usługę z zaufanego artefaktu. Przy utracie zaufania do hosta eskaluj.

### Warunki STOP

1. Brak zgody na wskazany zasób, konflikt dowodów lub zmiana poza tenantem: STOP.
2. Timeout po zapisie: ustal rzeczywisty stan; nie ponawiaj operacji w ciemno.

Źródła: S16, S18, S19 (katalog security-research/SOURCES.md).

## VULN.1f5f909013b0 — Ocena podatności składnika (nie dowód wykorzystania)

Obszar: vulnerability; status: **reported_affected**; poziom: high.

Advisory: DEMO-ADVISORY-NOT-A-CVE. Wersja: 1.2.0.

Dowody: vulnerability-demo

### Co zweryfikować

1. Potwierdź dokładny pakiet, pochodzenie, wersję i runtime; nie wnioskuj tylko z bannera.
2. Sprawdź advisory producenta, backport, warunki podatności, status VEX i świeżość feedu.

### Proponowana procedura

1. Wybierz zgodną poprawioną wersję i przetestuj na kopii; nie aktualizuj wszystkich pakietów.
2. Dla aktywnego incydentu najpierw zachowaj dowody i ogranicz skutki w zatwierdzonym zakresie.

### Kryteria wyniku

1. Ponownie zeskanuj zweryfikowany składnik; potwierdź runtime i odtwórz scenariusz użytkownika.

### Odzyskiwanie / cofnięcie

1. Przygotuj sprawdzone odtworzenie; rollback wersji może przywrócić lukę i wymaga oceny ryzyka.

### Warunki STOP

1. Konflikt źródeł, nieznana wersja, brak backupu lub przekroczenie tenant scope: STOP.

Źródła: S03, S05, S07, S08 (katalog security-research/SOURCES.md).

## WP-INTEGRITY.42208de7f0ac — Różnice integralności WordPressa

Obszar: wordpress; status: **supported_hypothesis**; poziom: high.

Niezgodność checksums nie jest jednoznaczna z malware; brak wzorca nie oznacza zmiany.

Dowody: evidence-7

### Co zweryfikować

1. Ustal dokładną wersję i locale, pochodzenie instalacji oraz historię zmian.
2. Nie bootstrapuj podejrzanego PHP jako root; analizuj kopię i znane wzorce.

### Proponowana procedura

1. Zachowaj zmienione pliki i metadane; porównaj z zaufanym wydaniem.
2. Po potwierdzeniu odtwórz wskazane czyste pliki i usuń wektor wejścia, nie tylko symptom.

### Kryteria wyniku

1. Powtórz porównanie i test aplikacji; sprawdź, czy pliki nie zmieniają się ponownie.

### Odzyskiwanie / cofnięcie

1. Nie przywracaj podejrzanych plików. Zachowaj je jako dowody poza docroot.

### Warunki STOP

1. Brak zgody na wskazany zasób, konflikt dowodów lub zmiana poza tenantem: STOP.
2. Timeout po zapisie: ustal rzeczywisty stan; nie ponawiaj operacji w ciemno.

Źródła: S23, S20, S21 (katalog security-research/SOURCES.md).

## Luki i niepewność

- {'type': 'coverage_gap', 'area': 'database', 'status': 'partial'}
- {'type': 'coverage_gap', 'area': 'mail', 'status': 'partial'}
- {'type': 'coverage_gap', 'area': 'process', 'status': 'partial'}
- {'type': 'coverage_gap', 'area': 'wordpress', 'status': 'partial'}
- {'type': 'coverage_gap', 'area': 'host', 'status': 'not_declared'}
- {'type': 'coverage_gap', 'area': 'vulnerability', 'status': 'partial'}
