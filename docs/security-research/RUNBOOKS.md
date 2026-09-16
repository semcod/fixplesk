# Katalog 23 procedur security / baz danych — fixplesk 0.4.0

To procedury doradcze działające na zadeklarowanych obserwacjach. Nie wykonują komend ani SQL. Źródła S01–S36: `SOURCES.md`.

## DB-CONNECT — WordPress nie łączy się z bazą

Obszar: **database**. Ważność sygnału: **high**. Rodzaj celu: database.

Objaw połączenia nie rozstrzyga o uszkodzeniu tabel ani włamaniu.

Wymagane fakty: `db.connection_failed`.
Wymagane wspólne odniesienie korelacji: nie.

### Przed wyborem rozwiązania

1. Ustal serwer MySQL/MariaDB, wersję, port lub socket, schemat i konto aplikacji bez ujawniania sekretu.
2. Rozróżnij auth denied, connection refused, DNS/TLS, wyczerpanie połączeń i awarię storage.

### Proponowane kroki

1. Zachowaj kod błędu oraz czas żądania; skoreluj z konkretną instancją bazy.
2. Napraw wyłącznie potwierdzony endpoint lub uprawnienie; rotację sekretu przeprowadź przez bezpieczny kanał.

### Potwierdzenie wyniku

1. Powtórz tę samą operację witryny i sprawdź połączenie właściwego konta, nie tylko konta administratora.

### Odzyskiwanie i cofanie

1. Zapisz poprzednie niesekretne parametry połączenia. Ujawnionego hasła nie przywracaj.

### Warunki STOP

1. Brak zgody na wskazany zasób, konflikt dowodów lub zmiana poza tenantem: STOP.
2. Timeout po zapisie: ustal rzeczywisty stan; nie ponawiaj operacji w ciemno.

Narzędzia: mysql, mariadb. Źródła: S09, S10, S11.

## DB-LOCK — Blokady i wolne zapytania

Obszar: **database**. Ważność sygnału: **high**. Rodzaj celu: database.

Lock wait jest objawem; należy zidentyfikować blokującą transakcję i operację aplikacji.

Wymagane fakty: `db.lock_waits`.
Wymagane wspólne odniesienie korelacji: nie.

### Przed wyborem rozwiązania

1. Sprawdź silnik oraz dostępność data_lock_waits/odpowiedniego widoku MariaDB w tej wersji.
2. Zachowaj relację waiting → blocking, czas transakcji i fingerprint zapytania; treść SQL pozostaw prywatnie.

### Proponowane kroki

1. Przeanalizuj lokalnie ograniczoną kopię slow log przez pt-query-digest.
2. Sprawdź źródło zapytania, indeks i granice transakcji na stagingu; anulowanie zapytania wymaga osobnej decyzji.

### Potwierdzenie wyniku

1. Powtórz identyczny scenariusz; porównaj liczbę oczekiwań, czasy i poprawność danych.

### Odzyskiwanie i cofanie

1. Cofnięcie wdrożenia jest osobne od rollbacku transakcji. DDL może nie być odwracalne przez ROLLBACK.

### Warunki STOP

1. Brak zgody na wskazany zasób, konflikt dowodów lub zmiana poza tenantem: STOP.
2. Timeout po zapisie: ustal rzeczywisty stan; nie ponawiaj operacji w ciemno.

Narzędzia: mysql, mariadb, percona. Źródła: S09, S12, S28.

## DB-CAPACITY — Limit połączeń do bazy

Obszar: **database**. Ważność sygnału: **high**. Rodzaj celu: database.

Zwiększenie limitu może ukryć wyciek połączeń i przeciążyć pamięć.

Wymagane fakty: `db.connections_exhausted`.
Wymagane wspólne odniesienie korelacji: nie.

### Przed wyborem rozwiązania

1. Sprawdź trend połączeń, RAM, czas sesji i udział konkretnego konta aplikacji.

### Proponowane kroki

1. Zidentyfikuj pętlę żądań, pool lub zadanie cron; ogranicz źródło dopiero po potwierdzeniu.
2. Zmianę limitu zatwierdzaj z oceną wpływu na wspólny serwer.

### Potwierdzenie wyniku

1. Sprawdź liczbę połączeń w kilku oknach i odtwórz zgłaszany błąd.

### Odzyskiwanie i cofanie

1. Przywróć poprzedni limit tylko gdy zasoby i obciążenie na to pozwalają.

### Warunki STOP

1. Brak zgody na wskazany zasób, konflikt dowodów lub zmiana poza tenantem: STOP.
2. Timeout po zapisie: ustal rzeczywisty stan; nie ponawiaj operacji w ciemno.

Narzędzia: mysql, percona. Źródła: S09, S12.

## DB-STORAGE — Błędy I/O lub brak miejsca bazy

Obszar: **database**. Ważność sygnału: **critical**. Rodzaj celu: database.

Operacje tabelowe nie naprawiają uszkodzonego storage.

Wymagane fakty: `db.storage_errors`.
Wymagane wspólne odniesienie korelacji: nie.

### Przed wyborem rozwiązania

1. Potwierdź docelowy filesystem, wolne bloki i inode, read-only mount oraz błędy urządzenia.

### Proponowane kroki

1. Zachowaj dowody i uzgodnij bezpieczne ograniczenie zapisów; nie kasuj ibdata/redo/binlogów.
2. Napraw storage albo odtwórz bazę na zweryfikowanej infrastrukturze.

### Potwierdzenie wyniku

1. Sprawdź spójność odtworzonej bazy i aplikację przed powrotem ruchu.

### Odzyskiwanie i cofanie

1. Odtwarzanie wymaga znanej kopii i testu restore; sama obecność pliku nie potwierdza spójności.

### Warunki STOP

1. Brak zgody na wskazany zasób, konflikt dowodów lub zmiana poza tenantem: STOP.
2. Timeout po zapisie: ustal rzeczywisty stan; nie ponawiaj operacji w ciemno.

Narzędzia: mysql, mariadb. Źródła: S10, S11.

## DB-INNODB — Podejrzenie uszkodzenia InnoDB

Obszar: **database**. Ważność sygnału: **critical**. Rodzaj celu: database.

REPAIR TABLE nie naprawia InnoDB. Tryb odzyskiwania nie jest zwykłą naprawą produkcji.

Wymagane fakty: `db.innodb_corruption`.
Wymagane wspólne odniesienie korelacji: nie.

### Przed wyborem rozwiązania

1. Zachowaj error log, wersję, informacje o storage i istniejące kopie; sprawdź zakres uszkodzenia.

### Proponowane kroki

1. Przeprowadź odzyskiwanie na odizolowanej kopii według dokumentacji dokładnej wersji.
2. Zaplanuj eksport i odtworzenie albo sprawdzony backup; nie uruchamiaj mysqlcheck --auto-repair dla całego serwera.

### Potwierdzenie wyniku

1. Przetestuj spójność logiczną i scenariusz aplikacji po odtworzeniu.

### Odzyskiwanie i cofanie

1. Nie nadpisuj oryginalnych plików. Plan odtworzenia i RPO/RTO wymagają akceptacji operatora.

### Warunki STOP

1. Brak zgody na wskazany zasób, konflikt dowodów lub zmiana poza tenantem: STOP.
2. Timeout po zapisie: ustal rzeczywisty stan; nie ponawiaj operacji w ciemno.

Narzędzia: mysql, mariadb. Źródła: S10, S11.

## DB-MYISAM — Podejrzenie uszkodzenia MyISAM

Obszar: **database**. Ważność sygnału: **high**. Rodzaj celu: database.

Naprawa jest operacją zmieniającą dane i może utracić rekordy.

Wymagane fakty: `db.myisam_corruption`.
Wymagane wspólne odniesienie korelacji: nie.

### Przed wyborem rozwiązania

1. Potwierdź silnik wskazanej tabeli, kopię, wersję klienta i serwera oraz okno serwisowe.

### Proponowane kroki

1. Przetestuj udokumentowaną naprawę wyłącznie wskazanej tabeli na kopii.
2. Oceń blokady i utratę danych przed osobnym zatwierdzeniem naprawy produkcji.

### Potwierdzenie wyniku

1. Porównaj integralność oraz krytyczne rekordy i powtórz test aplikacji.

### Odzyskiwanie i cofanie

1. Przywróć zweryfikowaną kopię z uzgodnieniem późniejszych zapisów; nie uruchamiaj automatycznej naprawy wszystkich tabel.

### Warunki STOP

1. Brak zgody na wskazany zasób, konflikt dowodów lub zmiana poza tenantem: STOP.
2. Timeout po zapisie: ustal rzeczywisty stan; nie ponawiaj operacji w ciemno.

Narzędzia: mysql, mariadb. Źródła: S10, S11.

## DB-PRIVILEGE — Niezatwierdzona zmiana uprawnień bazy

Obszar: **database**. Ważność sygnału: **critical**. Rodzaj celu: database.

Nieautoryzowana zmiana wymaga ustalenia źródła i zakresu poświadczeń.

Wymagane fakty: `db.unapproved_privilege_change`.
Wymagane wspólne odniesienie korelacji: nie.

### Przed wyborem rozwiązania

1. Porównaj granty, role i historię zmian ze znanym stanem; wyklucz planowaną migrację.

### Proponowane kroki

1. Zabezpiecz metadane i logi przed usuwaniem kont.
2. Ogranicz uprawnienia oraz wymień narażone sekrety przez oddzielnie zatwierdzony plan.

### Potwierdzenie wyniku

1. Potwierdź minimalne uprawnienia aplikacji i brak dalszych nieautoryzowanych zmian.

### Odzyskiwanie i cofanie

1. Nie przywracaj przejętych sekretów ani nielegalnych grantów; do przywrócenia uprawnień użyj zatwierdzonego baseline.

### Warunki STOP

1. Brak zgody na wskazany zasób, konflikt dowodów lub zmiana poza tenantem: STOP.
2. Timeout po zapisie: ustal rzeczywisty stan; nie ponawiaj operacji w ciemno.

Narzędzia: mysql, mariadb, wazuh. Źródła: S09, S17, S18.

## DB-PERSISTENCE — Niezatwierdzony trigger, event lub mechanizm trwałości

Obszar: **database**. Ważność sygnału: **critical**. Rodzaj celu: database.

Obiekt bazy może utrwalać niepożądane działanie, ale wymaga porównania z wersją aplikacji.

Wymagane fakty: `db.unapproved_persistence`.
Wymagane wspólne odniesienie korelacji: nie.

### Przed wyborem rozwiązania

1. Zachowaj definicję obiektu prywatnie i sprawdź konto twórcy, czas oraz historia wdrożeń.

### Proponowane kroki

1. Nie wykonuj ani nie usuwaj nieznanej definicji automatycznie.
2. Na kopii usuń wyłącznie zweryfikowany mechanizm i oceń zależności; potem zatwierdź plan izolacji.

### Potwierdzenie wyniku

1. Sprawdź, czy mechanizm nie odtwarza się i czy działają operacje aplikacji.

### Odzyskiwanie i cofanie

1. Cofnięcie nie powinno reaktywować złośliwego obiektu; odtwarzaj tylko zatwierdzony stan.

### Warunki STOP

1. Brak zgody na wskazany zasób, konflikt dowodów lub zmiana poza tenantem: STOP.
2. Timeout po zapisie: ustal rzeczywisty stan; nie ponawiaj operacji w ciemno.

Narzędzia: mysql, mariadb, wazuh. Źródła: S17, S18.

## MAIL-BRUTE — Nieudane logowania do poczty

Obszar: **mail**. Ważność sygnału: **medium**. Rodzaj celu: mailbox.

Nieudane próby nie dowodzą odgadnięcia hasła ani spamu z tego konta.

Wymagane fakty: `mail.auth_failures`.
Wymagane wspólne odniesienie korelacji: nie.

### Przed wyborem rozwiązania

1. Ustal protokół, konto, klienta, źródło i przedział czasu. Wyklucz klienta z nieaktualnym hasłem.

### Proponowane kroki

1. Sprawdź skuteczne logowania oddzielnie od błędów; nie blokuj całych ASN ani współdzielonego IP bez oceny.
2. Dopasuj istniejące mechanizmy limitów/blokad do rzeczywistej usługi po osobnej akceptacji.

### Potwierdzenie wyniku

1. Potwierdź logowanie legalnego klienta i spadek nieudanych prób.

### Odzyskiwanie i cofanie

1. Błędną blokadę zdejmij selektywnie; rotacji ujawnionego hasła nie cofaj.

### Warunki STOP

1. Brak zgody na wskazany zasób, konflikt dowodów lub zmiana poza tenantem: STOP.
2. Timeout po zapisie: ustal rzeczywisty stan; nie ponawiaj operacji w ciemno.

Narzędzia: dovecot, plesk-mail, wazuh. Źródła: S13, S15, S17.

## MAIL-ACCOUNT — Podejrzenie nadużycia uwierzytelnionego konta SMTP

Obszar: **mail**. Ważność sygnału: **critical**. Rodzaj celu: mailbox.

Skorelowane nadużycie konta jest hipotezą; nie wynika tylko z pola From ani geolokalizacji IP.

Wymagane fakty: `mail.smtp_authenticated_origin`, `mail.outbound_anomaly`, `mail.auth_success_unrecognized`.
Wymagane wspólne odniesienie korelacji: tak.

### Przed wyborem rozwiązania

1. Powiąż autorytatywne logi uwierzytelnienia, sesję SMTP i przyjęte wiadomości z tym samym kontem.
2. Zlicz unikalne przyjęte wiadomości i ich statusy, nie linie logu ani ponowienia; sprawdź legalną wysyłkę.

### Proponowane kroki

1. Zachowaj logi i metadane wybranych wiadomości; nie czytaj masowo treści skrzynek.
2. Po zatwierdzeniu ogranicz wysyłkę tego konta, wymień sekret i unieważnij właściwe sesje oraz poświadczenia aplikacyjne.
3. Sprawdź reguły przekierowań, webmail, urządzenia klienta i granice SASL; nie zakładaj, że reset hasła zamyka każdą sesję.

### Potwierdzenie wyniku

1. Test kontrolnej wiadomości wyłącznie do własnego sinka; sprawdź brak dalszej niezatwierdzonej wysyłki w kilku oknach.

### Odzyskiwanie i cofanie

1. Przywróć legalną wysyłkę stopniowo; nie przywracaj starego hasła ani nie zwalniaj całej kolejki.

### Warunki STOP

1. Brak zgody na wskazany zasób, konflikt dowodów lub zmiana poza tenantem: STOP.
2. Timeout po zapisie: ustal rzeczywisty stan; nie ponawiaj operacji w ciemno.

Narzędzia: postfix, dovecot, plesk-mail. Źródła: S13, S14, S15, S31.

## MAIL-SCRIPT — Podejrzenie wysyłki z aplikacji lub skryptu

Obszar: **mail**. Ważność sygnału: **high**. Rodzaj celu: website.

UID i ścieżka procesu są mocniejszą wskazówką niż deklarowany nagłówek nadawcy; wymagają walidacji.

Wymagane fakty: `mail.script_origin`, `mail.outbound_anomaly`.
Wymagane wspólne odniesienie korelacji: tak.

### Przed wyborem rozwiązania

1. Powiąż proces, konto systemowe, vhost i przyjętą wiadomość; sprawdź sendmail oraz zewnętrzne SMTP/API.

### Proponowane kroki

1. Zachowaj kopię podejrzanego pliku i informacje o procesie; porównaj integralność aplikacji.
2. Ogranicz wyłącznie zidentyfikowaną drogę wysyłki po zatwierdzeniu; usuń przyczynę na kopii.

### Potwierdzenie wyniku

1. Sprawdź legalne formularze i brak niepożądanej wysyłki, także poza lokalnym MTA.

### Odzyskiwanie i cofanie

1. Nie odtwarzaj podejrzanego skryptu jako rollbacku; przywróć czysty artefakt i zatwierdzoną funkcję.

### Warunki STOP

1. Brak zgody na wskazany zasób, konflikt dowodów lub zmiana poza tenantem: STOP.
2. Timeout po zapisie: ustal rzeczywisty stan; nie ponawiaj operacji w ciemno.

Narzędzia: postfix, plesk-mail, osquery, yara-x. Źródła: S13, S14, S16, S20.

## MAIL-FORWARD — Niezatwierdzone przekierowanie poczty

Obszar: **mail**. Ważność sygnału: **high**. Rodzaj celu: mailbox.

Nowa reguła forward/Sieve może ujawniać pocztę; trzeba ustalić zgodę i źródło zmiany.

Wymagane fakty: `mail.forwarding_unapproved`.
Wymagane wspólne odniesienie korelacji: nie.

### Przed wyborem rozwiązania

1. Porównaj forwardy panelu, Sieve i ustawienia webmaila z baseline i historią logowań.

### Proponowane kroki

1. Zachowaj metadane reguły przed jej wyłączeniem.
2. Po potwierdzeniu wyłącz wskazaną regułę, unieważnij dostęp i sprawdź inne zmiany tego konta.

### Potwierdzenie wyniku

1. Dostarcz kontrolną wiadomość do własnej skrzynki i sprawdź wszystkie trasy dostarczenia.

### Odzyskiwanie i cofanie

1. Przywracaj wyłącznie zatwierdzone reguły biznesowe; nie przywracaj wycieku danych.

### Warunki STOP

1. Brak zgody na wskazany zasób, konflikt dowodów lub zmiana poza tenantem: STOP.
2. Timeout po zapisie: ustal rzeczywisty stan; nie ponawiaj operacji w ciemno.

Narzędzia: dovecot, plesk-mail, wazuh. Źródła: S15, S18, S31.

## MAIL-BACKLOG — Zalegająca kolejka dostarczania

Obszar: **mail**. Ważność sygnału: **medium**. Rodzaj celu: mailbox, host.

Kolejka może rosnąć wskutek DNS, TLS, dysku, limitów lub problemów odbiorcy; to nie dowód spamu.

Wymagane fakty: `mail.delivery_backlog`.
Wymagane wspólne odniesienie korelacji: nie.

### Przed wyborem rozwiązania

1. Sprawdź wiek wiadomości, przyczyny defer i trend; powiąż queue ID z hostem i czasem przyjęcia.

### Proponowane kroki

1. Rozwiąż potwierdzony problem trasy dostarczania; nie wykonuj flush/delete całej kolejki.
2. Ewentualne hold/release ogranicz do jawnie wybranych wiadomości po ponownym sprawdzeniu ich tożsamości.

### Potwierdzenie wyniku

1. Potwierdź dostarczenie kontrolnej wiadomości i spadek backlogu bez skoku nadużyć.

### Odzyskiwanie i cofanie

1. Nie przywracaj usuniętych wiadomości z niezweryfikowanego źródła; hold ma oddzielny plan release.

### Warunki STOP

1. Brak zgody na wskazany zasób, konflikt dowodów lub zmiana poza tenantem: STOP.
2. Timeout po zapisie: ustal rzeczywisty stan; nie ponawiaj operacji w ciemno.

Narzędzia: postfix, plesk-mail, rspamd. Źródła: S13, S14, S32.

## MAIL-SPOOF — Podejrzenie podszycia pod nadawcę poza serwerem

Obszar: **mail**. Ważność sygnału: **medium**. Rodzaj celu: mailbox.

Pole From lub odbity mail nie identyfikuje konta, które wysłało wiadomość.

Wymagane fakty: `mail.sender_spoofing_only`.
Wymagane wspólne odniesienie korelacji: nie.

### Przed wyborem rozwiązania

1. Sprawdź pełne, zaufane nagłówki i autorytatywne logi własnego MTA; brak pokrycia logów oznacza niewiedzę.

### Proponowane kroki

1. Porównaj własną autoryzowaną infrastrukturę nadawczą z SPF/DKIM/DMARC; nie blokuj skrzynki na podstawie samego From.

### Potwierdzenie wyniku

1. Sprawdź legalne trasy i raporty uwierzytelnienia domeny.

### Odzyskiwanie i cofanie

1. Zmiany DNS cofaj według poprzedniej zatwierdzonej konfiguracji z uwzględnieniem cache i TTL.

### Warunki STOP

1. Brak zgody na wskazany zasób, konflikt dowodów lub zmiana poza tenantem: STOP.
2. Timeout po zapisie: ustal rzeczywisty stan; nie ponawiaj operacji w ciemno.

Narzędzia: postfix, rspamd. Źródła: S13, S32.

## PROC-CHAIN — Podejrzany łańcuch procesu WWW i połączenia wychodzącego

Obszar: **process**. Ważność sygnału: **critical**. Rodzaj celu: process.

Shell uruchomiony przez WWW i niezatwierdzone połączenie wymagają wyjaśnienia; nie stanowią samodzielnej atrybucji ataku.

Wymagane fakty: `process.web_spawned_shell`, `process.unapproved_outbound`.
Wymagane wspólne odniesienie korelacji: tak.

### Przed wyborem rozwiązania

1. Potwierdź boot ID, PID z czasem startu, rodzica, UID, cgroup i tożsamość pliku; wyklucz zadanie wdrożeniowe.

### Proponowane kroki

1. Zabezpiecz metadane i dostępne logi przed zatrzymaniem; odizoluj zakres tylko po zatwierdzeniu.
2. Sprawdź reguły trwałości i źródło uruchomienia na kopii; nie uruchamiaj podejrzanego pliku.

### Potwierdzenie wyniku

1. Obserwuj brak ponownego procesu i połączeń oraz prawidłowe działanie witryny.

### Odzyskiwanie i cofanie

1. Nie wznawiaj złośliwego procesu; przywróć usługę z zaufanego artefaktu. Przy utracie zaufania do hosta eskaluj.

### Warunki STOP

1. Brak zgody na wskazany zasób, konflikt dowodów lub zmiana poza tenantem: STOP.
2. Timeout po zapisie: ustal rzeczywisty stan; nie ponawiaj operacji w ciemno.

Narzędzia: osquery, falco, wazuh. Źródła: S16, S18, S19.

## PROC-CPU — Nietypowe zużycie CPU procesu

Obszar: **process**. Ważność sygnału: **medium**. Rodzaj celu: process.

Wysokie CPU może oznaczać legalną pracę, pętlę aplikacji albo koparkę. Sama nazwa nie rozstrzyga.

Wymagane fakty: `process.cpu_anomaly`.
Wymagane wspólne odniesienie korelacji: nie.

### Przed wyborem rozwiązania

1. Zestaw trend CPU z UID, początkiem procesu, rodzicem, wykonywalnym plikiem i harmonogramem.

### Proponowane kroki

1. Porównaj z baseline; dołącz połączenia i pochodzenie pliku, zamiast wykonywać kill po nazwie.

### Potwierdzenie wyniku

1. Powtórz pomiar w ograniczonym oknie i zweryfikuj scenariusz aplikacji.

### Odzyskiwanie i cofanie

1. Jeżeli osobno zatwierdzono limity zasobów, przywróć poprzednie wartości po sprawdzeniu przyczyny.

### Warunki STOP

1. Brak zgody na wskazany zasób, konflikt dowodów lub zmiana poza tenantem: STOP.
2. Timeout po zapisie: ustal rzeczywisty stan; nie ponawiaj operacji w ciemno.

Narzędzia: psutil, osquery, falco. Źródła: S22, S16, S19.

## PROC-PERSISTENCE — Niezatwierdzona trwałość w cron/systemd/SSH

Obszar: **process**. Ważność sygnału: **critical**. Rodzaj celu: process, host.

Różnica konfiguracji wymaga porównania z kontrolą zmian i właścicielem zasobu.

Wymagane fakty: `process.persistence_unapproved`.
Wymagane wspólne odniesienie korelacji: nie.

### Przed wyborem rozwiązania

1. Zapisz właściciela, hash, metadane i powiązane procesy; sprawdź systemd, cron i uprawnione klucze w zatwierdzonym zakresie.

### Proponowane kroki

1. Zachowaj dowody; wyłącz tylko zweryfikowany mechanizm trwałości po zgodzie operatora.

### Potwierdzenie wyniku

1. Obserwuj brak odtworzenia mechanizmu i skutki dla legalnych zadań.

### Odzyskiwanie i cofanie

1. Nie reaktywuj mechanizmu napastnika; przywracaj zaufany baseline.

### Warunki STOP

1. Brak zgody na wskazany zasób, konflikt dowodów lub zmiana poza tenantem: STOP.
2. Timeout po zapisie: ustal rzeczywisty stan; nie ponawiaj operacji w ciemno.

Narzędzia: wazuh, osquery. Źródła: S16, S18.

## PROC-LISTENER — Niezatwierdzony port nasłuchujący

Obszar: **process**. Ważność sygnału: **high**. Rodzaj celu: process.

Nowy port może być legalną zmianą; należy powiązać go z procesem i wdrożeniem.

Wymagane fakty: `process.unexpected_listener`.
Wymagane wspólne odniesienie korelacji: nie.

### Przed wyborem rozwiązania

1. Sprawdź namespace sieci, UID, czas startu, binarkę i zmiany wdrożeń.

### Proponowane kroki

1. Zachowaj metadane; osobno zatwierdź ograniczenie dostępu lub izolację procesu.

### Potwierdzenie wyniku

1. Przetestuj legalne usługi i brak niezatwierdzonego nasłuchu.

### Odzyskiwanie i cofanie

1. Nie odtwarzaj podejrzanego listenera; napraw legalną usługę z zaufanego pakietu.

### Warunki STOP

1. Brak zgody na wskazany zasób, konflikt dowodów lub zmiana poza tenantem: STOP.
2. Timeout po zapisie: ustal rzeczywisty stan; nie ponawiaj operacji w ciemno.

Narzędzia: osquery, psutil, falco. Źródła: S16, S19, S22.

## WP-INTEGRITY — Różnice integralności WordPressa

Obszar: **wordpress**. Ważność sygnału: **high**. Rodzaj celu: website.

Niezgodność checksums nie jest jednoznaczna z malware; brak wzorca nie oznacza zmiany.

Wymagane fakty: `wp.integrity_mismatch`.
Wymagane wspólne odniesienie korelacji: nie.

### Przed wyborem rozwiązania

1. Ustal dokładną wersję i locale, pochodzenie instalacji oraz historię zmian.
2. Nie bootstrapuj podejrzanego PHP jako root; analizuj kopię i znane wzorce.

### Proponowane kroki

1. Zachowaj zmienione pliki i metadane; porównaj z zaufanym wydaniem.
2. Po potwierdzeniu odtwórz wskazane czyste pliki i usuń wektor wejścia, nie tylko symptom.

### Potwierdzenie wyniku

1. Powtórz porównanie i test aplikacji; sprawdź, czy pliki nie zmieniają się ponownie.

### Odzyskiwanie i cofanie

1. Nie przywracaj podejrzanych plików. Zachowaj je jako dowody poza docroot.

### Warunki STOP

1. Brak zgody na wskazany zasób, konflikt dowodów lub zmiana poza tenantem: STOP.
2. Timeout po zapisie: ustal rzeczywisty stan; nie ponawiaj operacji w ciemno.

Narzędzia: wp-checksums, yara-x, clamav. Źródła: S23, S20, S21.

## WP-ADMIN — Niezatwierdzone konto administratora WordPress

Obszar: **wordpress**. Ważność sygnału: **critical**. Rodzaj celu: website.

Konto wymaga powiązania z audytem, multisite i legalnymi procesami administracyjnymi.

Wymagane fakty: `wp.unapproved_admin`.
Wymagane wspólne odniesienie korelacji: nie.

### Przed wyborem rozwiązania

1. Sprawdź rolę/site/network admin, czas, sesje i historię zatwierdzeń; nie eksportuj hashy haseł.

### Proponowane kroki

1. Zachowaj metadane i unieważnij potwierdzony nieautoryzowany dostęp po zatwierdzeniu.
2. Sprawdź poświadczenia aplikacyjne i mechanizmy ponownego tworzenia kont.

### Potwierdzenie wyniku

1. Potwierdź poprawne uprawnienia legalnych administratorów i brak odtworzenia konta.

### Odzyskiwanie i cofanie

1. Przywróć tylko uzasadnione role; nie reaktywuj przejętej sesji ani sekretu.

### Warunki STOP

1. Brak zgody na wskazany zasób, konflikt dowodów lub zmiana poza tenantem: STOP.
2. Timeout po zapisie: ustal rzeczywisty stan; nie ponawiaj operacji w ciemno.

Narzędzia: wp-toolkit, wazuh. Źródła: S30, S18.

## WP-MALWARE — Dopasowanie sygnatury malware

Obszar: **wordpress**. Ważność sygnału: **critical**. Rodzaj celu: website.

Skaner zgłasza dopasowanie; decyzja o usunięciu wymaga sprawdzenia reguły i kontekstu.

Wymagane fakty: `wp.malware_signature`.
Wymagane wspólne odniesienie korelacji: nie.

### Przed wyborem rozwiązania

1. Sprawdź wersję skanera i bazy, hash reguły, identyfikator pliku oraz false positives.

### Proponowane kroki

1. Skanuj kopię z ograniczeniami zasobów; nie wysyłaj prywatnych plików do usług reputacyjnych.
2. Po potwierdzeniu odizoluj i odtwórz zaufany artefakt; ustal wektor wejścia i zakres sekretów.

### Potwierdzenie wyniku

1. Przeprowadź ponowny skan i obserwację odtworzenia złośliwych zmian.

### Odzyskiwanie i cofanie

1. Kwarantanna nie jest backupem; nie przywracaj malware w celu cofnięcia zmian.

### Warunki STOP

1. Brak zgody na wskazany zasób, konflikt dowodów lub zmiana poza tenantem: STOP.
2. Timeout po zapisie: ustal rzeczywisty stan; nie ponawiaj operacji w ciemno.

Narzędzia: yara-x, clamav, wazuh. Źródła: S20, S21, S18.

## HOST-TRUST — Utrata zaufania do systemu lub konta root

Obszar: **host**. Ważność sygnału: **critical**. Rodzaj celu: host.

Wyniki narzędzi z przejętego hosta mogą być sfałszowane; lokalne clean nie potwierdza bezpieczeństwa.

Wymagane fakty: `host.trust_lost`.
Wymagane wspólne odniesienie korelacji: nie.

### Przed wyborem rozwiązania

1. Porównaj z telemetrią spoza hosta i zaufanym środowiskiem; określ zakres narażonych sekretów.

### Proponowane kroki

1. Odizoluj zatwierdzony zakres i zabezpiecz dowody.
2. Odtwórz host z zaufanego obrazu, wymień narażone sekrety i odtwórz sprawdzone dane, zamiast kasować pojedynczy proces.

### Potwierdzenie wyniku

1. Zweryfikuj konfigurację i aplikacje w nowym środowisku oraz brak ponownej kompromitacji.

### Odzyskiwanie i cofanie

1. Nie uruchamiaj starego przejętego hosta jako zwykłego rollbacku; zachowaj go odizolowanego do analizy.

### Warunki STOP

1. Brak zgody na wskazany zasób, konflikt dowodów lub zmiana poza tenantem: STOP.
2. Timeout po zapisie: ustal rzeczywisty stan; nie ponawiaj operacji w ciemno.

Narzędzia: wazuh, osquery, falco, clamav. Źródła: S16, S17, S18, S19, S21.

## WAF-BLOCK — Zablokowana próba w WAF

Obszar: **host**. Ważność sygnału: **medium**. Rodzaj celu: website.

Zablokowana próba nie potwierdza skutecznego ataku; może też być false positive.

Wymagane fakty: `security.waf_blocked`.
Wymagane wspólne odniesienie korelacji: nie.

### Przed wyborem rozwiązania

1. Powiąż rule ID, request ID, odpowiedź HTTP i zdarzenia aplikacji z tym samym żądaniem.

### Proponowane kroki

1. Nie wyłączaj WAF globalnie; sprawdź poprawność reguły i legalny scenariusz.

### Potwierdzenie wyniku

1. Powtórz bezpieczny legalny scenariusz bez payloadów eksploatacyjnych.

### Odzyskiwanie i cofanie

1. Ewentualny wyjątek ma ograniczony zakres i czas; po diagnozie przywróć właściwą ochronę.

### Warunki STOP

1. Brak zgody na wskazany zasób, konflikt dowodów lub zmiana poza tenantem: STOP.
2. Timeout po zapisie: ustal rzeczywisty stan; nie ponawiaj operacji w ciemno.

Narzędzia: wp-toolkit, wazuh. Źródła: S30, S18.
