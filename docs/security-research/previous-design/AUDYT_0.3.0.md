# Ograniczony przegląd źródła fixplesk 0.3.0

Data: 15 września 2026. Przegląd statyczny wybranych plików, **nie pełny audyt bezpieczeństwa** i nie ponowienie wcześniejszego zestawu testów.

Badany plik: `fixplesk-0.3.0.zip`.
SHA-256: `51754f2bfc56d4e3180022f4da5468a570e8e7f1f4a7184648c6d4bb28a53cea`.
Ścieżki w tabeli są względne wobec korzenia rozpakowanego projektu. Numery linii dotyczą dokładnie tej kopii.

| ID / priorytet | Zaobserwowane zachowanie | Lokalizacja | Znaczenie i proponowana zmiana |
|---|---|---|---|
| A01 / P0 | `_merge` nadpisuje inną wartość i opisuje następny provider jako nowszy odczyt, bez porównania czasu. | `src/fixplesk/collector.py:115–129` | Kolejność źródeł nie jest dowodem aktualności. Zachować obie wartości, czas i kontekst; jawny CONFLICT blokujący zależny zapis. |
| A02 / P0 | PleskCLI odczytuje `domain --info target.domain`; parser zachowuje tekst i normalizuje kilka kluczy. | `src/fixplesk/providers/plesk.py:142–169` | Ta ścieżka nie rozwiązuje uniwersalnie typów site/subdomain/alias. Dołożyć pozytywny resolver obiektów; nie traktować błędu jako klasyfikacji. |
| A03 / P1 | Sonda HTTP to pojedynczy HEAD i zapis statusu/nagłówka server. | `src/fixplesk/collector.py:51–57` | Brakuje reprodukcji scenariusza GET/JS i kontraktu treści. HEAD nie powinien zamykać zgłoszenia innego typu. |
| A04 / P1 | Journald: skonfigurowane jednostki, ostatnie dwie godziny, wybór wyłącznie MESSAGE zawierającego domenę. | `src/fixplesk/collector.py:58–76` | Kod jawnie ostrzega o pominięciach; mimo to gubi użyteczne PID/pool/socket i strukturalne metadane. Potrzebne checkpointy i graf powiązań. |
| A05 / P0 | WP-CLI jest uruchamiany przez ustalone `config.commands.wp`; funkcja nie wiąże w argv osobnego binarnego PHP z handlerem witryny. | `src/fixplesk/providers/wordpress.py:18–46` | Interpreter może być właściwy dzięki konfiguracji operatora, ale ta funkcja tego nie dowodzi. Manifest powinien wykazać PHP CLI/ini i osobno FPM. |
| A06 / P1 | Obie ścieżki WP domyślnie dodają `--skip-plugins` i `--skip-themes`. | `src/fixplesk/providers/wordpress.py:25–46` | Użyteczne do ograniczania bootstrapu, ale inny kontekst niż zwykłe HTTP. WP-CLI dokumentuje, że mu-plugins nadal są ładowane. Kontekst zapisać przy każdym dowodzie. |
| A07 / P0 | Operator wersji DSL używa `packaging.Version`/`SpecifierSet`. | `src/fixplesk/dsl.py:123–133` | Nie przypisywać temu pełnej semantyki RPM/Debian/Plesk/pluginów. Dodać scheme-specific comparator, zachować UNKNOWN. |
| A08 / P1 | Tożsamość WP Toolkit wymaga, aby wszystkie rozpoznane nazwy odpowiadały jednej domenie. | `src/fixplesk/providers/plesk.py:196–219` | Konserwatywna odmowa jest bezpieczniejsza od zgadywania, ale może odrzucić legalny alias/topologię. Rozszerzać przez graf zweryfikowanych relacji, nie rozluźnienie porównania. |
| A09 / zachować | Brak skonfigurowanej usługi PHP-FPM powoduje odmowę; kod nie zgaduje jej z wersji PHP. | `src/fixplesk/tools.py:173–175` | Dobry wzorzec. Rozwinąć odkrywanie rzeczywistego powiązania i współdzielonego zakresu zamiast dodawać domyślny restart. |
| A10 / zachować i rozszerzyć | Docroot posiada osobny parser przechwyconej pomocy i kontrolę jej świeżości. | `src/fixplesk/docroot.py:54–65, 172–183` | To zalążek capabilities, nie brak wszystkich zabezpieczeń wersji. Uogólnić model i dodać kontrakty semantyczne; token opcji nie dowodzi poprawności operacji. |
| A11 / zachować | LocalRunner wymaga bezwzględnej ścieżki, używa argv/shell=False, limitów i ograniczonego środowiska. | `src/fixplesk/transport.py:47–100` | Ponownie użyć transportu; nie dodawać nieograniczonego shell z LLM. Osobno ocenić bootstrap PHP i konfigurację WP-CLI. |

## Co ten przegląd rozstrzyga, a czego nie

To są obserwacje konkretnych ścieżek kodu. Nie stwierdzają, że pozostałe moduły nie mają zabezpieczeń, ani że paczka wykonała niebezpieczną operację na serwerze. Przykładowo collector jawnie ostrzega o częściowych danych, a osobny moduł docroot ma już pewne bramki capabilities. Złożony resolver i sesje live należy dobudować, nie zastępować istniejących kontroli domysłami.

Nie modyfikowano badanej paczki, nie uruchamiano jej wcześniejszych testów i nie zweryfikowano działania live. Poprzednie wyniki testowe z rozmowy nie są wynikami niniejszego przeglądu. Planowany zakres nowych integracji opisuje `RAPORT.md`.
