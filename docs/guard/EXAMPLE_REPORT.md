# Przykładowy raport fixplesk 0.5.0

**Wszystkie dane są syntetyczne. To nie jest diagnoza witryny użytkownika ani aktualny katalog podatności.**

Demo wykonało lokalny skan, zamknięty skrypt odczytu SHA-256 i rzeczywistą zmianę praw pliku. Odpowiedzi HTTP/usług oraz bazy podatności i wycieków są atrapami.

## Skan plików

Zakres: `demo.test`, tylko sztuczny document_root. Pokrycie: **partial**. Plików/katalogów z sygnałami: **8**.

| Ścieżka | Sygnały |
|---|---|
| `wp-admin` | special_mode_bits |
| `wp-content` | special_mode_bits |
| `backup.sql` | public_root_sensitive_candidate |
| `index.php` | world_writable |
| `wp-load.php` | empty_critical_file |
| `wp-content/uploads` | special_mode_bits |
| `wp-content/uploads/inert.txt` | php_marker_in_upload, encoded_execution_pattern |
| `wp-content/uploads/link` | world_writable |

Sygnały obejmują celowo pusty plik, artefakt SQL pod docroot, prawa zapisu other i inertny komentarz przypominający zakodowane wykonanie. To ostatnie pokazuje również możliwość false-positive: nic nie jest wykonywane ani automatycznie usuwane.

Dowiązanie do nieistniejącej ścieżki zostało pominięte. Dlatego raport nie twierdzi, że zakres został w pełni przeczytany. Dostępność plików przez HTTP pozostaje niezweryfikowana.

## Jawny skrypt

Propozycja JSON oznaczona `origin=llm` została przygotowana syntetycznie, nie przez rzeczywiste zapytanie do modelu. Z niej powstał zamknięty skrypt `file.sha256`. Zatwierdzono konkretny SHA-256 i wykonano skrypt z zapieczętowanych bajtów. Wynik: **completed**. Kompensacja odczytu jest opisana jako niewymagana. Pliki są dostępne w osobnym archiwum sesji.

## Kontrolowana zmiana

Plan ograniczył prawa jednego pliku z `0666` do `0640`, po odczycie jego tożsamości i treści. To wartości testowe, nie polityka dla dowolnej instalacji. Sondy przed i po operacji były syntetycznie zgodne. Wynik: **succeeded_within_observed_scope** — nie oznacza testu całego serwera.

| Osobny scenariusz | Wynik |
|---|---|
| post-failure-with-consent | `rolled_back` |
| post-failure-no-consent | `needs_recovery` |
| unknown-after-change | `needs_recovery` |

Bez wcześniejszej zgody nie przywrócono starych, potencjalnie ujawniających dane praw. Po timeout nie ponowiono zmiany ani rollbacku w ciemno. Dziennik i blokada zakresu wymagają rozliczenia.

## Bazy i wycieki

Syntetyczny komponent `demo-plugin 1.2.3` pasuje do syntetycznego zakresu. `CVE-2099-9999999` jest wyłącznie technicznym identyfikatorem fixture, NIE prawdziwą podatnością. Nie należy importować go do produkcyjnego cache.

Osobne atrapowe kontrole pokazują adres znaleziony w zbiorze wycieków oraz podaną wartość hasła znalezioną w zbiorze hashy. Wynik **nie dowodzi**, że ta wartość była hasłem tego adresu ani że działa obecnie na koncie. Nie użyto prawdziwych danych konta.

## Interpretacja

Mocny fakt to lokalnie odczytana zmiana praw lub zgodność pełnej sumy. Sygnał nietypowej treści jest przesłanką do zbadania. Znana luka nie jest dowodem skutecznego włamania. Brak sygnałów nie dowodzi czystości. Akceptacja planu nie zastępuje jego walidacji i kopii zapasowej tam, gdzie jest potrzebna.
