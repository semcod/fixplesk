# Przykład odświeżania danych, nie automatycznych napraw

Te jednostki nie są instalowane ani włączane przez paczkę. Wymagają przeglądu zgodności z systemd hosta, utworzenia osobnego użytkownika `fixplesk-feed` i poprawnego venv w `/opt/fixplesk-venv`. Nie przetestowano uruchomienia timera w tym środowisku.

Serwis aktualizuje tylko publiczne KEV i EPSS. Nie naprawia witryn, nie aktualizuje Pleska/Linux/WP, nie pyta o konta i nie wywołuje LLM. Dane pozostają prywatne dla konta pobierającego; ich udostępnienie procesowi analizy wymaga własnej, jawnej polityki, nie chmod 777. W razie błędu zachowany jest poprzedni cache. Administrator musi monitorować status serwisu i wiek danych — timer nie oznacza, że każdy transfer się powiódł.

Dla Wordfence użyj osobnego, chronionego mechanizmu sekretów zgodnego z systemd danego hosta. Nie umieszczaj API key w ExecStart, repozytorium ani logach. Nie dodano domyślnego płatnego pobierania. Sprawdź TLS, DNS, limity i warunki źródeł. Przykłady nie stanowią produkcyjnej konfiguracji dla każdego systemu.
