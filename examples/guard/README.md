# Wyłącznie dane syntetyczne

Te pliki wygenerował `scripts/demo_guard.py`. Żaden identyfikator CVE ani wycieku nie opisuje rzeczywistego incydentu. Nie są to aktualne bazy wiedzy producentów ani wynik diagnozy użytkownika. Daty, inode i katalogi pochodzą z lokalnego testu; plan nie powinien i nie zadziała jako gotowa naprawa innego systemu. Nie odświeżaj dat rzeczywistych dowodów bez nowego pomiaru.

`files-*.json`: odczyt i różnice plików. `vulnerability-fixture-result.json`: wynik zakresu wersji i wzbogacenia syntetycznych rekordów. `breach-fixture-results.json`: dwie osobne kontrole bez dowodu powiązania hasła i adresu. `reviewable-session/`: realnie wygenerowany i uruchomiony skrypt read-only oraz brak wymaganej kompensacji dla odczytu. `permission-*`: rzeczywisty lokalny chmod, przy atrapach kontroli usług; `failure-scenarios.json`: cofnięcie lub nierozliczony wynik.

Regeneracja: `python scripts/demo_guard.py --output-dir /tmp/fixplesk-new-demo`. Demo nie nadpisuje istniejącego katalogu. Nie kopiuje ani nie uruchamia danych z prawdziwego serwera.
