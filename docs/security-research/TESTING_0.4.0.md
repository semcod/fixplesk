# Weryfikacja fixplesk 0.4.0

**540 testów zaliczonych, 6 pominiętych, 0 nieudanych.** W tym **102 nowe** przypadki
w `tests/secops`. Pokrycie instrukcji całego pakietu: **88.28%**;
modułu secops: **95.22%**.
Nie jest to pokrycie gałęzi ani procent spełnienia wymagań. Python 3.13.5, Linux.

## Uruchomione sprawdzenia

Test każdej z 23 procedur na danych spełniających warunki i na nieświeżych danych;
konflikty, błędy odczytu, oddzielne tenant/host, korelacja, przyszłe daty, brak daty
feedu, niezweryfikowane identity, dokładna wersja oceny, KEV/EPSS, wybór procedury
bez uprawnień wykonania, minimalny eksport, CLI i schematy. Importery Grype/Trivy
przetestowano na **syntetycznych** danych, nie przez uruchomienie tych skanerów.

Sprawdzono agregaty Postfix, brak adresów w wyniku, duplikaty i konflikty migawki,
limit wejścia, odmowę FIFO i symlinku. Podczas testu offline zablokowano sieć,
procesy, Collector live oraz inicjalizację Executora. Regresja obejmuje wcześniejszy
lokalny HTTP twin, nie prawdziwego Pleska. Kod CLI 0 oznacza wykonaną analizę,
a nie brak problemów na serwerze.

## Pominięte sprawdzenia i ograniczenia

Pięć testów wymaga prawdziwego WordPressa w Dockerze, jeden solvera Z3. Docker był
niedostępny; nowy `compose.security.yml` **nie został uruchomiony**. Konfiguracja
wyłącza sieć w runtime, ma read-only filesystem, użytkownika bez roota i odrzucone
capabilities. Build wymaga obrazu i zależności z sieci albo przygotowanego mirroru.

Nie uruchomiono Grype, Trivy, Wazuh, osquery, Falco, YARA-X, ClamAV ani Wordfence.
Nie wywołano API z kluczem, nie skopiowano komercyjnych baz, nie połączono się z
SQL, nie wysłano poczty i nie wykonano operacji na produkcyjnym Plesku/SSH/WP.
Nie testowano pełnego restore ani nowej automatycznej naprawy bezpieczeństwa.
Import JSON nie potwierdza zgodności ze wszystkimi wersjami skanera ani pochodzenia
oryginalnego raportu. Same dokumenty procedur nie są wykonawczymi integracjami.

## Odtworzenie

```bash
python -m pytest -q --cov=fixplesk --cov-report=term
python -m pytest tests/secops -q
bash scripts/test_security_docker.sh
```

Trzecie polecenie jest instrukcją dla własnego środowiska, nie zaliczonym testem.

Zależności użyte do lokalnych testów:

```json
{
  "pydantic": "2.13.4",
  "httpx": "0.28.1",
  "PyYAML": "6.0.3",
  "pytest": "9.0.2",
  "pytest-cov": "7.0.0",
  "networkx": "3.6.1",
  "scikit-learn": "1.8.0",
  "setuptools": "82.0.1"
}
```

Surowe wyniki w pełnym ZIP: `test-results/pytest-0.4.0.txt`,
`test-results/junit-0.4.0.xml`, `test-results/coverage-0.4.0.json`.
Dodatkowy zapis instalacji wheel poza źródłami: `test-results/wheel-smoke-0.4.0.txt`.
Ta instalacja używa już dostępnych zależności i nie jest testem świeżej instalacji offline.
