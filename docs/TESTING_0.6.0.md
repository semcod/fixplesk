# fixplesk 0.6.0 — wyniki weryfikacji

Data: 16 września 2026. Środowisko: Linux, Python 3.13.5.

## Rzeczywiście wykonane testy

**750 zaliczonych, 6 pominiętych, 0 nieudanych, 0 błędów kolekcji.**
Wykonano pełny zestaw w jednym przebiegu po zmianach. 92 nowych przypadków
znajduje się w `tests/test_deepseek.py`; zachowano pozostałe testy 0.5.0.
Dwa testy numeru wersji zaktualizowano tak, aby sprawdzały zgodność z metadanymi
projektu i rzeczywistym `__version__`, zamiast na stałe oczekiwać 0.5.0.

Pokrycie instrukcji pakietu Python: **87.84%**
(5324 z 6061 instrukcji).
Nowy `deepseek.py`: 59 z 59 instrukcji (100%). Nie jest to pokrycie wszystkich
gałęzi, gwarancja bezpieczeństwa ani potwierdzenie działania na prawdziwym API.

Surowe wyniki: `validation-v0.6.0/pytest.log`, `junit.xml`, `coverage.json`, `summary.json`.
Przebieg używa `httpx.MockTransport` dla DeepSeek; nie zastępuje go tylko atrapą
metody LLMEngine. Sprawdzono rzeczywiste budowanie requestu, ograniczanie odczytu
HTTP, obsługę kodów odpowiedzi, JSON i walidację porady przez silnik.

## Zakres nowych testów

- Profile/nazwy modeli, jawne zgody prywatności, strict, izolacja kluczy i odmowa
  dowolnego endpointu, extra_body, nieznanych opcji oraz mutacji zagnieżdżonego profilu.
- Thinking enabled/disabled, trzy poziomy effort, JSON mode i limity rozmiaru.
- Rzeczywista kontrola usuwania danych klienta przed atrapą transportu HTTP.
- Odrzucanie surowych treści błędów; 3xx, 400/401/402/403/404/422/429 i 5xx;
  brak ponowień po timeout i brak fallbacku do innego operatora.
- Puste, ucięte, niepoprawne i odmówione odpowiedzi, narzędzia, nieznane pola,
  wymyślone źródła. Zachowanie diagnozy lokalnej i kod 3 na ścieżce CLI.
- Odcięcie reasoning_content, filtrowanie metadanych użycia i identyfikatora modelu.
- `llm-info`, `llm-preview`, pełny przykład TOML oraz parametry bezpieczeństwa klienta HTTP.
- Regresja istniejących OpenRouter i LiteLLM poprzez atrapę SDK; LiteLLM nie był
  zainstalowany ani potrzebny do działania nowego backendu direct.

## Pominięcia i ostrzeżenia

Pięć pominiętych testów wymaga WordPressa w Dockerze, jeden — opcjonalnego Z3.
Docker nie jest dostępny w tym środowisku. Dwa ostrzeżenia `DeprecationWarning`
dotyczą odziedziczonych testów SIGKILL: wywołują `fork()` w procesie testowym,
w którym są wątki. Nie usuwano ani nie ukrywano tych ostrzeżeń.

Nie wykonywano płatnej inference, logowania na konto DeepSeek, prób kluczy,
pobrania listy modeli z konta, operacji na rzeczywistym Plesku/WordPressie/SSH
ani rozszerzonych napraw serwera. Dostępność i możliwości API ustalono z oficjalnej
dokumentacji; modele mogą zależeć od konta i zmian po stronie usługodawcy.

## Odtworzenie

```bash
python -m pytest -q --cov=fixplesk \
  --cov-report=json:docs/validation-v0.6.0/coverage.json \
  --junitxml=docs/validation-v0.6.0/junit.xml
```

Wymagane są wcześniej zainstalowane zależności testowe. Testy nie wymagają klucza
DeepSeek ani dodatku LiteLLM. Produkcyjne zastosowanie nadal wymaga testu
kontrolowanego przez uprawnionego operatora i oceny warunków przetwarzania danych.

## Dystrybucja

Zbudowano wheel i sdist lokalnym backendem setuptools, bez pobierania pakietów.
Wheel zainstalowano przez `pip --no-index --no-deps` do osobnego venv. Początkowo
venv nie widział zależności z nadrzędnego venv środowiska; udostępniono więc
istniejące site-packages przez kontrolowany plik `.pth`, bez pobierania zależności.
Spoza katalogu źródłowego sprawdzono import z site-packages, `--version`,
`llm-info`, `llm-preview` i `rules validate`. Nie jest to test instalacji wszystkich
zależności od zera. Szczegóły: `validation-v0.6.0/wheel-smoke.json`, `wheel-install.txt`.

Pierwsza próba podglądu ze wspólnego katalogu `/mnt/data` została prawidłowo
odrzucona przez istniejącą kontrolę zapisywalnych katalogów nadrzędnych.
Udany test wykonano z prywatnego katalogu pod sticky `/tmp`, bez osłabiania kontroli.
