# DeepSeek direct — fixplesk 0.6.0

Stan dokumentacji: **16 września 2026**. To rozszerzenie 0.5.0, nie nowy executor
napraw ani pełny router dowolnych dostawców. Nie wykonano rzeczywistego wywołania
DeepSeek, nie odczytywano prawdziwych kluczy i nie przeprowadzono płatnej inference.

## Udokumentowane modele i zmiana nazewnictwa

Oficjalny changelog z 10 września 2026 opisuje DeepSeek V4.1 Flash pod ID
`deepseek-flash`. Poprzednie `deepseek-v4-flash` jest zgodnościowym aliasem do
V4.1 Flash, nie pinem starego modelu. `deepseek-v4-pro` pozostaje dostępne
według komunikatu dotyczącego okresu po 14 września 2026; tabela modeli opisuje
wersję V4-Pro-0813. Dostawca może zmienić model za aliasem bez aktualizacji paczki.
Nie potwierdzamy kryptograficznie użytych wag.

Adapter akceptuje `deepseek-flash`, `deepseek-v4-pro` i, z ostrzeżeniem,
`deepseek-v4-flash`. Nie zgaduje `deepseek-v4`, `deepseek-v4.1-flash`, prefiksów
LiteLLM ani wycofywanych `deepseek-chat` / `deepseek-reasoner`.

Źródła: [1], [2].

## Konfiguracja

Podstawą jest własne zatwierdzone inventory. Zastąp sekcję `[llm]` i jej profile
tekstem z `examples/deepseek/llm-section.toml`; nie dopisuj drugiej sekcji o tej
samej nazwie. Pełny `examples/deepseek/config.toml` zawiera wyłącznie demo.
Nie ma potrzeby instalowania SDK DeepSeek/OpenAI ani dodatku LiteLLM.

```toml
[llm]
backend = "deepseek"
api_key_env = "DEEPSEEK_API_KEY"
profile = "fast"
privacy_mode = "strict"
include_log_samples = false

# To NIE jest wyłączenie minimalizacji danych.
# Adapter nie poświadcza ani nie wymusza retencji dostawcy.
# Używaj dopiero po ocenie jego polityki oraz uprawnień do wysyłki.
require_zdr = false
accept_provider_data_policy = true

thinking = "enabled"
reasoning_effort = "high"
max_output_tokens = 16384
max_input_chars = 40000
max_response_bytes = 1048576
# Timeout operacji transportowych HTTP; nie gwarancja całkowitego czasu joba.
timeout = 180
max_attempts = 1

[llm.profiles]
fast = ["deepseek-flash"]
accurate = ["deepseek-v4-pro"]
```

Backend pozostaje na stałe przy `https://api.deepseek.com/chat/completions` [3].
Brak dowolnego `base_url`/`extra_body`: klucz nie może być wysłany do endpointu
wskazanego przez model. Nie przekazujemy metadanych `provider` specyficznych dla
OpenRouter. Transport używa TLS, nie podąża za redirectami i nie przejmuje proxy
z otoczenia. Klucz idzie wyłącznie jako nagłówek Authorization do usługodawcy.

W powłoce Bash można wczytać klucz bez umieszczania jego wartości w historii:

```bash
read -r -s -p 'DeepSeek API key: ' DEEPSEEK_API_KEY; printf '\n'
export DEEPSEEK_API_KEY
# Po pracy: unset DEEPSEEK_API_KEY
```

Nie uruchamiaj z `set -x`, nie umieszczaj sekretu w TOML, argv ani raporcie.
Zmienna środowiskowa nie jest sejfem: chronić należy proces i konto operatora.

## Prywatność i uprawnienia

Istniejący OpenRouter/LiteLLM nadal wymaga `require_zdr=true`. Nie zmieniają się
ustawienia działających konfiguracji. DeepSeek direct wymaga jednocześnie:
`require_zdr=false`, `accept_provider_data_policy=true`, `privacy_mode='strict'`,
`include_log_samples=false`. Nie ma trybu wyłączającego minimalizację.
Jest to jawna akceptacja granicy technicznej adaptera, nie poświadczenie warunków
usługodawcy. Przed wysyłką administrator musi ocenić bieżące warunki konta/danych.
Gdy wymagana jest gwarancja ZDR, **nie korzystaj z tego adaptera direct**;
zachowaj ścieżkę spełniającą wymagania organizacji albo analizę offline.

Każda analiza wymaga dodatkowo `--allow-remote`. Payload przechodzi tę samą
minimalizację, pseudonimizację per request i kontrolę końcową co wcześniejsze
backendy. Z Direct nie wysyłamy surowych logów, treści poczty, haseł, danych
użytkowników WP ani całego snapshotu. Rzadkie kombinacje faktów technicznych
mogą być rozpoznawalne; to nie gwarancja nieodwracalnej anonimizacji.

Nie dzielimy profili między operatorów. Natywne DeepSeek nie przełączy się
awaryjnie na OpenRouter. Pole `api_key_env` wskazujące wprost standardowy klucz
innego operatora jest odrzucane; przy niestandardowej nazwie operator odpowiada
za prawidłową wartość sekretu.

## Podgląd i wywołanie

```bash
chmod 600 config.toml
fixplesk --config config.toml llm-info
fixplesk --config config.toml llm-preview \
  --snapshot snapshot.json --output payload-llm.json

# Tylko ta komenda z --llm i --allow-remote wykonuje analizę zdalną.
# Zużywa limit/tokeny operatora; może być płatna.
fixplesk --config config.toml diagnose \
  --snapshot snapshot.json --llm --allow-remote \
  --format json --output report.json
```

`llm-info`, `llm-preview` i `doctor` nie testują dostępności modelu online.
`llm-preview` pokazuje minimalny payload danych i politykę; nie jest pełnym
zrzutem requestu. Stały system prompt zawiera także schemat Advice, przykładowy
JSON i katalog nazw/schematów narzędzi, nie wykonuje function calling.
Przy danych ze snapshotu sprawdzana jest jego zgodność z zakresem inventory.

## Parametry V4/V4.1

`thinking='enabled'` wysyła `thinking: {type: enabled}` i `reasoning_effort` z
jedną z wartości `low`, `high`, `max`. Przy `disabled` pole effort nie jest
wysyłane. Nie wysyłamy parametrów temperature/penalties bez gwarantowanej
semantyki. Używamy `response_format: {type: json_object}` i żądania bez streamingu.
Dokumentacja JSON Output ostrzega również o możliwości pustego wyniku [4], [5].

Paczka ogranicza wyjście DeepSeek do maksymalnie 65536 tokenów (domyślnie 16384),
choć API może mieć większy limit. To budżet, nie pełne wykorzystanie okna modelu.
Limit odpowiedzi HTTP: domyślnie 1 MiB, maksymalnie 4 MiB. Limit tekstu finalnej
porady pozostaje 128000 bajtów. `timeout` (maks. 600 s) to timeout operacji HTTP,
nie gwarantowany globalny deadline przy wolno napływających danych.

Pole `reasoning_content` jest odrzucane przed zwróceniem wyniku z adaptera; nie
jest logowane, wyświetlane ani wysyłane jako kolejne wiadomości. Może pojawić się
w pamięci podczas odbioru JSON; nie gwarantujemy zerowania pamięci Python.
Zachowujemy tylko finalną zwalidowaną poradę i ograniczone liczniki tokenów.
`returned_model`, jeśli pasuje do ograniczonego formatu, jest jedynie metadaną.
Cena nie jest zaszyta: `cost_usd=null` oznacza nieznany koszt, nie bezpłatność.

## Błędy, fallback, granice naprawy

HTTP 3xx, 4xx, 5xx, timeout, niepoprawna struktura transportu lub brak klucza
kończą próbę bez automatycznego ponowienia. Nie zapisujemy body błędu. Szczegóły
HTTP są sprowadzone do statusu i kontrolowanej kategorii; CLI zachowuje lokalną
diagnozę, oznacza LLM jako `unavailable` i zwraca kod 3.

Puste/ucięte odpowiedzi, refusals, function calls, nieznane pola porady,
nieprawidłowy DSL i wymyślone referencje są odrzucane. Wyłącznie po wpisaniu
kolejnego modelu *tego samego operatora w tej samej liście profilu* oraz
zwiększeniu `max_attempts` dozwolony jest fallback po niepoprawnej treści porady.
Wykorzystuje identyczny już zminimalizowany kontekst. Profile `fast` i `accurate`
są alternatywami wybieranymi przez `profile`, nie automatycznym łańcuchem.

LLM nie wykonuje poleceń, nie dopisuje aktywnych reguł i nie zmienia uprawnień.
Przegląd/akceptacja/Executor/rollback pozostają takie jak w 0.5.0. Nie dodano
function calling, Responses API, obrazów ani automatycznego wyboru nowego modelu.
Z.ai direct, Ollama i pozostali operatorzy nie zostali dodani w tym wydaniu.

## Źródła pierwotne

[1] https://api-docs.deepseek.com/updates/ — wpisy 2026-09-10 i 2026-08-13.
[2] https://api-docs.deepseek.com/quick_start/pricing/ — nazwy i mapowanie modeli; odczyt 2026-09-16.
[3] https://api-docs.deepseek.com/ — adres i wzorzec Chat Completions; odczyt 2026-09-16.
[4] https://api-docs.deepseek.com/guides/thinking_mode/ — przełącznik i poziomy; odczyt 2026-09-16.
[5] https://api-docs.deepseek.com/guides/json_mode/ — JSON Output i pusty wynik; odczyt 2026-09-16.

To manifest źródeł dokumentacji, nie dowód użycia rzeczywistego API w testach.
