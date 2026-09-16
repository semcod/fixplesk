# Ochrona danych na granicy LLM

## Kontrakt

`privacy.py` jest wspólną granicą dla OpenRouter, SDK LiteLLM/OpenRouter oraz DeepSeek direct (0.6.0).
Wysyłka wymaga `--allow-remote`. Nie istnieje `privacy_mode=off`; pydantic odrzuca
nieznany tryb. OpenRouter/LiteLLM odrzucają `require_zdr=false`. DeepSeek direct
wymaga jawnego wyjątku retencji i nadal wymusza strict — szczegóły w `DEEPSEEK.md`. Normalizacja, reguły, `explain` i wykonanie
nie potrzebują LLM. Niepowodzenie analizy pozostawia lokalny raport, zwraca kod3,
a nie uruchamia proponowanej zmiany.

1. Zbuduj listę znanych identyfikatorów z danych wejściowych.
2. W trybie strict wybierz wyłącznie ustalone pola i walidowane wartości.
3. Nadaj HMAC-SHA256 pseudonimy z losowym kluczem dla jednego zapytania.
4. Sprawdź wynik pod kątem pozostałych znanych identyfikatorów i wzorców sekretów.
5. Dopiero po przejściu kontroli utwórz żądanie dostawcy.

Klucz HMAC i mapowanie nie są zapisywane w audycie ani przesyłane do modelu.
Ten sam obiekt zachowuje pseudonim w obrębie requestu i jego fallbacków; kolejne
wywołanie ma nowy klucz. Nie stosujemy publicznego, deterministycznego hasha domeny.
Raport prywatności zawiera tylko tryb, kategorie, liczniki i ograniczenia.

## Domyślny `strict`

Dozwolone są wybrane wersje PHP/WP/wtyczek, flagi bool, kontrolowane wartości
handlera/WAF, limity pamięci, znane rozszerzenia, znane sygnatury zdarzeń,
ograniczone liczniki/kody HTTP, referencje do wbudowanego katalogu i pseudonimy.
Dane użytkowników, dowolne pola, tytuły i opisy, logi oraz treści KB są pomijane.
`include_log_samples=true` **nie** otwiera logów w strict. To ogranicza szczegółowość
LLM, ale lokalna diagnoza nadal korzysta z pełnego dozwolonego snapshotu.

Prawdziwy snapshot, lokalny plan i raport operatora nie stają się automatycznie
anonimowe. Zawierają adresy potrzebne do diagnozy/wykonania; muszą pozostać prywatne.
Eksport URI-twin też nie jest payloadem LLM i może zawierać domenę/docroot.
Ochrona dotyczy skonstruowanego kontekstu wysyłanego tą integracją, nie całego dysku.

## Jawny `redacted`

Tryb zachowuje więcej opisów i opcjonalnych próbek logów, stosując redakcję:
URL (cały, z userinfo/query), email, domeny, IPv4/IPv6, ścieżki Unix/Windows,
telefony, PEM/JWT, znane przypisania sekretów i długie tokeny. Dane są normalizowane
Unicode i częściowo dekodowane procentowo. Rozpoznawane dane strukturalne osób
są pseudonimizowane. Nieznane nazwisko w swobodnym zdaniu, nietypowe kodowanie,
zawartość handlowa lub dowolny nowy format sekretu mogą nie zostać wykryte.

Nie jest to pełny NER/DLP ani matematyczna gwarancja anonimowości. Dla logów klienta
pozostań przy strict. Granica fail-closed też może odmówić poprawnemu payloadowi
przy kolizji z zaufanym słowem; odmowa nie powoduje wysyłki surowych danych.

## Dostawcy, klucze i fallback

DeepSeek direct nie wysyła poniższych parametrów routingu, nie poświadcza ZDR
i wymaga osobnej zgody na politykę dostawcy. Dozwolone są tylko znane modele
i stały endpoint. Nie ma międzyoperatorskiego fallbacku. Szczegóły: `DEEPSEEK.md`.


Każdy request OpenRouter ma:

```json
{"provider":{"data_collection":"deny","zdr":true,"require_parameters":true}}
```

Dla LiteLLM te parametry są w `extra_body`. Ustawienia są wymaganiami routingu
wobec dostawcy, nie dowodem implementacji jego retencji. Zgodnie z dokumentacją
OpenRouter ZDR dotyczy endpointów inference, nie wszystkich zewnętrznych narzędzi;
fixplesk nie włącza web-search/plugins dostawcy. Sprawdź także ustawienia konta
(np. dobrowolne logowanie promptów), umowy, callbacki i konfigurację SDK na hoście.

Metadane transportu, np. adres IP wyjścia sieciowego i powiązanie z kontem rozliczeniowym, nie są anonimizowane przez filtr treści.

Klucz OpenRouter musi zostać przekazany usługodawcy jako uwierzytelnienie, ale nie
jest w treści wiadomości. Nie przesyłamy kluczy Plesk/WP ani środowiska procesów
jako kontekstu. Surowe wyjątki dostawcy nie trafiają do fallbacku i raportu; zachowujemy
typ błędu, nie zawartość błędnego żądania. Wszystkie próby otrzymują ten sam
już zminimalizowany payload. Modele/ceny zależą od konta i nie są zaszyte.

## Weryfikacja

`tests/test_privacy_boundary.py` obejmuje nieznane pola, osoby w strukturach,
HMAC per-request, PII i sekrety w tekście, granice strict/redacted, odmowę wysyłki,
obydwa backendy oraz fallback. HTTP i SDK są atrapami: nie wysłano prawdziwych
danych ani płatnego żądania. `llm-preview` pokazuje wynik granicy bez wysyłania;
nie jest pełnym system promptem i nie pobiera dokumentów KB.

Źródła zewnętrzne: OpenRouter ZDR i provider selection, odczyt 2026-09-15:
https://openrouter.ai/docs/guides/features/zdr
https://openrouter.ai/docs/guides/routing/provider-selection
