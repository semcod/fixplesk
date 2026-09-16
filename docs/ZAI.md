# Z.ai direct (backend `zai`)

- **Identyfikator:** `zai-backend`
- **Wersja dokumentu:** 1.0.0 (2026-09-16)
- **Rewizja źródła:** fixplesk 0.6.0; powierzchnia API (lista modeli, uwierzytelnianie, błędy rozliczeniowe) sprawdzona żywo na `https://api.z.ai` w dniu 2026-09-16

## Fakty

- Adapter `src/fixplesk/zai.py`: jeden POST na stały endpoint `https://api.z.ai/api/paas/v4/chat/completions`, bez SDK, bez narzędzi, bez routingowych pól, `response_format=json_object`, `stream=false`, limit bajtów odpowiedzi.
- Modele potwierdzone żywym `GET /api/paas/v4/models` (2026-09-16): `glm-5.3`, `glm-5.3-flash`, `glm-5.2`, `glm-5.1`, `glm-5`, `glm-5-turbo`. Domyślne profile: `fast=glm-5.3-flash`, `accurate=glm-5.3`.
- Klucz tylko ze środowiska: `ZAI_API_KEY`. Walidator konfiguracji odrzuca klucze innych dostawców dla tego backendu (i odwrotnie).
- Zgoda wymagana jawnie: `require_zdr=false` oraz `accept_provider_data_policy=true` przy `privacy_mode="strict"` i `include_log_samples=false`. Z.ai nie daje ZDR; fixplesk nie poświadcza retencji dostawcy.
- Silnik fixplesk nie robi cichego fallbacku między providerami ani po błędzie HTTP (przerwana próba może być płatna). Skrypty (`scripts/llm_providers.py`) mogą jawnie wybrać kolejność providerów (`LLM_PROVIDER_ORDER`) i alternatywny model tego samego dostawcy, logując każdy hop.
- Sanityzacja: błędy HTTP raportowane wyłącznie jako status+etykieta (ciało odpowiedzi i klucze nigdy nie trafiają do logów); `reasoning_content` i nieznane metadane są porzucane; identyfikator zwróconego modelu tylko diagnostycznie, z walidacją formatu.

## Użycie

```bash
export ZAI_API_KEY=...          # tylko środowisko; patrz .env.example
fixplesk --config examples/zai/config.toml llm-info
fixplesk --config examples/zai/config.toml llm-preview --snapshot snapshot.json
```

Konfiguracja sekcji: `examples/zai/llm-section.toml`. Benchmark: `scripts/benchmark_llm.py`
(silniki `zai-glm-5.3-direct`, `zai-glm-5.3-flash-direct`); wyniki i metodologia:
`docs/analysis/llm-benchmark.md`.

## Granice

- Ścieżka sukcesu chat/completions zweryfikowana testami z MockTransport; żywe wywołanie
  doradcze wymaga środków na koncie Z.ai (konto testowe zwracało `HTTP 429`, kod `1113`
  „Insufficient balance", 2026-09-16).
- Brak wymuszenia retencji dostawcy; wysyłka wyłącznie zminimalizowanego payloadu strict.
- Brak `reasoning_effort` (parametr DeepSeek); parametr `thinking` odwzorowuje konfigurację.
