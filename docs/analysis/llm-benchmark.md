# Benchmark doradczy LLM: DeepSeek V4.1 Flash vs z.ai GLM-5.3

- **Identyfikator:** `llm-benchmark`
- **Wersja dokumentu:** 1.0.0 (2026-09-16)
- **Rewizja źródła:** fixplesk 0.6.0 (po imporcie do Git; `git log --oneline` w dniu weryfikacji)
- **Stan:** metodologia + samotest zweryfikowany; wyniki na żywo wymagają kluczy API (sekcja „Wyniki" poniżej)

## Fakty

- Implementacja: `scripts/benchmark_llm.py` (harness), `scripts/demo_llm_twin.py` + `docker/compose.demo.yml` + `scripts/demo_twin.sh` (demo jedną komendą).
- Silniki porównywane na identycznym, zminimalizowanym payloadzie (kontrakt prywatności fixplesk, `strict`):

| Etykieta | Backend | Model | Klucz (środowisko) |
|---|---|---|---|
| deepseek-v4.1-flash-direct | deepseek (bezpośrednio) | `deepseek-flash` (V4.1 Flash) | `DEEPSEEK_API_KEY` |
| deepseek-v4-pro-direct | deepseek (bezpośrednio) | `deepseek-v4-pro` | `DEEPSEEK_API_KEY` |
| zai-glm-5.3-openrouter | openrouter (ZDR) | `openrouter/z-ai/glm-5.3` | `OPENROUTER_API_KEY` |
| zai-glm-5.3-flash-openrouter | openrouter (ZDR) | `openrouter/z-ai/glm-5.3-flash` | `OPENROUTER_API_KEY` |
| deepseek-v4.1-flash-openrouter | openrouter (ZDR) | `openrouter/deepseek/deepseek-v4.1-flash` | `OPENROUTER_API_KEY` |

- Scenariusze (offline, deterministyczna diagnoza przed każdym przebiegiem):
  `example-deepseek`, `example-offline` (załączone snapshoty) oraz `twin-healthy`,
  `twin-multisite`, `twin-http_failure` (stan syntetycznego bliźniaka z wstrzykniętą usterką).
- Mierzone pola: skuteczność (walidacja schematu `Advice` + reguły cytowań), latencja,
  `usage` (prompt/completion/reasoning tokens), koszt zgłoszony przez API, koszt szacowany
  z cennika OpenRouter (odczyt na żywo z `https://openrouter.ai/api/v1/models`; ceny
  bezpośredniego DeepSeek są szacunkiem według odpowiednika z OpenRouter).
- Bezpieczeństwo: klucze wyłącznie ze środowiska; brak zapisu odpowiedzi poza agregatami;
  DeepSeek direct wymaga świadomej zgody `require_zdr=false` +
  `accept_provider_data_policy=true` (docs/DEEPSEEK.md); OpenRouter wymusza routing ZDR.

## Hipotezy (do potwierdzenia pomiarem)

- `zai-glm-5.3-flash` będzie najtańszy i najszybszy, ale może generować mniej precyzyjne hipotezy.
- `deepseek-v4.1-flash` (direct) z thinking `high` da najpełniejsze uzasadnienia przy umiarkowanym koszcie.
- GLM-5.3 (pełny) będzie najbardziej dokładnym wariantem z.ai przy koszcie porównywalnym z deepseek-v4-pro.

## Uruchomienie

```bash
python -m pip install -e .                     # raz
python scripts/benchmark_llm.py --selftest     # bez sieci i kluczy (weryfikacja harnessu)
DEEPSEEK_API_KEY=sk-... OPENROUTER_API_KEY=sk-or-... \
  python scripts/benchmark_llm.py --repeats 3  # właściwy pomiar
```

Wyniki: `test-results/llm-benchmark.json` (surowe przebiegi) i
`test-results/llm-benchmark.md` (tabela). Silniki bez klucza są pomijane jawnie (`SKIPPED`).

## Wyniki

- Samotest (2026-09-16, `--selftest`, 5 silników × 5 scenariuszy × 2 powtórzenia):
  50/50 przebiegów zakończonych walidacją `Advice`; harness poprawny; brak sieci.
- Pomiary na żywo: **nie wykonano** — w środowisku wykonawczym brak `DEEPSEEK_API_KEY`
  i `OPENROUTER_API_KEY`. Tabela zostanie uzupełniona po pierwszym pomiarze; dostęp
  do rejestru pypi:fixplesk pozostaje niedostępny (pakiet nieopublikowany).

## Rekomendacje

- Uruchomić właściwy pomiar z oboma kluczami (`--repeats 3`) i uzupełnić sekcję „Wyniki".
- Nie traktować szacunków kosztu bezpośredniego DeepSeek (cennik OpenRouter) jako faktów rozliczeniowych.
- Utrzymywać scenariusze bliźniaka jako jedyną podstawę porównań jakościowych; nie dodawać
  danych produkcyjnych do benchmarku.
