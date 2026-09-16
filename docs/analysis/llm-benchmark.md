# Benchmark doradczy LLM: DeepSeek V4.1 Flash vs z.ai GLM-5.3

- **Identyfikator:** `llm-benchmark`
- **Wersja dokumentu:** 1.2.0 (2026-09-16)
- **Rewizja źródła:** fixplesk 0.6.0 (po imporcie do Git; `git log --oneline` w dniu weryfikacji)
- **Stan:** pomiar na żywo DeepSeek wykonany (2 silniki × 5 scenariuszy × 3 powtórzenia); z.ai pominięte (brak klucza OpenRouter)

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

### Samotest (2026-09-16)

`--selftest`, 5 silników × 5 scenariuszy × 2 powtórzenia: 50/50 przebiegów przeszło walidację
`Advice`; harness poprawny; brak sieci i kosztu.

### Pomiar na żywo: DeepSeek direct (2026-09-16, po zasileniu konta)

`--engines deepseek-v4.1-flash-direct,deepseek-v4-pro-direct --repeats 3`
(2 silniki × 5 scenariuszy × 3 powtórzenia = 30 żądań doradczych, thinking=high):

| Silnik | ok | skuteczność | latencja śr./maks [s] | prompt tok (ok) | completion tok (ok) | koszt szac. USD (ok) |
|---|---|---|---|---|---|---|
| deepseek-v4.1-flash (direct) | 1/15 | 7% | 9,4 / 9,4 | 7 901 | 1 567 | 0,002 |
| deepseek-v4-pro (direct) | 9/15 | 60% | 40,1 / 58,2 | 73 091 | 23 414 | 0,192 (~0,021/porada) |

Przyczyny porażek (etykiety z silnika, treść zweryfikowana diagnostycznie):

- `ValidationError` 14× (flash) i 4× (v4-pro): kroki proponowanych reguł DSL nie zawierają
  dokładnie jednego z `call_tool`/`verify`/`suggest` — model pisze kroki narracyjne zamiast
  kontraktowych. Przykład: `rules.rules.0.then.steps.0: Krok wymaga dokładnie jednego z:
  call_tool, verify, suggest`. Częstsze w scenariuszach bliźniaka (bogatszy kontekst →
  więcej propozycji reguł → więcej miejsc na naruszenie schematu).
- `RuleError` 2× (v4-pro): odpowiedź narusza kontrakt cytowań źródeł („LLM wymyślił
  identyfikatory źródeł") lub limit długości.

Koszt: direct DeepSeek nie zwraca pola `cost` (reported $ = None); szacunek według cennika
OpenRouter dla `deepseek/deepseek-v4.1-flash` i `deepseek/deepseek-v4-pro` — traktować
wyłącznie jako rząd wielkości. Nieudane próby również zużywają tokeny i nie są ujęte
w kolumnach „ok". Surowe przebiegi: `test-results/llm-benchmark.{json,md}`.

### Wnioski (fakty + hipotezy)

- Fakt: na identycznym, ścisłym kontrakcie `Advice`+DSL **deepseek-v4-pro jest użyteczny
  (60% skutecznych porad, pełne uzasadnienia), a deepseek-v4.1-flash w tym trybie
  (thinking=high) praktycznie nie (7%)** — flash generuje obszerne, treściwe odpowiedzi,
  które systematycznie łamią schemat kroków reguł.
- Fakt: latencja v4-pro (40 s śr.) jest 4× wyższa niż flash; koszt porady v4-pro ~$0,02.
- Hipoteza: flash mógłby osiągnąć wyższą skuteczność przy promptach z jednoznacznym
  przykładem kroku reguły lub przy `thinking=disabled`/`reasoning_effort=low`; nie badano.
- Porównanie z z.ai GLM-5.3 nadal otwarte — wymaga realnego `OPENROUTER_API_KEY`.

## Rekomendacje

- Do doradczych analiz fixplesk wybierać `deepseek-v4-pro` (profile `accurate`); profil
  `fast` z `deepseek-flash` traktować jako eksperymentalny do czasu poprawy zgodności DSL.
- Rozważyć wzmocnienie instrukcji systemowej o kontraktowy przykład kroku reguły
  (mierzalny wpływ na ValidationError), zamiast poluzowania schematu.
- Dla porównania z.ai dodać realny `OPENROUTER_API_KEY` i uruchomić pełną macierz
  (`--repeats 3`); po pomiarze uzupełnić tabelę i podnieść wersję dokumentu.
- Utrzymywać scenariusze bliźniaka jako jedyną podstawę porównań jakościowych; nie dodawać
  danych produkcyjnych do benchmarku.
