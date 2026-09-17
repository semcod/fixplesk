# Benchmark doradczy LLM: DeepSeek V4.1 Flash vs z.ai GLM-5.3

- **Identyfikator:** `llm-benchmark`
- **Wersja dokumentu:** 1.3.0 (2026-09-16)
- **Rewizja źródła:** fixplesk 0.6.0 (po imporcie do Git; `git log --oneline` w dniu weryfikacji)
- **Stan:** finalny pomiar obu providerów direct (DeepSeek + Z.ai/GLM Coding Plan), 4 silniki × 5 scenariuszy × 2 powtórzenia

## Fakty

- Implementacja: `scripts/benchmark_llm.py` (harness), `scripts/demo_llm_twin.py` + `docker/compose.demo.yml` + `scripts/demo_twin.sh` (demo jedną komendą).
- Silniki porównywane na identycznym, zminimalizowanym payloadzie (kontrakt prywatności fixplesk, `strict`):

| Etykieta | Backend | Model | Klucz (środowisko) |
|---|---|---|---|
| deepseek-v4.1-flash-direct | deepseek (bezpośrednio) | `deepseek-flash` (V4.1 Flash) | `DEEPSEEK_API_KEY` |
| deepseek-v4-pro-direct | deepseek (bezpośrednio) | `deepseek-v4-pro` | `DEEPSEEK_API_KEY` |
| zai-glm-5.3-direct | zai (bezpośrednio, plan coding) | `glm-5.3` | `ZAI_API_KEY` |
| zai-glm-5.3-flash-direct | zai (bezpośrednio, plan coding) | `glm-5.3-flash` | `ZAI_API_KEY` |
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
DEEPSEEK_API_KEY=sk-... ZAI_API_KEY=... \
  python scripts/benchmark_llm.py --engines deepseek-v4-pro-direct,zai-glm-5.3-direct \
  --repeats 2                                  # właściwy pomiar (wybrane silniki)
```

Podczas pomiaru harness wypisuje na bieżąco po jednym wierszu startu i wyniku na każdy
przebieg (znacznik czasu, silnik, scenariusz, numer przebiegu; potem status, latencję,
tokeny i liczbę reguł) — długie żądania (GLM do ~5 minut) są więc zawsze widoczne
w konsoli, także przy przekierowaniu do pliku. Z.ai używa planu `LLM_ZAI_PLAN`
(domyślnie `coding`; endpoint standardowy rozlicza się osobnymi kredytami API).
Wyniki: `test-results/llm-benchmark.json` (surowe przebiegi) i
`test-results/llm-benchmark.md` (tabela). Silniki bez klucza są pomijane jawnie (`SKIPPED`).

## Wyniki

### Samotest (2026-09-16)

`--selftest`, 5 silników × 5 scenariuszy × 2 powtórzenia: 50/50 przebiegów przeszło walidację
`Advice`; harness poprawny; brak sieci i kosztu.

### Finalny pomiar: DeepSeek direct + Z.ai direct / GLM Coding Plan (2026-09-16, wieczór)

Silniki: 4 × 5 scenariuszy × 2 powtórzenia = 40 żądań doradczych; instrukcja systemowa
z poprawnym przykładowym krokiem reguły DSL (patrz „Wpływ instrukcji" niżej);
`zai_plan="coding"` (endpoint `https://api.z.ai/api/coding/paas/v4`), timeout zai 480 s:

| Silnik | ok | skuteczność | latencja śr./maks [s] | prompt tok (ok) | completion tok (ok) | koszt szac. USD (ok) |
|---|---|---|---|---|---|---|
| **deepseek-v4-pro (direct)** | **9/10** | **90%** | **47,5 / 64,1** | 73 765 | 43 287 | 0,257 (~0,029/porada) |
| zai-glm-5.3 (coding) | 6/10 | 60% | 157,1 / 199,4 | 47 082 | 44 634 | 0,262 (~0,044/porada) |
| deepseek-v4.1-flash (direct) | 3/10 | 30% | 21,8 / 23,8 | 24 676 | 13 077 | 0,012 |
| zai-glm-5.3-flash (coding) | 3/10 | 30% | 258,9 / 305,9 | 23 699 | 30 443 | 0,011 |

Wnioski (fakty):

- **deepseek-v4-pro wygrywa zgodnością z kontraktem** (90%) przy umiarkowanej latencji.
- **zai-glm-5.3** jest drugi (60%), ale ~3,3× wolniejszy od v4-pro i ~1,7× droższy na poradę;
  GLM pisze obszerne uzasadnienia (44,6k tokenów completion przy 10 poradowaniach).
- Warianty flash są najtańsze (~$0,004/porada), ale tylko w ~30% produkują w pełni
  kontraktowe odpowiedzi; zai-flash bywa wolniejszy od pełnego glm-5.3 (długi reasoning
  na planie coding, do ~306 s na odpowiedź).
- Porażki flash/GLM to głównie `ValidationError` (kroki reguł bez dokładnie jednego z
  `call_tool`/`verify`/`suggest`) oraz `RuleError` (`finish_reason=length` przy limicie
  16 384 tokenów z długim reasoningiem).

Wpływ instrukcji (fakt, mierzalny): przykład reguły w instrukcji systemowej decyduje
o wynikach. Puste `rules:[]` (runda 1): v4-pro 60%, flash 7%, GLM 0%. Przykład o błędnym
kształcie („path" jako pole, runda 2): wszystkie silniki 0% (modele kopiują zły wzorzec).
Przykład zgodny z DSL (`{"wordpress.multisite":{"eq":false}}` + `suggest.text`, runda 3 —
tabela wyżej): v4-pro 90%, glm-5.3 60%, flashe 30%. Wzorzec w promptcie to element
infrastruktury pomiaru, nie detal. Mechanizm i pełny przebieg odkrycia opisuje
`docs/information/llm-dsl-prompt-pattern.md`.

Koszt: direct DeepSeek i plan coding Z.ai nie zwracają pola `cost` (reported $ = None);
szacunki wg cennika OpenRouter dla odpowiedników modelowych — rząd wielkości, nie fakt
rozliczeniowy (plan coding rozlicza się abonamentem). Nieudane próby też zużywają tokeny.

### Pomiar pośredni: DeepSeek direct (2026-09-16, przed korektą przykładu)

`--repeats 3`: deepseek-v4-pro 9/15 (60%), deepseek-v4.1-flash 1/15 (7%), błędy
`ValidationError` kroków reguł — patrz sekcja „Wpływ instrukcji".

### Diagnostyka endpointów Z.ai (2026-09-16)

- `https://api.z.ai/api/paas/v4` (standard): uwierzytelnienie OK, ale bez kredytów API
  każde żądanie zwraca `HTTP 429`, kod `1113` „Insufficient balance or no resource package".
- `https://api.z.ai/api/coding/paas/v4` (GLM Coding Plan): `HTTP 200`, pełne `usage`
  z `reasoning_tokens` — to przez ten endpoint działa backend `zai` (`zai_plan="coding"`).
- `https://api.z.ai/api/anthropic/v1/messages` (kompatybilny z Anthropic): również działa;
  niewykorzystany przez fixplesk.

## Rekomendacje

- Profil `accurate`: **deepseek-v4-pro** (90% zgodności, ~29 s na porade w pomyślnych
  przebiegach średnio 47 s). Alternatywa jakościowa przy abonamencie coding: `zai-glm-5.3`.
- Profil `fast`: traktować oba flashe jako eksperymentalne (30% zgodności); do tanich
  zapytań poglądowych, nie do automatycznych porad.
- Utrzymywać wzorzec kroku reguły w instrukcji systemowej zsynchronizowany ze schematem
  DSL (`suggest.text`, ścieżka jako klucz) — regression-test tego przykładu jest częścią
  testów silnika. Benchmark raportuje postęp per przebieg (znaczniki czasu, tokeny, status),
  więc długie pomiary są od początku czytelne w konsoli.
- Porównanie przez OpenRouter (routing ZDR) zostawiono na później — wymaga realnego
  `OPENROUTER_API_KEY`.
- Utrzymywać scenariusze bliźniaka jako jedyną podstawę porównań jakościowych; nie dodawać
  danych produkcyjnych do benchmarku.
