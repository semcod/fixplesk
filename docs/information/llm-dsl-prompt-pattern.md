# Wzorzec reguły DSL w instrukcji systemowej: mechanizm i odkrycie

- **Identyfikator:** `llm-dsl-prompt-pattern`
- **Wersja dokumentu:** 1.0.0 (2026-09-16)
- **Rewizja źródła:** fixplesk 0.6.0, `9062f1f` (przykład w instrukcji wprowadzony w `c6a363e`; stan sprzed odkrycia: `e7b4bba`)
- **Powiązane:** `docs/analysis/llm-benchmark.md` (pomiary), `docs/DSL.md` (kontrakt reguł), `src/fixplesk/llm.py` (instrukcja), `src/fixplesk/dsl.py` (walidacja), `tests/test_llm_providers.py`, `tests/test_dsl.py`

## O co chodzi

fixplesk wymaga, aby doradca LLM zwrócił odpowiedź zgodną ze ścisłym kontraktem
(`Advice` + reguły DSL + kontrakt cytowań). Reguły są propozycjami do późniejszego
przeglądu operatora — nigdy nie są wykonywane automatycznie — ale mimo to muszą być
strukturalnie poprawne, bo trafiają do `load_rules` i rejestru narzędzi. Główne pułapki
kontraktu, o które potykają się modele:

1. **Krok reguły** musi zawierać **dokładnie jedno** z pól `call_tool`, `verify`, `suggest`
   (`src/fixplesk/models.py`, `Step`). Modele piszą kroki narracyjne albo kilka pól naraz.
2. **Warunek DSL** ma ścieżkę jako **klucz** obiektu, nie pole obok operatora:
   poprawnie `{"wordpress.multisite": {"eq": false}}`, niepoprawnie
   `{"path": "wordpress.multisite", "eq": false}` (`src/fixplesk/dsl.py`,
   `validate_condition` — klucz inny niż `all`/`any`/`not` jest traktowany jako ścieżka
   i sprawdzany względem `ROOTS`; klucz `"path"` odpada już na etapie prefiksu).
3. **Suggestion** wymaga pola `text` (max 8000 znaków); `summary` jest odrzucane jako
   `extra_forbidden`.
4. **Cytowania**: źródła wymienione w `advice.sources`, `docs_refs` i `suggest.docs`
   muszą istnieć w payloadzie — wymyślone identyfikatory kończą się `RuleError`.

## Jak to działa

Instrukcja systemowa w `src/fixplesk/llm.py` (pole `instruction` budowane w `analyze`)
zawiera od `c6a363e` jawny, minimalny przykład poprawnej odpowiedzi — jedną regułę
z jednym warunkiem i jednym krokiem:

```json
{"summary":"Potrzebne dalsze dowody.",
 "rules":{"rules":[
   {"id":"demo-hint",
    "when":{"all":[{"wordpress.multisite":{"eq":false}}]},
    "then":{"steps":[{"suggest":{"text":"Sprawdź pulę FPM.","docs":[]}}]}}]}}
```

Przykład demonstruje w jednym obiekcie wszystkie trzy najczęstsze pułapki: kształt
warunku (ścieżka jako klucz), kształt kroku (`suggest` z `text`), oraz pustą listę
cytowań. Dodatkowo zdanie „Każdy krok reguły musi mieć DOKŁADNIE JEDNO z call_tool,
verify, suggest" zakotwicza regułę słownie. Przykład jest częścią stałej instrukcji
(koszt ~70 tokenów na żądanie) i przechodzi walidację `load_rules` — zgodność
przykładu z kontraktem jest chroniona testami silnika, bo niezgodny przykład
aktywnie szkodzi (patrz niżej).

Dlaczego to działa: modele odtwarzają strukturę najbliższego wzorca z kontekstu.
Bez wzorca generują „rozsądny z ich punktu widzenia" kształt OpaqueAI/JSON
(`path`+`eq` obok siebie, dowolne pola sugestii) — treściwie poprawny,
strukturalnie poza kontraktem.

## Jak odkryto (przebieg w benchmarku)

Odkrycie jest skutkiem ubocznym trzech rund pomiarów `scripts/benchmark_llm.py`
(pełne liczby: `docs/analysis/llm-benchmark.md` v1.3.0):

1. **Runda 1 — przykład pusty** (`rules:[]`, stan pierwotny): deepseek-v4-pro 9/15 (60%),
   deepseek-v4.1-flash 1/15 (7%), z.ai GLM-5.3 i GLM-5.3-flash 0/15. Diagnostyka
   surowych odpowiedzi (`Advice.model_validate_json` na treści przechwyconej z adaptera)
   pokazała masowy `ValidationError: Krok wymaga dokładnie jednego z: call_tool, verify,
   suggest` — modele pisały reguły narracyjne.
2. **Runda 2 — przykład o błędnym kształcie** (niecommitowana iteracja robocza): dodano
   przykład z `{"path":"wordpress.multisite","eq":false}`. Wynik: **0/40 u wszystkich
   silników** — modele skopiowały wzorzec, a `validate_condition` odrzucił klucz `"path"`
   (`RuleError: Niedozwolona ścieżka DSL: path`). To był moment odkrycia: zły przykład
   jest gorszy niż brak przykładu, bo stanowi magnes na błędy.
3. **Runda 3 — przykład zgodny z DSL** (ścieżka jako klucz, `suggest.text`; commit
   `c6a363e`): deepseek-v4-pro **9/10 (90%)**, zai-glm-5.3 **6/10 (60%)**,
   deepseek-v4.1-flash i zai-glm-5.3-flash po **3/10 (30%)**. Poprawność potwierdził
   także żywy smoke pojedynczych żądań (pełne `usage` z `reasoning_tokens`).

Metoda diagnozy (powtarzalna): etykieta błędu z silnika (`ValidationError`/`RuleError`
w agregacie benchmarku) → odtworzenie jednego żądania przez surowy adapter
(`deepseek.complete`/`zai.complete`) na przechwyconych komunikatach →
`Advice.model_validate_json` + `load_rules` ręcznie na treści → odczyt dokładnych pól
błędu pydantic/reguł DSL. Bez tego kroku etykiety klas wyjątków nie mówią, *który*
element kontraktu padł.

## Fakty

- Skuteczność walidacji odpowiedzi rośnie po dodaniu zgodnego z kontraktem przykładu:
  v4-pro 60→90%, GLM-5.3 0→60%, flashe 7/0→30% (te same scenariusze i schemat).
- Przykład niezgodny z kontraktem obniża skuteczność do 0% u wszystkich testowanych
  modeli — modele kopiują wzorzec z kontekstu wierniej niż przepisy.
- Koszt przykładu to ~70 tokenów systemowych na żądanie przy payloadzie ~8 tys. tokenów.

## Hipotezy (niepotwierdzone pomiarem)

- Dłuższy przykład (2–3 reguły, różne operatory, `verify` i `call_tool`) mógłby podnieść
  skuteczność flashy powyżej 30%; nie badano, bo rośnie ryzyko kopiowania treści przykładu.
- Flashe tracą część przebiegów na `finish_reason=length` (limit 16 384 tokenów przy
  długim reasoningu), co jest niezależne od jakości wzorca.

## Rekomendacje

- Każda zmiana schematu `Advice`/DSL musi iść w parze z aktualizacją przykładu
  w instrukcji i testem potwierdzającym, że przykład przechodzi `load_rules`.
- Przy diagnozie porażek LLM zawsze odtwarzać pojedynczą odpowiedź surowym adapterem
  i czytać pełne błędy walidacji, zamiast wnioskować z klas wyjątków.
- Nie poluzowywać schematu pod modele — wzorzec w promptcie jest tańszy i mierzalny.

## Reprodukcja

```bash
python -m pip install -e .
python scripts/benchmark_llm.py --selftest                     # harness bez sieci
DEEPSEEK_API_KEY=... ZAI_API_KEY=... python scripts/benchmark_llm.py \
  --engines deepseek-v4-pro-direct,zai-glm-5.3-direct --repeats 2
grep -A 8 '^| engine' test-results/llm-benchmark.md            # tabela zbiorcza
```

Dowody: `test-results/llm-benchmark.{json,md}` (runda 3), sekcja „Wpływ instrukcji"
w `docs/analysis/llm-benchmark.md` v1.3.0 (rundy 1–3), historia commits `e7b4bba`→`c6a363e`.
