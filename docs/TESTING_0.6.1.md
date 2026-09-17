# fixplesk 0.6.1 — wyniki weryfikacji

Data: 17 września 2026. Środowisko: Linux, Python 3.13.5.

## Rzeczywiście wykonane testy

**799 zaliczonych, 12 pominiętych, 0 nieudanych, 0 błędów kolekcji.**
52 nowe przypadki w `tests/test_zai.py`, 5 w `tests/test_llm_providers.py`
(kolejność providerów i jawny fallback), 1 test udokumentowanych przykładów
`examples/zai/`. Zachowano wszystkie testy 0.6.0.

Pokrycie instrukcji pakietu Python: **88%** (5377 z 6130 instrukcji).
Nowy `zai.py`: 55 z 57 instrukcji (96%); `deepseek.py` pozostaje 59/59 (100%).
Nie jest to pokrycie wszystkich gałęzi ani gwarancja bezpieczeństwa.

Surowe wyniki: `test-results/` (twin-suite.xml, twin-coverage.json,
security-docker.txt), `docs/validation-v0.6.0/` (poprzednie wydanie).
Testy zai używają `httpx.MockTransport` z rzeczywistym budowaniem requestu:
endpoint wg `zai_plan`, nagłówki, limity bajtów, sanityzacją błędów i walidacją
porady przez silnik.

## CI (GitHub Actions) — wszystkie przepływy zielone na commicie wydania 05b5aca

- `tests`: macierz Python 3.11/3.12/3.13 (pytest+cov, build_release, ruff) + `php -l`.
- `offline decision and docroot twin`: kontener `network_mode: none`, read-only,
  `cap_drop: ALL` — 187 testów offline.
- `isolated-digital-twin`: pełny pakiet w kontenerze przeciw HTTP bliźniakowi
  (799 testów), prawdziwy WordPress w Dockerze, oraz job `twin-demo`
  (`scripts/demo_twin.sh`, ścieżka offline+preview bez kluczy).

## Przepływy Docker wykonane lokalnie (2026-09-16/17)

- `scripts/test_offline_docker.sh` — 187 passed, exit 0.
- `scripts/test_twin_docker.sh` — pełny pakiet w kontenerze, exit 0; raporty
  wyodrębnione z nazwanego wolumenu (`compose cp`).
- `scripts/test_guard_docker.sh` — 111 passed, 7 skipped, exit 0.
- `scripts/test_security_docker.sh` — 102 passed, exit 0.
- `scripts/demo_twin.sh` — z kluczami live: kolejność providerów
  deepseek→zai, jawny hop na alternatywę, pełna porada; bez kluczy: offline+preview.

## Benchmark doradczy (2026-09-16/17, klucze live, wyniki w docs/analysis/llm-benchmark.md v1.3.0)

- deepseek-v4-pro direct: **9/10 (90%)** poprawnych porad, 47,5 s śr.
- zai-glm-5.3 (plan coding): 6/10 (60%), 157 s śr.
- deepseek-v4.1-flash direct: 3/10 (30%), 22 s śr.
- zai-glm-5.3-flash (plan coding): 3/10 (30%), 259 s śr.
- Diagnostyka endpointów Z.ai: standard `/api/paas/v4` → 1113/429 bez kredytów
  API; coding `/api/coding/paas/v4` → 200 z pełnym usage (to on działa w backendzie).

## Artefakt publikowany

`pip install fixplesk` w czystym venv: `--version` → 0.6.1, `fixplesk demo`
offline OK, backend `zai` z domyślnymi `ZAI_API_KEY`/`coding`.
PyPI: `pypi.org/pypi/fixplesk/json` → 200 (wheel + sdist 0.6.1).

## Niewykonane tutaj

- Porównanie przez OpenRouter (routing ZDR): brak aktywnego `OPENROUTER_API_KEY`;
  silniki benchmarku są gotowe.
- Badge kosztów `costs`: wymaga aktywnego klucza OpenRouter.
- Żywe wywołanie doradcze na planie standard Z.ai (brak kredytów API na koncie).
