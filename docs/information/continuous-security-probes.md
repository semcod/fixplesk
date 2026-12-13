# Ciągłe probe'y bezpieczeństwa i ticketowanie

- **Identyfikator:** `continuous-security-probes`
- **Wersja dokumentu:** 1.1.0 (2026-12-13)
- **Rewizja źródła:** fixplesk 0.8.0
- **Powiązane:** `src/fixplesk/websecurity/sensor.py`, `src/fixplesk/websecurity/uribus_runtime.py`, `semcod/pentests`, `planfile`, `wellmanifest/logs`, `wellmanifest/report`

> Historia: `1.0.0` — lokalny sensor z hash-chainem oraz eksport strumienia `uribus.jsonl`; `1.1.0` — żywe handlery runtime `proc://fixplesk/security/*` w `UriBus` oraz reaktywne triggery (`TEMPLATE`/`TRIGGER`).

## Przepływ

```text
timer/webhook -> fixplesk security-sensor
  -> pentests (pasywny HTTP/HTTPS)
  -> events.jsonl (hash chain)
  -> tickets.json (Planfile candidates)
  -> planfile ticket create [--dry-run|--no-sync]
  -> verification probe
```

`security-sensor` uruchamia ten sam rejestr domen co `site-security`, a następnie
zamienia findings na:

- `probe/v1` eventy z `event_id`, `fingerprint`, `evidence_digest`,
  `prev_sha256` i `event_sha256`;
- kandydatów ticketów Planfile z `dedupe_key`, priorytetem i `repo_path`.

Eventy są append-only i pozwalają odtworzyć łańcuch: **probe → finding → ticket
→ wykonanie → weryfikacja**. To lokalny adapter; pełny kontrakt
`wellmanifest/logs` może być podłączony później bez zmiany danych wejściowych.

## Użycie

```bash
fixplesk security-sensor \
  --registry .subactor/recovery/domains/projects.json \
  --all-hosts --allow-network --uribus \
  --out-dir .subactor/recovery/sensor/$(date -u +%Y%m%dT%H%M%SZ)
```

`uribus.jsonl` można od razu czytać przez URI Bus:

```bash
uribus query "select kind, status, count(*) as n from records group by kind, status" \
  --path .subactor/recovery/sensor/.../uribus.jsonl --format table
```

Rekordy mają schemat `uritime.uribus.record/v1`: `sensor` = obserwacja,
`intent` = kandydat ticketu/naprawy. To ten sam kontrakt, którego używa
`uribus query` i TUI.


```bash
fixplesk security-sensor \
  --registry .subactor/recovery/domains/projects.json \
  --all-hosts --allow-network \
  --out-dir .subactor/recovery/sensor/$(date -u +%Y%m%dT%H%M%SZ) \
  --tickets dry-run --min-priority high --format json
```

- `--tickets none` — tylko eventy i kandydaci,
- `--tickets dry-run` — `planfile ticket create --dry-run --no-sync`,
- `--uribus` — dodatkowo zapisuje `uribus.jsonl` (SENSOR observations + PLAN intents).
- `--tickets apply` — realny zapis ticketów w repo wskazanym przez `repo_path`.
  `--no-sync` jest przekazywane, ale planfile może mimo to wykonać sync z
  skonfigurowaną integracją; przed `apply` sprawdź konfigurację `.planfile`.
  Do bezwzględnie lokalnego podglądu używaj `--tickets dry-run`.
- `--min-priority high` domyślnie tworzy ticketty tylko dla FAIL/critical;
  warningi pozostają kandydatami do batchowego przeglądu.

## Priorytety

| Stan | Priorytet | Działanie |
|---|---|---|
| FAIL | `critical` | ticket od razu, alert, SLA |
| header/CSP WARN | `normal` | ticket w batchu |
| form/X-Powered-By WARN | `low` | backlog hardeningu |

Dedupe: `fixplesk-security:<sha256(host, control, check)>`; kolejne wystąpienia
tego samego problemu nie tworzą nowego ticketu.

## Systemd

Przykład w `integrations/systemd/fixplesk-security-sensor.{service,timer}` jest
**tylko wzorem**. Wymaga dedykowanego użytkownika, venv, prywatnego rejestru i
ścieżki wyjściowej. Domyślnie pokazuje `--tickets dry-run`; automatyczne
zapisywanie ticketów wymaga świadomej zmiany `ExecStart` na `--tickets apply`.

## Żywy runtime `UriBus` (`proc://fixplesk/security/*`) i triggery

Moduł `src/fixplesk/websecurity/uribus_runtime.py` rejestruje żywe operacje na
`uribus.UriBus` (tryb `local-only`, `sensitivity="internal"`, jawne role bez `"*"`):

| URI | Role domyślne | Zabezpieczenia |
|---|---|---|
| `proc://fixplesk/security/status` | `reader`, `assistant`, `ops`, `security` | read-only, bez sieci |
| `proc://fixplesk/security/probe` | `ops`, `security`, `assistant` | wymaga `allow_network=true` lub offline `report_path`; oddzielny `out_dir` od `state_dir`; publikuje `SENSOR` + ewaluuje triggery |
| `proc://fixplesk/security/remediate` | `ops`, `security` | domyślnie `dry_run`; `apply=true` wymaga dodatkowo `SecurityBusConfig(allow_apply=True)` |
| `proc://fixplesk/security/trigger` | — | reaktywny `TRIGGER`, który przy statusach `critical`/`failed` materializuje `PLAN` z `TEMPLATE` remediacji |

Zasady bezpieczeństwa:
- Katalog stanu `UrtLogStore` (`--state-dir` / `--uribus-state`) musi być **różny** od `--out-dir` sensora, aby jego `events.jsonl` nie kolidował z paczką `write_sensor_bundle`.
- Dla dużych raportów przekazuj `report_path` / `tickets_path` zamiast osadzania całego payloadu w argumentach `UriBus.call` (limit `max_args_bytes = 65536`).
- Powtarzanie wywołań zabezpiecza `--idempotency-key`.

Przykłady CLI:

```bash
# Status operacji i rejestru
fixplesk security-uribus status --format json

# Idempotentne uzbrojenie TEMPLATE + TRIGGER
fixplesk security-uribus arm-trigger --on-statuses critical,failed --min-priority high

# Żywy probe na zapisanym raporcie (offline) przez UriBus.call + odpalenie triggerów
fixplesk security-uribus probe \
  --report .subactor/recovery/sensor/.../audit-report.json \
  --out-dir .subactor/recovery/sensor/run-1 \
  --state-dir .subactor/recovery/uribus/fixplesk-security \
  --arm-trigger --idempotency-key probe-run-1 --format json

# Pełny przebieg sensora przez żywy UriBus.call (PROBE -> SENSOR/TRIGGER -> dry-run REMEDIATE)
fixplesk security-sensor \
  --registry .subactor/recovery/domains/projects.json \
  --all-hosts --allow-network --uribus-call --arm-trigger \
  --uribus-state .subactor/recovery/uribus/fixplesk-security \
  --tickets dry-run --format json

# Zapytanie SQL po dzienniku UrtLogStore
uribus query "select kind, status, count(*) as n from records group by kind, status" \
  --path .subactor/recovery/uribus/fixplesk-security/events.jsonl --format table
```

Osadzenie w Pythonie:

```python
from fixplesk.websecurity import (
    URI_SECURITY_PROBE,
    arm_security_trigger,
    open_security_bus,
)

with open_security_bus(".subactor/recovery/uribus/fixplesk-security", arm_trigger=True) as bus:
    receipt = bus.call(
        URI_SECURITY_PROBE,
        {"report_path": ".subactor/recovery/sensor/latest/audit-report.json", "out_dir": ".subactor/recovery/sensor/latest-bus"},
        actor="ops-runner",
        roles=("ops",),
        idempotency_key="daily-probe-1",
    )
```

## Granice

- Sensor jest pasywny; nie loguje się i nie zmienia stron.
- `planfile` ticket nie jest zgodą na wykonanie naprawy.
- Auto-remediacje wysokiego ryzyka wymagają `uriguard`/`poa` i człowieka.
- Surowe raporty i eventy pozostają w prywatnym `.subactor/recovery/`.
- Brak FAIL nie jest certyfikatem bezpieczeństwa.
