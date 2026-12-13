# 0.8.2 — 2026-12-13

- Przywrócono opcjonalne extra `fixplesk[uribus]` z przypięciem do pakietu PyPI `uribus>=0.1.0` (zamiast bezpośredniego URL-a `git+https://`, który był blokowany przez PyPI).
- Zaktualizowano `_uribus_version()` w `src/fixplesk/websecurity/uribus_runtime.py` (preferencja metadanych dystrybucji `uribus`, z fallbackiem do `uritime-uribus`), komunikaty `CapabilityError` oraz runbook `errors/SEMCOD-FP-003.md`.

# 0.8.1 — 2026-12-13

## [Unreleased]

## [0.8.1] - 2026-12-13

### Docs
- Update README.md


- Dodano integrację Cotutorial i `uritime.contract-mandate/v1` (`fixplesk cotutorial recipes|probe|generate`) — odczytowa sonda DNS/TCP/HTTPS bez surowego SSH LLM oraz kompilacja wykonywalnych runbooków `cotutorial.tutorial/v1` + pomocników `lockerless ssh connect`.
- Dodano 4 deterministyczne receptury przypięte skrótem SHA-256 w `recipes.py` (`plesk-server-recovery`, `vhost-fs-permissions`, `nginx-ulimit-scale`, `vhost-nginx-reconfigure`) oraz rozszerzono `CommandAllowlist` o bezpieczne tokeny `plesk repair`, `httpdmng`, `nginx-config`, `apache2ctl` i `systemctl`.
- Dodano diagnostykę ratunkową po stronie hosta `fixplesk rescue` (`src/fixplesk/rescue/`) do inspekcji SSH, firewalla, usług Plesk i uprawnień systemu plików bez konfiguracji wstępnej.

# 0.8.0 — 2026-12-12

- Dodano `dns-audit`: deterministyczna, read-only analiza rozbieżności Plesk DNS ↔ moduł Cloudflare ↔ autorytatywne odpowiedzi DNS.
- Nowe kontrakty `DnsEvidence`, `DnsRecord`, `ModuleState`, `DnsFinding` i `DnsReport`; walidacja schematu, normalizacja hostów/adresów i brak mutacji.
- Wykrywane klasy problemów: rozjazd strefy Plesk z DNS, stale/orphan A, rotujący pojedynczy answer, niezgodność NS, CNAME przesłaniający A, wielokrotny/stary cel CNAME, brak mapy CFIdentifier, sukces eksportu bez dowodu DNS, ryzyko HTTP-01 i podejrzenie obiektu providera poza modułem.
- Dodano live collector oparty na `dig`, wymagający jawnego `--allow-network`, oraz offline `--evidence`; opcjonalne `--plesk-dns` i `--module-state` z JSON.
- Dodano fixture'y syntetyczne, testy analizatora/CLI/collectora i dokument `docs/information/dns-divergence-analyzer.md`.
- Dodano `site-security` i `domain-registry`: prywatny rejestr domen w `.subactor/recovery/domains/` oraz pasywny audyt stron przez opcjonalny projekt `semcod/pentests`; raporty pozostają w prywatnym `.subactor/recovery/`.
- Rejestr przyjmuje `--targets-json` i zachowuje trasy/strict-flags per host (`host_targets`), żeby subdomeny nie dziedziczyły tras apeksu.
- Dodano opcjonalne extras `websecurity` (`pentests`), `infra` (`fixop`), `quality` (`pyqual`) i `security`; `security-backends` pokazuje dostępność projektów.
- Dodano wąski shim zgodności dla `pentests` 0.1.4: pomija JSON-LD/src/module/template/importmap i nie uznaje HTML fallbacku `/.env` za wyciek.
- Dodano `security-sensor`: normalizacja raportów do hash-chain eventów, fingerprint/dedupe, kandydaci ticketów Planfile i opcjonalne `--tickets dry-run|apply`.
- Dodano dokument ciągłych probe'ów oraz przykład systemd (timer nie jest instalowany automatycznie).
- Dodano opcjonalny most `--uribus`: `uribus.jsonl` z rekordami `sensor` i `intent`, czytelny przez `uribus query`/TUI; extra `[uribus]`.
- Dodano żywe handlery runtime `UriBus` (`proc://fixplesk/security/{status,probe,remediate}`), idempotentne uzbrajanie reaktywnych triggerów (`TEMPLATE`/`TRIGGER`), CLI `security-uribus` oraz flagi `--uribus-call`/`--uribus-state`/`--arm-trigger` w `security-sensor`.
- Bez automatycznych napraw DNS, bez bezpośredniego Cloudflare API i bez dostępu SSH.

# 0.6.1 — 2026-09-17

- Pierwsze publiczne wydanie na PyPI (`pip install fixplesk`); import projektu do Git z tagiem bazowym v0.6.0.
- Natywny backend `zai` (Z.ai direct): stałe endpointy planu `coding` (GLM Coding Plan) i `standard`, bez SDK, JSON-only, sanityzacja błędów, porzucanie reasoning_content; modele potwierdzone żywą listą `/models` (glm-5.3, glm-5.3-flash i starsze GLM-5.x). Izolacja kluczy między dostawcami w obie strony; limit wyjścia 32 768 tokenów.
- Domyślne modele per provider i kolejność według dostępności: `LLM_PROVIDER_ORDER`, `LLM_MODEL_DEEPSEEK`/`_ALT`, `LLM_MODEL_ZAI`/`_ALT`, `LLM_MODEL_OPENROUTER`/`_ALT`; jawny fallback na alternatywny model tego samego dostawcy w skryptach demo/benchmark (rdzeń bez cichego fallbacku).
- Benchmark doradczy (`scripts/benchmark_llm.py`): 7 silników direct/OpenRouter na wspólnych scenariuszach (przykłady + usterki bliźniaka), raportowanie per przebieg na żywo, żywy cennik OpenRouter. Wynik finalny: deepseek-v4-pro 90% zgodności z kontraktem, zai-glm-5.3 60%, oba flashe 30%.
- Odkrycie inżynierskie udokumentowane w `docs/information/llm-dsl-prompt-pattern.md`: zgodny z DSL przykład reguły w instrukcji systemowej podnosi skuteczność modeli z 0–60% do 30–90%; niezgodny przykład obniża ją do 0%.
- Demo cyfrowego bliźniaka jedną komendą (`scripts/demo_twin.sh` + compose): izolowany kontener bliźniaka i demo z przepływem offline→preview→doradca wg dostępności kluczy.
- CI na GitHub Actions: macierz testów 3×Python + PHP, trzy izolowane przepływy Docker (offline `network_mode:none`, bliźniak syntetyczny, prawdziwy WordPress), job demo, ruff w CI. Naprawy przenośności: składnia tmpfs w compose, fixture testowy niezależny od uid, raporty z kontenera przez nazwany wolumen, setuptools w dev.
- Dokumentacja: `docs/ZAI.md`, `docs/analysis/llm-benchmark.md` (v1.3.0), `docs/information/llm-dsl-prompt-pattern.md`, indeks `docs/README.md`, przykłady `examples/zai/`, szablon `.env.example` śledzony w repo.

# 0.6.0 — 2026-09-16

- Natywne DeepSeek Chat Completions: V4.1 Flash i V4 Pro, osobny klucz i stały endpoint.
- Kontrola thinking/effort, większy ograniczony budżet tokenów, JSON i odrzucanie częściowych wyników.
- Strict obowiązkowy w DeepSeek, jawna akceptacja braku wymuszenia ZDR po stronie adaptera.
- Bez zapisu reasoning_content, surowych błędów API i automatycznego fallbacku między operatorami.
- `llm-info`, metadane dostawcy w `llm-preview`/`doctor` oraz nowe przykłady i testy.
- Zachowano moduły 0.5.0, nie dodano autonomicznych napraw ani Z.ai direct.

# 0.5.0 — evidence cache, local assurance and transparent scripts

- Retains prior Python modules, integrations, labs and command groups. Archives the 0.4.0 README, validation and distributions in the full project ZIP.
- Adds `guard`: scoped no-follow file scanning, content-free anomaly signals, differences, official core checksum comparison and exact SHA-256 indicator CSV/JSON import.
- Adds explicit data sync/import/status for CISA KEV, EPSS, Wordfence v3 and WordPress core checksums; bounded immutable snapshots with metadata and freshness. SHA-256 is not a publisher signature.
- Adds constrained Wordfence numeric version-range matching, unknown/conflict handling and exact CVE KEV/EPSS enrichment; no generic package-version or full vulnerability oracle.
- Adds opt-in HIBP email k-anonymity and separately a prompted-password range/local-corpus check; never verifies account-password association, cracks password hashes or stores plaintext credentials.
- Adds selected offline WP data export checks without executing SQL/PHP or storing raw matched content.
- Adds private `/tmp` script sessions, closed read-only DSL, review/approval by digest, sealed memfd execution, permanent artifacts and journal. This is not an arbitrary-code sandbox or automatic new LLM integration.
- Adds approved single-file restrictive fchmod, no ACL/hardlink/symlink, pre/post HTTP/service/log observation, conflict checks, optional restoration and recovery quarantine. No blanket recursive chmod, malware deletion or host upgrades.
- New tests exercise filesystem operations, generated scripts, rollback and actual SIGKILL interruptions. Live Plesk/paid API/Docker validation remains separate.

# Zmiany 0.4.0 — 2026-09-15

- Dodano odrębny moduł `secops`: 23 procedury offline, 20 narzędzi reuse, 36 źródeł.
- Dodano import wybranych pól zapisanych raportów Grype/Trivy oraz agregację Postfix JSON.
- Zachowano konflikty, niewiadome, granice tenant/host i TTL; brak automatycznego potwierdzania źródeł.
- Dodano wybór problemów do dokumentu doradczego i minimalny eksport agregatów.
- Nie dodano synchronizatora CVE, nowych napraw live ani nowych zależności runtime.
- Dodano testy secops i profil Docker bez sieci w runtime; profil nieuruchomiony tutaj.
- Zachowano wcześniejsze funkcje i dodatki PHP 0.3.0 bez rozbudowy ich bezpieczeństwa.

## Historia wcześniejszych wydań

# Historia zmian

## 0.3.0 — 2026-09-15

Lokalny, wyjaśnialny silnik 22 procedur / 52 hipotez / 61 kontroli. Fakty ze ścisłymi
wartościami bool, TTL, kontrolą tenant/subskrypcji i stanami UNKNOWN/STALE/CONFLICT.
Nowe triage, eksport samego advice, raporty JSON/Markdown/HTML i diagnose --offline.
Propozycja docroot z analizą zapisanej pomocy site/subdomain, -www-root względnym
do subskrypcji, blokadą niejednoznacznych ścieżek i ręczną kompensacją parametru.
Bez automatycznego apply docroot. 6 nowych sygnatur, 4 nowe reguły, 10 źródeł.
Opcjonalne graphlib/NetworkX, lokalne TF-IDF/scikit-learn, opisowy MAD i prosty
adapter Z3 (runtime tutaj nietestowany). Model protokołu i stanowy twin docroot
w pamięci, profil Docker bez sieci podczas testów, dodatkowe schematy i przykłady.
Zachowane prywatność LLM, trwały Executor/Store i jego granice kompensacji.

## 0.2.0 — 2026-09-15

Nowa nazwa dystrybucji/modułu/CLI **fixplesk** (wcześniej pleskme).
Obowiązkowa granica prywatności LLM z strict allowlist, HMAC, leak guard i
preferencjami ZDR; jawny preview. Awaria LLM zachowuje lokalną diagnozę.
Wyjaśnienia dry-run, osobny live preflight, pre/postconditions i inventory binding.
Trwały journal przed dispatch; brak retry mutacji; kwarantanna domen/celu klonu
oraz operacji współdzielonych, kill switch, jawne uzgodnienie po awarii.
Kompensacje stanów plugin/maintenance z kontrolą wersji i ponownym odczytem.
Weryfikacja lokalnego artefaktu backupu; brak ogólnego automatycznego restore.
Trzy nowe read tools, 52 wpisy rejestru (49 adapterów, 3 unavailable).
Stanowy HTTP twin, 2 profile Docker, testy utraty odpowiedzi/rollbacku/izolacji
oraz read-only adapter URI-twin. Dokumentacja granic i migracji.

## 0.1.0 — 2026-09-15 (pleskme)

Pierwszy rdzeń: 9 kolektorów, transporty lokalne/SSH/HTTPS, normalizacja,
28 reguł, 49 pozycji rejestru (46 adapterów, 3 unavailable), 25 źródeł, LLM,
raporty, audyt oraz dodatki PHP. Nie miał automatycznej kompensacji ani
weryfikacji bajtów backupu. Wyniki tego wydania nie są wynikami0.2.0.
