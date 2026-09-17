# 0.6.0 — 2026-09-16

## [Unreleased]

## [0.6.1] - 2026-09-17

### Docs
- Update README.md

### Test
- Update tests/assurance/test_cli_wpdata.py
- Update tests/assurance/test_feeds_breaches.py
- Update tests/assurance/test_files.py
- Update tests/assurance/test_runtime_permissions.py
- Update tests/conftest.py
- Update tests/offline/test_backends.py
- Update tests/offline/test_cli_offline.py
- Update tests/offline/test_docroot.py
- Update tests/offline/test_evidence.py
- Update tests/secops/test_security_engine.py
- ... and 10 more files

### Other
- Update lab/client.py
- Update scripts/benchmark_llm.py
- Update scripts/demo_guard.py
- Update scripts/generate_reference.py
- Update scripts/generate_runbook_reference.py
- Update scripts/llm_providers.py
- Update scripts/make_data.py
- Update scripts/make_offline_examples.py
- Update scripts/make_security_examples.py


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
