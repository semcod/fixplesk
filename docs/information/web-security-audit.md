# Audyt bezpieczeństwa stron i prywatny rejestr domen

- **Identyfikator:** `web-security-audit`
- **Wersja dokumentu:** 1.0.0 (2026-12-13)
- **Rewizja źródła:** fixplesk 0.8.0
- **Powiązane:** `src/fixplesk/websecurity/`, `tests/websecurity/`, `semcod/pentests`, `wellmanifest/pentest`

## Po co

`fixplesk` ma teraz dwa uzupełniające się moduły:

1. `dns-audit` — czy DNS Plesk/Cloudflare/modułu i publiczny DNS są spójne,
2. `site-security` — pasywny audyt bezpieczeństwa stron przez projekt
   `semcod/pentests`, uruchamiany na domenach z prywatnego rejestru.

Rejestr domen jest przechowywany poza historią Git, w
`.subactor/recovery/domains/`. Dzięki temu można nim zarządzać i iterować po
całym ekosystemie, nie publikując hostów, adresów ani raportów.

## Instalacja backendów bezpieczeństwa

```bash
pip install 'fixplesk[websecurity]'   # pentests — audyt stron
pip install 'fixplesk[infra]'         # fixop — DNS/TLS/firewall/kontenery
pip install 'fixplesk[quality]'       # pyqual — quality/security gates kodu
pip install 'fixplesk[security]'      # wszystkie trzy (opcjonalnie)
```

`security-backends` pokazuje, co jest zainstalowane:

```bash
fixplesk security-backends --format json
```

`fixop` i `pyqual` są wykrywane jako opcjonalne projekty towarzyszące. Nie są
uruchamiane automatycznie: `fixop` wymaga jawnego hosta/użytkownika i może
zmieniać infrastrukturę, a `pyqual` wymaga repozytorium i może uruchamiać
naprawy. `site-security` korzysta wyłącznie z pasywnego `pentests`.

## Rejestr domen

Zbuduj rejestr z prywatnego pliku modułu Cloudflare i/lub fixture'ów projektów:

```bash
fixplesk domain-registry build \
  --plesk-module-json .subactor/recovery/domains/plesk-module.json \
  --fixtures /path/to/private/plesk-project-fixtures \
  --targets-json /path/to/pentests-targets.json \
  --repo-map .subactor/recovery/domains/repo-map.json \
  --output .subactor/recovery/domains/registry.json

fixplesk domain-registry validate --registry .subactor/recovery/domains/registry.json
fixplesk domain-registry list --registry .subactor/recovery/domains/registry.json --format json
```

Rekord rejestru zawiera `domain`, `hosts`, opcjonalne `project`, `repo_path`,
`base_url`, `routes`, `strict_headers`, `strict_forms`, `sources` oraz
`host_targets` dla ustawień specyficznych dla subdomeny. `--repo-map` przypisuje
lokalne ścieżki repozytoriów, dzięki czemu `pentests` wykonuje także PT-006/PT-007.
Domyślnie dla domen z
modułu dodawany jest `www`; dla fixture'ów używane są rzeczywiste hosty. Trasy i
strict-flags z manifestu `pentests` są przypisane do konkretnego hosta, nie do
całego apeksu — dzięki temu `api.example.com` nie dziedziczy tras `example.com`.

## Audyt bezpieczeństwa

```bash
# Tylko ostatnie projekty (rejestr zawężony do fixture'ów)
fixplesk site-security \
  --registry .subactor/recovery/domains/recent.json \
  --all-hosts --allow-network \
  --out-dir .subactor/recovery/pentest/recent-$(date -u +%Y%m%dT%H%M%SZ)

# Konkretne targety
fixplesk site-security --registry .subactor/recovery/domains/registry.json \
  --only example-com,www-example-com --allow-network

# Dry-run ticketów Planfile z findings (bez zapisu do repo)
fixplesk site-security --registry .subactor/recovery/domains/projects.json \
  --all-hosts --allow-network --create-tickets
# Uwaga: aktualny planfile może zsynchronizować ticket z GitHub mimo --no-sync.
```

`--allow-network` jest obowiązkowe: audyt wykonuje wyłącznie pasywne żądania
HTTP/HTTPS. `--all-hosts` obejmuje subdomeny; bez niego sprawdzany jest apex.
Raport JSON/Markdown i hash-chained `events.jsonl` trafiają do prywatnego
katalogu `--out-dir`.

Kody wyjścia: `0` = bez FAIL, `3` = co najmniej jeden FAIL, `2` = błąd
konfiguracji/danych.

## Kompatybilność `pentests` 0.1.4

`pentests` 0.1.4 sprawdzał bloki `<script type="application/ld+json">` jak JS,
brał `src`/module/template/importmap za inline JS oraz traktował HTML fallback
`/.env` jako wyciek. `fixplesk` stosuje wąski shim tylko dla tej wersji:
pomija zewnętrzne/non-JS bloki i uznaje HTML fallback ścieżek wrażliwych za
odmowę dostępu. Nowsze wersje nie są modyfikowane. Shim jest raportowany w
wyniku jako `compat`.

## Granice

- Audyt jest pasywny; nie loguje się, nie wysyła formularzy, nie testuje
  autoryzacji ani nie modyfikuje danych.
- Brak FAIL nie jest certyfikatem bezpieczeństwa; to ograniczony zestaw kontroli.
- WARN wymaga przeglądu: HSTS/CSP/X-Content-Type/X-Frame-Options, ujawnianie
  `X-Powered-By`, formularze poza `<form>`, cookies/CORS.
- Rejestr i raporty są prywatne; nie publikuj ich w repo ani w dokumentacji.
- `fixop`/`pyqual` nie są uruchamiane przez `site-security`; ich użycie wymaga
  osobnej, jawnej konfiguracji i zgody.
