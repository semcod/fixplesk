# Analiza rozbieżności DNS/Cloudflare dla Plesk (`dns-audit`)

- **Identyfikator:** `dns-divergence-analyzer`
- **Wersja dokumentu:** 1.0.0 (2026-12-12)
- **Rewizja źródła:** fixplesk 0.8.0
- **Powiązane:** `src/fixplesk/dnsdiag/`, `tests/dnsdiag/`, `examples/dnsdiag/`, `docs/SECURITY.md`

## Po co

`dns-audit` odpowiada na pytanie, którego pojedynczy `dig` nie rozstrzyga: czy
strefa Plesk, mapa modułu Cloudflare i publiczne odpowiedzi autorytatywne mówią
to samo. Narzędzie jest **tylko do odczytu** — nie zmienia Plesk DNS, modułu,
Cloudflare ani HTTP.

Typowe rozpoznania:

- Plesk ma nowy A, ale autorytatywny DNS nadal zwraca stary adres.
- Moduł raportuje `export`/`import` success, a strefa publiczna się rozchodzi.
- Jeden NS zwraca nowy A, drugi stary.
- Pojedyncza odpowiedź A rotuje między wartościami (anycast, split zone, LB lub
  obcy obiekt providera).
- CNAME przesłania A po zmianie typu rekordu.
- Rekord Plesk nie ma `CFIdentifier`, więc eksport go nie adoptuje.
- HTTP-01 nie ma publicznej ścieżki do origin.

## Użycie offline

```bash
fixplesk dns-audit --evidence examples/dnsdiag/healthy.json --format text
fixplesk dns-audit --evidence examples/dnsdiag/rotating-stale-export.json \
  --format markdown --output report.md
```

Kod wyjścia: `0` = brak rozpoznań, `3` = warning/error/critical, `2` = błąd
danych lub konfiguracji. Wynik JSON zawiera pełny `evidence` i listę findings.

## Użycie live

Live DNS wymaga jawnego `--allow-network`; bez niego narzędzie nic nie wysyła.

```bash
fixplesk dns-audit --domain example.com \
  --expected-origin 192.0.2.10 \
  --plesk-dns plesk-dns.json \
  --module-state cloudflare-module.json \
  --allow-network --samples 20 --format json
```

`--plesk-dns` to lista z `GET /dns/records?domain=...`. `--module-state` to
obiekt `domainRecords` z modułu Cloudflare (albo lista z jednym obiektem).
Nie podawaj w tych plikach tokenów ani haseł.

Bez `--nameserver` narzędzie odczyta delegowane NS przez `dig NS`. Każdy host
jest pytany o `A`, `AAAA` i `CNAME`; `--samples` określa liczbę powtórzeń na NS.

## Model dowodów

```json
{
  "domain": "example.com",
  "hosts": ["example.com", "www.example.com"],
  "expected_origins": ["192.0.2.10"],
  "plesk_records": [
    {"host": "example.com", "type": "A", "value": "192.0.2.10", "ttl": 300, "CFIdentifier": "..."}
  ],
  "module": {
    "name": "example.com",
    "isSyncEnabled": true,
    "isImported": true,
    "lastOperationName": "export",
    "lastOperationStatus": 2,
    "domainRecords": []
  },
  "nameservers": [
    {"name": "ns1.example.net", "samples": [[{"host": "example.com", "type": "A", "value": "192.0.2.10", "ttl": 300}]]}
  ]
}
```

## Klasy rozpoznań

| Kod | Znaczenie | Wymaga |
|---|---|---|
| `dns.a.stale_value` | autorytatywny A spoza Plesk | przegląd/provider |
| `dns.a.not_in_plesk` | A jest publiczny, ale nie ma go w Plesk | przegląd |
| `dns.a.not_published` | Plesk A nie jest publiczny | Plesk DNS/moduł |
| `dns.a.rotating_single` | pojedyncza odpowiedź zmienia się między próbkami | przegląd |
| `dns.a.multiple_values` | pełny answer set ma wiele A | przegląd |
| `dns.ns.disagreement` | NS nie zgadzają się | przegląd |
| `dns.cname.shadows_a` | CNAME przesłania A | przegląd |
| `dns.cname.target_divergence` | inny cel CNAME niż w Plesk | przegląd |
| `dns.module.unmapped_record` | rekord bez `CFIdentifier` | moduł Plesk |
| `dns.module.success_not_authoritative` | sukces modułu bez zgodności DNS | przegląd |
| `dns.http01.not_ready` | HTTP-01 nie trafi na origin | Plesk DNS |
| `dns.provider.load_balancer_suspected` | rotacja sugeruje obiekt providera | przegląd |

`dns-audit` nie twierdzi, że rozpoznał load balancer. Mówi, że dowody są
niespójne i wskazuje, gdzie szukać. Brak dowodów jest raportowany jako brak,
nie jako zdrowie.

## Granice

- Punktowe próbki DNS nie są pełnym audytem strefy; TTL i anycast mogą zmieniać
  obraz w czasie.
- Narzędzie nie wywołuje Cloudflare API, nie loguje się do panelu i nie używa SSH.
- Nie zastępuje przeglądu providera ani decyzji o wyjątku direct-provider.
- Nie sprawdza DNSSEC, HTTP, TLS ani zawartości strony; do tego służą inne sondy.
- Nie należy uruchamiać go na danych klienta bez zgody i bez minimalizacji danych.
