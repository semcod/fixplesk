# Dane demonstracyjne offline

Wszystkie nowe przykłady w `offline/` są syntetyczne: domena `site.example.test`,
konto `tenant-a`, subskrypcja `sub-a`. Nie zawierają odczytów Twojego Pleska.

```bash
# Z katalogu źródeł z zainstalowanym fixplesk:
python scripts/make_offline_examples.py
fixplesk triage --snapshot examples/offline/snapshot.json \
  --evidence examples/offline/evidence.json --format markdown --output /tmp/triage.md
fixplesk docroot-plan --input examples/offline/docroot-input.json --format json
```

Generator tworzy od nowa fikcyjne dane z bieżącym czasem. Jest to potrzebne, bo
rzeczywista kontrola TTL po 15 minutach zablokuje propozycję ze starego pliku.
To NIE procedura przedłużania ważności dowodów produkcyjnych; je trzeba odczytać
ponownie z serwera. Pliki gotowych wyników ilustrują rezultat w chwili generowania.

`docroot-twin-scenarios.json` dokumentuje wykonane zmiany modelu w pamięci, nie
komendy Pleska, procesy PHP ani HTTP. Dane w `examples/` spoza `offline/` pochodzą
z poprzedniego wydania i zachowują własną datę/znaczenie.
