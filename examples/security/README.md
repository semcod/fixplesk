# Wyłącznie syntetyczne przykłady security

`python scripts/make_security_examples.py` tworzy nowe przykłady z bieżącym czasem.
To NIE jest kolektor live. Nie zmieniaj dat rzeczywistych dowodów bez nowego odczytu.
`DEMO-NOT-A-CVE` i `DEMO-ADVISORY-NOT-A-CVE` nie są prawdziwymi lukami.
`synthetic-grype.json` odwzorowuje wybrane pola, nie jest rezultatem skanu Grype.
`synthetic-queue.ndjson` nie powstał z rzeczywistej kolejki i nie wysyła wiadomości.

Przykłady po pewnym czasie celowo stają się nieświeże dla polityki TTL.
Daty nie stanowią poświadczenia autentyczności. Główny bundle ma `synthetic: true`.
Importer rodzimego formatu skanera nie zgaduje, czy źródło jest syntetyczne; zachowaj
wyraźny kontekst tych plików i nie traktuj importu jako dowodu bezpieczeństwa.

```bash
fixplesk security triage --input examples/security/synthetic-bundle.json
fixplesk security import-scanner --format grype --input examples/security/synthetic-grype.json \
  --context examples/security/synthetic-import-context.json --output imported-demo.json
fixplesk security triage --input imported-demo.json
fixplesk security queue-summary --input examples/security/synthetic-queue.ndjson
```
