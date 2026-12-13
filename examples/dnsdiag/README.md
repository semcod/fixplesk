# Synthetic DNS audit fixtures

Both files use only documentation IP ranges (`192.0.2.0/24`,
`198.51.100.0/24`, `203.0.113.0/24`) and `example.com`; no live server data.

- `healthy.json` — Plesk, module mapping and both authoritative NS agree.
- `rotating-stale-export.json` — the module reports a successful export, but one
  NS still returns an old A, the full set contains a stale CNAME target, and the
  single answer rotates. This is the shape the analyzer is meant to expose.

```bash
fixplesk dns-audit --evidence examples/dnsdiag/healthy.json --format text
fixplesk dns-audit --evidence examples/dnsdiag/rotating-stale-export.json --format markdown
```
