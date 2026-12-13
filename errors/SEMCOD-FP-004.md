# `SEMCOD-FP-004`: External Transport or Passive Probe Reachability Failure

## Cause
`TransportError` (or exit code `3` / `critical` probe finding) occurred during live passive DNS (`dig`), Plesk API, or HTTPS reachability inspection (for example connection refused or origin mismatch).

## Fix
Inspect DNS/origin state read-only (`fixplesk dns-audit --domain <domain> --allow-network`), verify service reachability on the host, and track remediation through Planfile tickets under `.planfile/`.
