"""Generate the offline handbook from reviewed bundled data, without network."""
from pathlib import Path

from fixplesk.offline import load_runbooks
from fixplesk.sources import source_map

ROOT = Path(__file__).resolve().parents[1]
cat = load_runbooks()
refs = source_map()
lines = ["# Katalog procedur offline — fixplesk 0.3.0", "",
         f"{len(cat.runbooks)} procedury, {sum(len(b.hypotheses) for b in cat.runbooks)} hipotezy, {len(cat.checks)} kontrole. Przegląd: {cat.reviewed_on}.",
         "", "Autorskie procedury diagnostyczne z odwołaniami do źródeł; nie lista wykonanych napraw. "
         "Wszystkie zmiany są warunkowe. Nieznane, sprzeczne i stare fakty blokują rozstrzygnięcie. "
         "Katalog nie zastępuje zgody operatora, backupu i zabezpieczeń Executora.", "",
         "Instrukcje zbierania opisują możliwe odczyty, ale ten dokument i `triage` ich nie wykonują. "
         "WP-CLI może ładować kod WordPressa także przy odczycie. Dobierz uprawnienia, zakres i koszt. "
         "Nie przeprowadzono testów wszystkich procedur na rzeczywistym Plesku.", "", "## Indeks", ""]
lines += [f"- `{b.id}` — {b.title}" for b in cat.runbooks]
for b in cat.runbooks:
    lines += ["", f"## {b.id} — {b.title}", "", b.summary, "",
              "Objawy: " + ", ".join(b.patterns) + f". Priorytet redakcyjny: {b.priority}/100.", ""]
    for n,s in enumerate(b.steps,1):
        lines += [f"### Krok {n}. {s.title}", s.action, "", "Walidacja: "+s.validates,
                  "", "Przy niepowodzeniu: "+s.on_failure, ""]
    for h in b.hypotheses:
        lines += [f"### Hipoteza `{h.id}`: {h.title}", "",
                  "Wszystkie wymagane przesłanki: " + "; ".join(f"`{k}={str(v).lower()}`" for k,v in h.requires.items()), "",
                  "Dlaczego: "+h.why, "", "Warunkowa naprawa: "+h.repair, "",
                  "Rollback: "+h.rollback, "", "STOP: "+h.stop, ""]
    lines += ["Nie stosuj: "+"; ".join(b.never), "", "Źródła techniczne (referencje, nie archiwum treści):", ""]
    lines += [f"- [{ref}]({refs[ref]['url']})" for ref in b.docs_refs]
lines += ["", "## Definicje kontroli i sposób zbierania dowodów", ""]
for c in cat.checks:
    lines += [f"### `{c.id}`", c.question, "", "Odczyt: "+c.collect,"", "Wynik oczekiwany: "+c.expected,
              "", f"Względny koszt: {c.cost}/10; nie prognoza czasu/opłat.", ""]
    if c.warning: lines += ["Uwaga: "+c.warning, ""]
(ROOT/"docs/RUNBOOK_CATALOGUE.md").write_text("\n".join(lines)+"\n",encoding="utf-8")
