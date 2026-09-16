"""Generate reference documentation from the installed/source package contracts."""
from __future__ import annotations

import json
from pathlib import Path

from fixplesk.backup import BackupManifest
from fixplesk.offline import EvidenceBundle, RunbookCatalogue
from fixplesk.docroot import DocrootInvestigation, CapabilityCapture
from fixplesk.config import Config
from fixplesk.models import DiagnosticReport, ExecutionReport, Plan, RuleSet, Snapshot
from fixplesk.sources import catalogue
from fixplesk.tools import default_registry

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    docs = ROOT / "docs"
    schemas = docs / "schemas"
    schemas.mkdir(parents=True, exist_ok=True)
    models = {"snapshot": Snapshot, "rules": RuleSet, "plan": Plan, "config": Config,
              "report": DiagnosticReport, "execution": ExecutionReport, "backup": BackupManifest, "evidence": EvidenceBundle, "docroot": DocrootInvestigation,
              "capability": CapabilityCapture, "runbooks": RunbookCatalogue}
    for name, model in models.items():
        (schemas / f"{name}.schema.json").write_text(
            json.dumps(model.model_json_schema(), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tools = default_registry().list()
    (docs / "TOOLS.json").write_text(json.dumps(tools, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    lines = ["# Rejestr narzędzi fixplesk 0.3.0", "",
             f"Rejestr ma {len(tools)} wpisów: {sum(t['available'] for t in tools)} zaimplementowanych adapterów oraz {sum(not t['available'] for t in tools)} pozycje jawnie niedostępne.", "",
             "Dostępność adaptera nie oznacza wykrycia programu, wersji, licencji lub uprawnień na konkretnym serwerze. Kontrole przed wykonaniem mogą odmówić operacji. Poniższa tabela jest generowana z kodu rejestru; pełne schematy argumentów znajdują się w `TOOLS.json` i poleceniu `fixplesk tools list`.", "",
             "Każda operacja domyślnie podlega dry-run fixplesk. Rzeczywiste wykonanie wymaga zatwierdzenia dokładnego planu; zmiany dodatkowo `allow_mutations`, odpowiedniego zakresu i zależnie od operacji manifestu kopii. `backup-manifest`/`backup-ref` sprawdza zakres, wiek, rozmiar i hash bajtów lokalnego artefaktu, nie tworzy kopii ani nie wykonuje restore. Kompensacje czterech flag opisano w `RECOVERY.md`. Polecenia WP mogą uruchamiać kod instalacji także przy odczycie.", "",
             "| Nazwa | Zmienia stan | Admin | Cały serwer | Backup | Status | Opis |",
             "|---|---|---|---|---|---|---|"]
    flag = lambda value: "tak" if value else "nie"
    for tool in tools:
        status = "adapter" if tool["available"] else "ręczne / unavailable"
        description = tool["description"].replace("|", "\\|").replace("\n", " ")
        if not tool["available"]:
            description += " " + tool["unavailable_reason"].replace("|", "\\|")
        lines.append(f"| `{tool['name']}` | {flag(tool['mutating'])} | {flag(tool['admin_only'])} | {flag(tool['server_wide'])} | {flag(tool['backup_required'])} | {status} | {description} |")
    lines.extend(["", "## Ograniczenia", "",
                  "Nie ma narzędzia `shell`, `eval`, dowolnego SQL, instalacji nieznanego rozszerzenia, kasowania kont ani automatycznej edycji bazy WP Toolkit. `repair_instance`, natywny security scan i przełączanie pojedynczej reguły WAF nie są pozornymi implementacjami: adapter jawnie odmawia, a raport odsyła do procedury ręcznej.", "",
                  "`search_replace` ma własny argument `dry_run=true`; wyłączenie dry-run fixplesk nie wyłącza go automatycznie. Aktualizacje, klonowanie i reinstalacja wymagają niezależnego sprawdzenia wpływu na instalację. Dla `cache_flush` wymagane jest potwierdzenie izolacji cache, dla multisite osobna zgoda na zakres sieci. Nie wykonano testów tych operacji na produkcyjnym Plesk/WordPress.", ""])
    (docs / "TOOLS.md").write_text("\n".join(lines), encoding="utf-8")
    sources = catalogue()
    lines = ["# Źródła wiedzy i weryfikacja integracji", "",
             f"Katalog zawiera {len(sources)} źródeł; {sum(s['primary'] for s in sources)} pierwotne/oficjalne i {sum(not s['primary'] for s in sources)} społecznościowe. Źródła pochodzą z dostarczonych materiałów oraz dokumentacji pierwotnej sprawdzonej podczas tworzenia adapterów.", "",
             "`checked_2026-09-15` oznacza konsultację dokumentacji przy implementacji, nie test na rzeczywistym serwerze ani gwarancję aktualności całej strony. `provided_reference_not_live_checked` oznacza zachowany odsyłacz z materiałów, bez deklaracji sprawdzenia treści online. Sam katalog nie zawiera pobranego korpusu stron. Pobieranie odbywa się jawnie przez `sources fetch` lub `--fetch-sources`; raport odróżnia referencje od rzeczywiście pobranego tekstu.", "",
             "Pobieranie ograniczono do publicznego HTTPS, ustalonego adresu IP dla pojedynczego żądania, bez przekierowań, sekretów i proxy środowiskowego. Obowiązują limity rozmiaru i cache 7 dni. Strona wymagająca przekierowania, JavaScript lub logowania może być niedostępna. Pobranie nie jest zgodą na kopiowanie pełnego artykułu; kontekst LLM jest ograniczany. Źródła społecznościowe wymagają `--include-secondary`.", "",
             "Materiały oryginalne zachowano w `specification/`. Nie obiecujemy kompletnej bazy problemów z ostatnich dziesięciu lat. Starszy artykuł KB lub kod AH01075 nie jest samodzielnym dowodem aktualnej przyczyny awarii.", ""]
    for source in sources:
        lines.extend([f"## `{source['id']}`", "", source["title"], "",
                      f"Adres: {source['url']}", "",
                      f"Rodzaj: {'pierwotne/oficjalne' if source['primary'] else 'społecznościowe'}. Weryfikacja: `{source.get('verification', 'nieokreślona')}`. Tagi: {', '.join(map(str, source.get('tags', [])))}.", ""])
    lines.extend(["## Doprecyzowania techniczne", "",
                  "Wykorzystano oficjalny endpoint OpenRouter `https://openrouter.ai/api/v1`; przykładowe `.dev` i fikcyjne nazwy modeli z materiałów nie są używane. LiteLLM otrzymuje pełne identyfikatory `openrouter/<dostawca>/<model>` z konfiguracji. Plesk REST jest interfejsem administratora, a nie sposobem udostępniania globalnego klucza użytkownikom. Publiczne komendy WP Toolkit są odróżnione od funkcji dostępnych wyłącznie w panelu lub zależnych od licencji.", "",
                  "API rozszerzenia Plesk: https://plesk.github.io/pm-api-stubs/docs/classes/pm-Session.html ; https://plesk.github.io/pm-api-stubs/docs/classes/pm-Client.html ; https://plesk.github.io/pm-api-stubs/docs/classes/pm-Domain.html ; https://plesk.github.io/pm-api-stubs/docs/classes/pm-Context.html . Punkt wejścia: https://github.com/plesk/plesk-ext-sdk/blob/master/docs/01-getting-started.md .", ""])
    (docs / "SOURCES.md").write_text("\n".join(lines), encoding="utf-8")


if __name__ == "__main__":
    main()
