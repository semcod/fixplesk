# Indeks dokumentacji fixplesk

Dokumenty trwałe: `docs/information/<id>.md`; analizy: `docs/analysis/<id>.md`;
decyzje: `docs/decisions/<id>.md`; plany refaktoryzacji: `docs/refactoring/<id>.md`.

| Dokument | Rodzaj | Opis |
|---|---|---|
| [analysis/llm-benchmark.md](analysis/llm-benchmark.md) | analiza | Metodologia i wyniki benchmarku doradczego LLM (DeepSeek vs z.ai, direct i OpenRouter) |
| [ZAI.md](ZAI.md) | informacja | Kontrakt backendu `zai` (Z.ai direct): endpoint, modele, zgody, granice; v1.0.0, 2026-09-16 |
| [information/llm-dsl-prompt-pattern.md](information/llm-dsl-prompt-pattern.md) | informacja | Wzorzec reguły DSL w instrukcji systemowej: mechanizm, wpływ na skuteczność modeli (0–60% → 30–90%) i przebieg odkrycia; v1.0.0, 2026-09-16 |
| [information/release-dr-checklist.md](information/release-dr-checklist.md) | informacja | Checklista release hardening, SBOM i testów odtwarzania DR (FIX-016); v1, 2026-12-13 |
| [analysis/roadmap-gap-and-delivery-report.md](analysis/roadmap-gap-and-delivery-report.md) | analiza | Audyt luk oparty o kod i raport wdrożenia roadmapy FIX-001..FIX-016; v1, 2026-12-13 |
| [information/dns-divergence-analyzer.md](information/dns-divergence-analyzer.md) | informacja | Read-only analiza rozbieżności Plesk DNS ↔ moduł Cloudflare ↔ authoritative DNS; `dns-audit`, v1.0.0, 2026-12-12 |
| [information/web-security-audit.md](information/web-security-audit.md) | informacja | Pasywny audyt stron przez `pentests`, prywatny rejestr domen i opcjonalne backendy `fixop`/`pyqual`; v1.0.0, 2026-12-13 |
| [information/continuous-security-probes.md](information/continuous-security-probes.md) | informacja | Ciągłe probe'y, hash-chain eventy, ticketowanie Planfile, żywe handlery `UriBus` i triggery (`v1.1.0`, 2026-12-13) |

Dokumentacja historyczna projektu (README, ARCHITECTURE, DEEPSEEK, DIGITAL_TWIN,
PRIVACY, SECURITY i pozostałe pliki w `docs/`) zachowuje dotychczasowe nazewnictwo;
nowe analizy przyjmują strukturę katalogową powyżej.
