# Pokrycie specyfikacji i świadome ograniczenia

Źródłem wymagań są trzy oryginały w `docs/specification`. Przykłady koncepcyjne
nie zostały potraktowane jako dowód istnienia danego endpointu/komendy. Termin
„zaimplementowane” oznacza kod adaptera i testy lokalne, nie test produkcyjny.

| Wymaganie | Status 0.2.0 | Miejsce / granica |
|---|---|---|
| Paczka Python `fixplesk`, CLI | Zaimplementowane | pyproject, entry point, wheel/sdist |
| Collector → Normalizer → DSL → Executor → LLM | Zaimplementowane | rozdzielone moduły, kontrakty JSON Schema |
| Plesk domeny/subskrypcje/subdomeny | Częściowe | REST/CLI/XML discover, zatwierdzane inventory; bez autonomicznej synchronizacji ACL |
| WP Toolkit / WP-CLI | Zaimplementowane adaptery | lista/info, wrapper WP-CLI, jawne operacje; formaty wymagają testu na serwerze |
| Lokalne/zdalne kanały | Zaimplementowane | files, CLI, REST, XML, agent, journal, HEAD, OpenSSH |
| Log Browser API | Niezaimplementowane | brak potwierdzonego uniwersalnego API; pliki/journald oraz odsyłacze |
| PHP/WAF/rozszerzenia | Częściowe | inventory + odczyty i named tools; bez pełnego modelu wszystkich opcji serwera |
| WP core/plugins/themes/options/multisite | Zaimplementowane odczyty | CLI/agent; statyczny wp-config tylko whitelist, bez haseł |
| Dowolne zapytania do baz | Celowo brak | db check/repair/search-replace przez WP-CLI; bez SQL od LLM |
| Wiele WP pod tą samą domeną | Ograniczone | jeden zatwierdzony Target na nazwę DNS w tej wersji |
| Wzorce AH01075/AH02454, WAF, fatal, DB itp. | Zaimplementowane | 24 sygnatury + kody HTTP; brak uznawania objawu za pewną przyczynę |
| Korelacje/graf | Zaimplementowane relacje | JSON/DOT; bez ML, pełnej korelacji czasowej i dowodów przyczynowości |
| Deklaratywny DSL i szablony | Zaimplementowane | YAML/JSON, operatory, `{{pole}}`, walidacja i limity |
| Naprawy WP/Plesk | Zaimplementowany rejestr | 49 adapterów (52 wpisy); domyślnie wyłączone, wymagają praw i potwierdzeń |
| `wp_toolkit.repair_instance` | Ręczne / unavailable | nie wymyślono uniwersalnego --repair; nie modyfikujemy SQLite |
| Security scan/hardening/Smart Updates | Ręczne / częściowe | checksums i autoupdates dostępne; natywne funkcje Toolkit zależą od wersji/licencji |
| WAF po rule_id, body limits | Ręczne / unavailable | rekomendacje i odsyłacze; tryb WAF ma jawny adapter CLI |
| Instalacja/klon/staging | Częściowe | Toolkit install + clone do innej zatwierdzonej domeny; bez pełnej orkiestracji testów staging |
| Zarządzanie rozszerzeniami | Odczyt | extension_list; brak install/delete nieznanych ZIP-ów |
| Blokowanie xmlrpc/usuwanie plików/usług | Nieautomatyzowane | brak arbitralnych zmian zabezpieczeń, delete i kodu shell |
| LiteLLM + OpenRouter/profiles/fallback | Zaimplementowane | dodatkowo direct OpenRouter; jawne ID modeli i zgoda na wysyłkę |
| Koszty/tokeny | Częściowe | użycie/ew. cena ostatniej odpowiedzi, koszt brakujący=unknown; brak dokładnego budżetu USD wszystkich prób |
| Katalog źródeł i pobieranie | Zaimplementowane | 25 źródeł, publiczny HTTPS, cache/FTS; bez obietnicy kompletnego archiwum 10 lat |
| Pierwszy/uzupełniający kreator | Częściowe | `init`, TTY pytania, TOML0600; brak automatycznego zapisu sekretów i partial wizard dla każdego env |
| Diagnoza domeny i batch | Zaimplementowane | diagnose/collect/scan-all, limity/równoległość/braki danych |
| Plesk extension + WP agent | Częściowe wdrożenie | rzeczywiste źródła ZIP; Plesk jest bezpiecznym viewerem, nie panelem wykonywania root |
| Multi-tenant, dry-run, zatwierdzanie | Zaimplementowane kontrole | OS/API jako granica, trusted inventory, digest, TTL, flagi |
| Backup/rollback | Częściowe, jawne | hash i zakres lokalnego artefaktu; kompensacja czterech operacji na flagach, reszta manual_recovery; brak pełnego restore |
| Prywatność LLM | Zaimplementowane | strict allowlist/HMAC, końcowy guard, oba backendy; nie pełna nieodwracalna anonimizacja |
| Wyjaśnienie krok po kroku | Zaimplementowane | explain/dry-run: dowody, przesłanki, walidacje, luki, rollback i awarie |
| Trwałość po awarii | Zaimplementowane | journal przed dispatch, kwarantanna zakresu, operator reconciliation; brak blind resume |
| Digital twin/Docker | Kod i lokalne scenariusze | stanowy HTTP twin przetestowany lokalnie; Docker/real WP przygotowane, niewykonane tutaj |
| URI-twin | Odczytowy adapter | Trzy fakty odczytowe, hash/scope/freshness; bez resolvera/Ed25519 i praw zapisu |
| Gotowość produkcyjna/certyfikacja | Niepotwierdzone | wymagane rzeczywiste E2E, test izolacji, restore i przegląd operatora |

## Doprecyzowania względem materiałów

Adres OpenRouter `.dev` i przykładowe ID „gpt-4o-like” nie są używane. Provider
jest jawnie konfigurowany, endpoint oparty na oficjalnym `.ai`. REST Plesk jest
administracyjny, dlatego nie służy jako API klienta z globalnym kluczem.
WPT `-instance-id` jest nazwą argumentu CLI, a nie ogólną ścieżką endpointu.
Domyślne reguły nie restartują PHP-FPM po samym AH01075 i nie wyłączają WAF po
samym 403. Są to decyzje bezpieczeństwa, nie ukryte uzupełnienia specyfikacji.


## Pokrycie rozszerzeń 0.3.0

Dostarczono: 22 procedury/52 hipotezy/61 kontroli, pięć stanów dowodów, ślad uzasadnień, samodzielne triage bez LLM, analyze-help, propozycję i ręczny plan kompensacji docroot, graphlib/NetworkX, TF-IDF, MAD, model protokołu oraz stanowe testy docroot. Świadomie brak: automatycznego apply docroot, uwierzytelnionego zbierania wszystkich EvidenceBundle, pełnego restore WordPress, trwałego nowego scheduler-a i automatycznego uczenia reguł. Z3 opcjonalny, runtime nietestowany tutaj. Pozostałe biblioteki z NON_LLM_LIBRARIES.md to rekomendacje, nie pozorne adaptery.
