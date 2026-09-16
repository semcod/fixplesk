# Migracja pleskme 0.1.0 → fixplesk 0.2.0

Dystrybucja, moduł, entry point, grupy rozszerzeń Python i komenda zmieniają nazwę
na `fixplesk`. Nie ma aliasu importu ani przekierowania starej komendy.
Nie wykonano publikacji PyPI; instaluj dostarczony lokalny wheel/źródła.

Nowe domyślne ścieżki: `~/.config/fixplesk/config.toml`, `~/.local/state/fixplesk`.
Nowe zmienne specyficzne dla pakietu mają prefiks `FIXPLESK_` (np. hasło agenta);
`OPENROUTER_API_KEY`, `PLESK_API_KEY` i nazwy Plesk pozostają bez zmiany.
Konfigurację można podać jawnie globalnym `--config`.

Najpierw zatrzymaj stare zadania cron/usługi. Sprawdź audyt i stan wszystkich
poprzednich operacji; nie uruchamiaj równolegle starego i nowego kodu z osobnymi
katalogami blokad. Zrób kopię starego stanu. Przenieś inventory świadomie z poprawnymi
właścicielami/0600; wprowadź strict i sprawdź poświadczenia. Domyślnie nowy pakiet
nie migruje plików ani nie usuwa starej instalacji.

Można jawnie zachować ten sam zaufany state_dir: Store dodaje tabele journal/scopes
bez kasowania historii. Wpisy nierozliczone ze starego formatu bez scope traktowane
są konserwatywnie jako globalne; nie usuwaj ich dla ominięcia kontroli. Brak kontekstu
starego uruchomienia wymaga szczególnie dokładnego ręcznego uzgodnienia.

Stare zatwierdzenia nie są przenoszone. Wygeneruj nowy plan; uzupełnij rationale,
postconditions, politykę awarii oraz inventory_digest. `bind-plan` wiąże aktualne
inventory, ale nie odmładza starego planu. `--backup-ref` nie przyjmuje już dowolnego
ID; wskazuje manifest JSON rzeczywistego lokalnego pliku kopii.

Automatyczna kompensacja ma ograniczony zakres. Aktualizacje/naprawy wymagają
procedury manual_recovery, kontrolowanego stop i jawnego accept-manual-recovery.
Prawidłowa gramatyka starego planu nie oznacza spełnienia nowych bramek wykonania.

Dodatki PHP również zmieniono na fixplesk. Zmienione są identyfikatory rozszerzenia,
katalogi raportów i namespace REST agenta (`fixplesk/v1`). Zaktualizuj agent_url,
a przed aktywacją nowego agenta wyłącz stary. Czytnik Plesk nadal tylko odczytuje
raporty; nie uruchamia poleceń jako root. Nie wykonujemy migracji w Twoim panelu.

Materiały oryginalne w docs/specification zachowano bez zamian nazw i treści,
aby nie przepisywać historii wymagań. Historia 0.1.0 w CHANGELOG odnosi się do starej nazwy.


## 0.2.0 → 0.3.0

Nazwa pakietu, inventory i format planu/stan SQLite pozostają bez zmiany; nie usuwaj starej bazy ani nierozliczonych operacji. Nowe typy EvidenceBundle, DocrootInvestigation i CapabilityCapture są osobnymi kontraktami i nie są autoryzowanym inventory. DiagnosticReport dodaje opcjonalne pole offline; ścisłe zewnętrzne parsery raportów wymagają aktualizacji schematu. Plan z triage zawiera jedynie sugestie. Docroot-proposal nie można wykonywać przez apply. Raporty testowe 0.2.0 zachowano jako TESTING-0.2.0.md i validation-v0.2.0/, nie dowodzą testów nowego wydania.
