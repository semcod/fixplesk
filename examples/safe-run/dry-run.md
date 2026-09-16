# fixplesk — plan krok po kroku (dry-run)

Domena: alpha.test
SHA-256: 09f9cede168d2d8ffac38159f72b95f4a629b23038a7d755259d0534e4bb7ac4
Polityka awarii: rollback_verified
Wykonanie: NIE. Połączenia z serwerem: NIE. Zapis stanu: NIE.
Kontrole statyczne: ZALICZONE

[PASSED] tenant_and_subscription: Powiązanie planu z tenantem i subskrypcją zaufanego inventory
[PASSED] plan_age: Wiek planu względem limitu konfiguracji
[PASSED] step_1_registry_scope: Narzędzie, argumenty, rola i cel zaakceptowane przez rejestr
[PASSED] step_1_mutation_enabled: Cel musi mieć allow_mutations=true
[PASSED] step_1_inventory_binding: Plan zmian musi być związany SHA-256 z aktualnym inventory, rolą i transportem
[PASSED] step_1_postcondition: Zmiana wymaga mierzalnego postcondition albo wbudowanej weryfikacji flagi
[PASSED] step_1_recovery_defined: Brak automatycznego rollbacku wymaga jawnej procedury manual_recovery w planie
[PASSED] step_1_policy_supported: rollback_verified dopuszcza wyłącznie zaimplementowane kompensacje

## Krok 1: wp_cli.plugin_deactivate
Dlaczego: SCENARIUSZ SYNTETYCZNY: kontrolowana wtyczka bad-plugin wywołuje HTTP 503. Izoluję tylko ją, zamiast wyłączać wszystkie wtyczki albo restartować współdzielony serwer. To hipoteza wymagająca osobnej walidacji na realnej instalacji.
Dowody: SYNTHETIC_HTTP_503
Efekt: deactivate: wskazana wtyczka
Argumenty procesu (bez shell): ["/usr/sbin/plesk", "ext", "wp-toolkit", "--wp-cli", "-instance-id", "1", "--", "plugin", "deactivate", "bad-plugin", "--skip-plugins", "--skip-themes"]
Przed: [{"call_tool": "wp_cli.plugin_info", "args": {"plugin": "bad-plugin"}, "expected_returncode": 0, "stdout_equals": null, "json_contains": {"name": "bad-plugin", "version": "1.0.0", "status": "active"}}]
Po: [{"call_tool": "checks.http_status", "args": {"expected": 200}, "expected_returncode": 0, "stdout_equals": null, "json_contains": null}]
Weryfikacja automatyczna: Bieżąca flaga i wersja po zapisie
Testy live: NIE WYKONANO.
Rollback: Przed zapisem odczytaj stan i wersję, zapisz preimage w trwałym dzienniku. Po błędzie cofaj w odwrotnej kolejności, tylko gdy wersja i stan nadal pasują. Po cofnięciu ponownie odczytaj i porównaj preimage.
Zakres cofnięcia: Flaga active/inactive wtyczki lub maintenance; bez cofania plików, DB i hooków.
Błąd: Zatrzymaj kolejne kroki. Nie ponawiaj zapisu. Przy znanym wyniku spróbuj zweryfikowanej kompensacji.
Ryzyko: Kod WordPress i hooki mogą mieć efekty poza obserwowaną flagą; to nie transakcja bazy danych.
Ryzyko: Odczyt WP-CLI może uruchomić bootstrap i mu-plugins mimo --skip-plugins.

## Czego jeszcze nie zweryfikowano
NIE SPRAWDZONO: Rzeczywista tożsamość WP Toolkit i stan multisite
NIE SPRAWDZONO: Dostępność procesu/SSH/API i efektywne uprawnienia
NIE SPRAWDZONO: Stan przed zmianą, zgodność wersji i warunki wstępne
NIE SPRAWDZONO: Integralność i spójność kopii aplikacji
NIE SPRAWDZONO: Rezultat zmiany i kondycja witryny po rollbacku

## Zachowanie w przypadku przerwania
precondition_failed: Brak bieżącego zapisu; przerwij dalsze kroki.
known_failure: Przerwij; stop albo kompensacja zgodnie z zatwierdzoną polityką.
timeout_or_connection_loss: needs_recovery; wynik zapisu nieznany, bez retry i bez rollbacku mogącego ścigać wciąż działające polecenie.
rollback_conflict_or_error: rollback_failed; nie nadpisuj obcego stanu, zatrzymaj również starsze kompensacje.
sigint_sigterm: Przerwij i utrwal interrupted; nie rozpoczynaj kolejnych zapisów.
sigkill_or_power_loss: Pozostaje running/started w SQLite; kolejny plan tej domeny zostanie zablokowany do ręcznego uzgodnienia.
llm_failure: Nie wykonuj propozycji. Diagnoza reguł i wyjaśnienie planu nie wymagają LLM.

PASSED oznacza tylko wymienioną kontrolę statyczną, nie test zdrowia serwera. Polityka i procedura rollbacku są objęte SHA-256 planu.
