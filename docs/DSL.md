# DSL v1

Wejście: UTF-8 YAML lub JSON, do 512 KB, maksymalnie 200 reguł. Powtórzone klucze,
aliasy YAML, tagi Python, dodatkowe pola modeli i nieznane operatory są odrzucane.
Dozwolone są tylko wartości zgodne z JSON. Głębokość drzewa <=24, warunków <=12;
maksymalnie 30 000 węzłów dokumentu. Reguła zawiera 1–50 kroków, plan <=200 kroków.

```yaml
schema_version: 1
rules:
  - id: fpm_triage
    title: Diagnostyka PHP-FPM
    description: Objaw nie przesądza o przyczynie.
    severity: error
    enabled: true
    docs_refs: [plesk_docs.logs]
    when:
      error.pattern: AH01075
      config.php_handler: fpm
    then:
      steps:
        - verify:
            check: socket_exists
            path: "{{domain.php_fpm_socket}}"
        - suggest:
            text: "Sprawdź konfigurację {{domain.name}}."
            docs: [plesk_docs.logs]
```

`id` jest unikatowe i pasuje do `[a-z][a-z0-9_.-]{0,95}`. `title` ma domyślny
tekst, więc krótsze przykłady ze specyfikacji pozostają dopuszczalne.
`severity`: `info`, `warning`, `error`, `critical`.

## Warunki

Obiekt warunku jest koniunkcją swoich pól. `all` i `any` przyjmują 1–100
zagnieżdżonych warunków, `not` dokładnie jeden obiekt. Ścieżki: `domain`, `config`
(alias `plesk`), `wordpress` (alias `wp`), `error`, `events`, `observations`.
`domain.name` i `domain.php_fpm_socket` są przygotowanymi polami, nie dostępem
Python do obiektu. Atrybuty `__...__` są niedopuszczalne.

Wartość skalarna oznacza `eq`. Obiekt operatorów stosuje wszystkie porównania:

```yaml
when:
  all:
    - config.php_version: {version: ">=8.1,<8.4"}
    - wordpress.plugins.name: {contains: example-plugin}
    - observations.http_status: {gte: 500, lt: 600}
    - not:
        wordpress.multisite: true
```

Operatory: `eq`, `ne`, `in`, `not_in`, `contains`, `exists`, `gt`, `gte`, `lt`,
`lte`, `version` (składnia `packaging.SpecifierSet`, nie pełny SemVer).
Projekcja listy, np. `wordpress.plugins.name`, tworzy listę nazw. Dla operatorów
porządku/wielkości/wersji wystarcza jeden element; dla `not_in` wszystkie elementy
muszą być poza listą. `eq`/`ne` mogą porównywać całe listy, `contains` sprawdza
obecność elementu/podciągu/klucza. Pusta projekcja nie dowodzi braku błędu.
Brak pola nie spełnia nawet `ne` i `not_in`. `exists:false` jawnie sprawdza
brak/None; `not` jest logiczną negacją i może zanegować warunek niespełniony przez
brak danych. W krytycznych regułach jawnie wymagaj `exists:true`.

## Kroki

Dokładnie jedna operacja: `call_tool`, `verify` lub `suggest`. Argumenty `args`
są dozwolone tylko z `call_tool`. Schematy każdej operacji: `fixplesk tools list`.
Nazwana operacja nigdy nie przyjmuje ogólnego `command`, `shell`, kodu SQL/PHP
lub nazwy pliku wykonywalnego. `domain` i `instance_id` w argumentach są jedynie
kontrolą zgodności z inventory, nie możliwością zmiany celu.

`verify.check`: `socket_exists`, `path_exists`, `service_active`, `http_status`.
Ścieżka musi być równa zaufanej ścieżce celu; HTTP korzysta z jawnego `probe_url`.
`verify` to planowane sprawdzenie wykonywane wyłącznie podczas `apply --execute`.
`suggest.text` i `suggest.docs` są informacją, nie instrukcją dla powłoki.

Szablon `{{ dotted.path }}` podstawia tylko skalar. Cały szablon zachowuje typ
(np. `instance_id` pozostaje liczbą); w tekście następuje konwersja do ciągu.
Brak pola daje ostrzeżenie i pominięcie niedostępnych kroków tej instancji reguły.
Brak arytmetyki, funkcji, Jinja, pętli, regexów od użytkownika, `eval`/`exec`.

Kroki zachowują kolejność. Duplikaty tego samego kroku z powtarzających się
zdarzeń w jednej regule są redukowane. Kroki między różnymi regułami nie są
arbitralnie deduplikowane — mogłoby to zepsuć sekwencję maintenance/verify.

## Propozycje LLM

Walidacja to warunek konieczny, nie gwarancja poprawności. Propozycje zapisane
przez `--proposal-out` nie trafiają automatycznie do aktywnych reguł. Po
merytorycznym przeglądzie operator może użyć pliku przez `--rules`. Konwersja
propozycji do zaufanych reguł jest świadomą decyzją operatora; nie ma podpisanego
łańcucha pochodzenia, który uniemożliwiałby administratorowi ręczną zmianę `origin`.

## Kontrakty kroków 0.2.0

Step ma rationale (uzasadnienie), preconditions/postconditions (listy ReadCheck)
oraz manual_recovery (przeglądana procedura, nie wykonywany skrypt). ReadCheck ma
call_tool,args,expected_returncode, opcjonalnie stdout_equals i json_contains.
Narzędzie check musi być odczytowe; walidacja odbywa się przed pierwszym zapisem.
Plan wybiera failure_policy=stop albo rollback_verified i przy zmianach wymaga
inventory_digest. Polityka, kontrole i procedura są związane hash planu.

Reguły domyślne nadal zbierają przesłanki i podpowiadają, nie dodają automatycznie
ryzykownych zapisów. Plan mutacji bez warunków/procedury jest czytelnie zablokowany,
nie uzupełniany przez zgadywanie. Szczegóły i przykłady: RECOVERY.md oraz
examples/safe-run/. Wyjaśnienie można wygenerować bez modelu: fixplesk explain.
