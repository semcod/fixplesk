# fixplesk — docroot: plan bez LLM i bez wykonania

Status: proposal_only
To nie jest wykonywalny Plan fixplesk. Propozycja i odwrotna komenda są tekstem do przeglądu, nie instrukcją automatycznego apply. Dowody wejściowe nie zastępują autoryzacji ani odczytów live.

## Co zwalidowano statycznie
identity_confirmed: passed_supplied_evidence. Spójne zadeklarowane dane; test live niewykonany.
identity_fresh: passed_supplied_evidence. Spójne zadeklarowane dane; test live niewykonany.
current_value_confirmed: passed_supplied_evidence. Spójne zadeklarowane dane; test live niewykonany.
mount_healthy: passed_supplied_evidence. Spójne zadeklarowane dane; test live niewykonany.
object_type_supported: passed_supplied_evidence. Spójne zadeklarowane dane; test live niewykonany.
previous_root_in_scope: passed_supplied_evidence. Spójne zadeklarowane dane; test live niewykonany.
capability_verified: passed_supplied_evidence. Spójne zadeklarowane dane; test live niewykonany.
unique_candidate: passed_supplied_evidence. Spójne zadeklarowane dane; test live niewykonany.

## Kandydaci
```json
[
  {
    "path": "/var/www/vhosts/example.test/site/httpdocs",
    "relative_root": "site/httpdocs",
    "eligible": true,
    "reasons": [],
    "missing_markers": [],
    "config_location": "parent",
    "source": "SYNTHETIC metadata",
    "live_verified_by_fixplesk": false
  }
]
```

## Dlaczego
Minimalna zmiana mapowania jednej witryny do jednoznacznie wskazanej instalacji. Nie wymaga zgadywania wersji PHP, zmiany plików ani restartowania wspólnego FPM.

## Propozycja argv (NIE wykonano)
```json
[
  "plesk",
  "bin",
  "subdomain",
  "--update",
  "site",
  "-domain",
  "example.test",
  "-www-root",
  "site/httpdocs"
]
```

## Kroki operatora
1. Zachowaj przed zmianą poprzedni docroot, własne dyrektywy, metadane i odpowiednią kopię.
2. Ponów odczyty live w zatwierdzonym zakresie; w razie zmiany danych wygeneruj nowy plan.
3. Operator ocenia i ręcznie wykonuje tylko przedstawioną komendę, nie całe znalezione instrukcje.
4. Odczytaj docroot i aktywny vhost; sprawdź HTTPS, właściwą witrynę, wp-admin i nowe logi.
5. Nie restartuj PHP-FPM tylko dlatego, że zmieniono docroot. Przy rozbieżnym vhoście rozważ osobny plan diagnostyczny/regeneracji konkretnej domeny.

## Plan rollbacku
```json
{
  "kind": "manual_parameter_compensation",
  "automatic": false,
  "inverse_command_proposal": [
    "plesk",
    "bin",
    "subdomain",
    "--update",
    "site",
    "-domain",
    "example.test",
    "-www-root",
    "obsolete/httpdocs"
  ],
  "precondition": "Proces zakończony; pozytywna tożsamość i właściciel bez zmian; świeży odczyt docroot nadal równy planowanej wartości, bez obcej zmiany.",
  "verify": "Odczytaj odtworzony parametr i osobno oceń zdrowie HTTPS/WordPress. Poprzedni stan mógł być uszkodzony; odtworzenie parametru nie oznacza zdrowia.",
  "scope": "Wyłącznie parametr docroot; bez przenoszenia/usuwania plików i bez restore DB. Nie usuwa ewentualnych katalogów utworzonych przez Plesk."
}
```

## Brakujące walidacje live
Autentyczność deklaracji wejściowych i uprawnienia serwera
Stan realpath i plików w chwili przyszłego wykonania (TOCTOU)
Właściwy executable/transport, blokada, backup i zatwierdzenie operatora
Składnia wygenerowanego vhosta oraz wynik testu HTTPS i aplikacji

## Zachowanie przy awarii
precondition: STOP przed zapisem.
known_bad_result: Po zakończeniu procesu i odczycie porównawczym rozważ ręczną kompensację parametru.
timeout_or_disconnect: needs_recovery; wynik nieznany, brak ponowienia i brak cofania w ciemno.
rollback_conflict: STOP, nie nadpisuj nowszego stanu. Zachowaj oba odczyty.
