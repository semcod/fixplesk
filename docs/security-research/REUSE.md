# Narzędzia i realny status integracji — 0.4.0

Importer zapisanego formatu nie jest integracją live. Żadnych nowych zewnętrznych skanerów nie uruchomiono.

| Narzędzie | Rola | Status | Ograniczenia |
|---|---|---|---|
| Plesk WP Toolkit | Inventory WP i natywne informacje o lukach | `reuse_existing_tool` | W tej wersji brak nowego live adaptera security do Toolkit; sprawdzić dostępne CLI/API. Źródła: S30, S03. |
| Wordfence Intelligence v3 | Baza luk WordPress | `catalog_only` | Brak synchronizatora; token, warunki, notices i pełny feed; nie wysyłać konfiguracji hosta. Źródła: S01. |
| Patchstack | Threat intelligence / mitigations | `catalog_only` | Brak live adaptera; wirtualna poprawka nie usuwa kompromitacji. Źródła: S04. |
| WPScan API | Dodatkowe źródło luk WP | `catalog_only` | Nie mirrorować API do offline cache bez odrębnie uzgodnionych warunków. Źródła: S02. |
| Grype + Syft | SBOM i dopasowanie podatności | `offline_json_import` | Importer nie uruchamia skanera i nie potwierdza pochodzenia pakietu; nie wdraża VEX. Źródła: S06, S29. |
| Trivy | Skaner wersjonowanych pakietów | `offline_json_import` | Tylko import formatu SchemaVersion 2; żadnego pobierania binarek ani uruchamiania. Sprawdzić supply chain. Źródła: S05, S26. |
| MySQL Performance Schema / sys | Metryki i diagnostyka SQL | `catalog_only` | Dobór tabel i praw zależy od wersji; brak live połączeń w secops. Źródła: S09, S10, S28. |
| MariaDB | Natywna diagnostyka według silnika | `catalog_only` | InnoDB nie jest naprawiany przez REPAIR TABLE. Źródła: S11. |
| Percona Toolkit pt-query-digest | Grupowanie profili SQL | `catalog_only` | Analizować kopię logu lokalnie; nie archiwizować pełnego SQL w publicznym raporcie. Źródła: S12. |
| Postfix | Metadane kolejki i logi sesji SMTP | `offline_queue_summary` | Parser postqueue JSON wymaga wcześniej zapisanego pliku; nie dowodzi spamu ani tożsamości uwierzytelnienia. Źródła: S13, S14, S33. |
| Dovecot | Logowania i sesje skrzynki | `catalog_only` | Osobno SASL, IMAP, POP3 i webmail; nie włączać logowania haseł. Źródła: S15. |
| Plesk Outgoing Mail Control | Natywna obserwacja i selektywne limity | `catalog_only` | Nie obejmuje każdej ścieżki wysyłki; brak automatycznego kasowania lub restartu. Źródła: S14, S31. |
| Rspamd | Sygnały antyspamowe i reputacyjne | `catalog_only` | Sygnał scoringowy nie jest dowodem przejęcia konta; nie zmieniać integracji MTA w ciemno. Źródła: S32. |
| Wazuh | FIM, inventory, logi i podatności | `catalog_only` | Nie instalować całej platformy automatycznie. W tej wersji wymagane normalizowane dowody. Źródła: S17, S18. |
| osquery | Procesy, logi audytowe i połączenia | `catalog_only` | Konflikty backendów audytu i brak wcześniejszej telemetrii to luki pokrycia. Źródła: S16. |
| Falco | Zachowanie procesów w runtime | `catalog_only` | Odrębna instalacja sensorów; żaden alert samodzielnie nie powoduje kill. Źródła: S19. |
| YARA-X | Reguły plików i artefaktów | `catalog_only` | Skan na kopii z limitem zasobów. Dopasowanie sygnatury wymaga weryfikacji. Źródła: S20. |
| ClamAV | Skan malware | `catalog_only` | Nie usuwać automatycznie; timeout, niedostępny plik i przekroczony limit nie są wynikiem clean. Źródła: S21. |
| psutil | Snapshot procesów i połączeń | `catalog_only` | PID wymaga czasu startu/boot ID; nazwa procesu nie ustala jego roli. Źródła: S22. |
| WP-CLI checksums | Integralność znanych plików core | `catalog_only` | Brak checksums premium plugins nie oznacza malware; podejrzanego PHP nie uruchamiać jako root. Źródła: S23. |
