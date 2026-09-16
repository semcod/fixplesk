# Źródła bezpieczeństwa i diagnostyki baz danych

Sprawdzono 15 września 2026. To źródła pierwotne; nie dołączamy baz komercyjnych ani binarek.

## S01 — Wordfence Intelligence API v3

https://www.wordfence.com/help/wordfence-intelligence/v3-accessing-and-consuming-the-vulnerability-data-feed/

Bearer token; pełny feed; należy zachować referencje i notices. Nie jest to Wordfence CLI.

## S02 — WPScan API

https://wpscan.com/api/

Standardowa strona API zabrania cache i trwałego przechowywania; eksporty Enterprise wymagają własnych warunków. Nie dostarczamy kopii danych.

## S03 — Plesk change log

https://docs.plesk.com/release-notes/obsidian/change-log/

Plesk build/update i rozszerzenia oceniać oddzielnie; brak wpisu nie jest dowodem braku luki.

## S04 — Patchstack Threat Intelligence API

https://docs.patchstack.com/api-solutions/threat-intelligence-api/overview/

Źródło luk WordPress; osobno API, warunki dostępu, mitigations i wersja z poprawką.

## S05 — Trivy vulnerability sources

https://trivy.dev/docs/latest/guide/scanner/vulnerability/

Advisory producenta dystrybucji ogranicza fałszywe alarmy wynikające z backportów.

## S06 — Grype

https://github.com/anchore/grype

Skaner SBOM, systemów plików i obrazów; nie dowód aktywnego włamania.

## S07 — CISA KEV data

https://github.com/cisagov/kev-data

Lista potwierdzonego wykorzystania luk w świecie; nie świadczy o incydencie na danym hoście.

## S08 — FIRST EPSS FAQ

https://www.first.org/epss/faq

Predykcja eksploatacji w kolejnych 30 dniach, nie prawdopodobieństwo przejęcia konkretnego hosta.

## S09 — MySQL 8.4 data_lock_waits

https://dev.mysql.com/doc/refman/8.4/en/performance-schema-data-lock-waits-table.html

Relacje oczekujących i blokujących transakcji; wymaga dopasowania do wersji i praw odczytu.

## S10 — MySQL mysqlcheck

https://dev.mysql.com/doc/en/mysqlcheck.html

CHECK/REPAIR/OPTIMIZE/ANALYZE nie są bezkosztowym odczytem; InnoDB bez REPAIR TABLE.

## S11 — MariaDB REPAIR TABLE

https://mariadb.com/docs/server/reference/sql-statements/table-statements/repair-table

Obsługiwane silniki nie obejmują InnoDB; zachować kopię przed naprawą.

## S12 — Percona pt-query-digest

https://docs.percona.com/percona-toolkit/pt-query-digest.html

Analiza i grupowanie zapytań; surowe logi SQL pozostają danymi wrażliwymi.

## S13 — Plesk spam source identification

https://support.plesk.com/hc/en-us/articles/12377887555479-How-to-identify-spam-source-on-Plesk-for-Linux-Server

Rozróżnia źródło SMTP i skrypty. Opis KB nie upoważnia do restartu usług współdzielonych.

## S14 — Plesk Protection from Outbound Spam

https://docs.plesk.com/en-US/obsidian/administrator-guide/mail/protection-from-outbound-spam.71349/

Własne mechanizmy limitów z udokumentowanymi ograniczeniami; nie obejmują każdej drogi wysyłki.

## S15 — Dovecot 2.3 logging

https://doc.dovecot.org/2.3/admin_manual/logging/

Dokumentacja jest wersjonowana. Nie przenosić ustawień ani składni bez sprawdzenia wersji Dovecot.

## S16 — osquery process auditing

https://osquery.readthedocs.io/en/stable/deployment/process-auditing/

Telemetria procesów wymaga wcześniejszego włączenia i zgodnego backendu; snapshot pomija krótkie procesy.

## S17 — Wazuh vulnerability detection

https://documentation.wazuh.com/current/user-manual/capabilities/vulnerability-detection/index.html

Ponowne wykorzystanie istniejącego inventory i oceny podatności; osobna infrastruktura Wazuh.

## S18 — Wazuh file integrity monitoring

https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/index.html

Zmiana pliku jest sygnałem, nie automatycznym rozpoznaniem malware.

## S19 — Falco

https://falco.org/docs/

Detekcja zachowania runtime; wymaga dopasowanego sterownika i obserwowalności hosta.

## S20 — YARA-X

https://github.com/VirusTotal/yara-x

Silnik reguł, także binding Python; wynik zależy od jakości i wersji reguł. Brak automatycznego uploadu do VirusTotal.

## S21 — ClamAV scanning

https://docs.clamav.net/manual/Usage/Scanning.html

Skanowanie ograniczonego zakresu; nie używać automatycznego usuwania plików.

## S22 — psutil

https://psutil.io/

Odczyt procesów/połączeń i metryk; nie zastępuje historii zdarzeń EDR.

## S23 — WP-CLI core verify-checksums

https://developer.wordpress.org/cli/commands/core/verify-checksums/

Weryfikacja względem właściwej wersji i locale; nie certyfikuje całego WordPressa.

## S24 — NVD vulnerability API

https://nvd.nist.gov/developers/vulnerabilities

Ogólne metadane CVE/CPE; nie zastępować nimi advisory pakietu dystrybucji. W tym odczycie strona nie zwróciła treści szczegółowej.

## S25 — OSV documentation

https://google.github.io/osv.dev/

Źródła luk i identyfikacja ekosystemu; nie pełna baza dowolnych płatnych wtyczek WP ani całego Pleska.

## S26 — Aqua Trivy incident

https://www.aquasec.com/blog/trivy-supply-chain-attack-what-you-need-to-know/

Wydanie 0.69.4 i powiązane Actions opisano w incydencie 19 marca 2026. Przed uruchomieniem weryfikować pochodzenie narzędzia.

## S27 — Wordfence CLI lifecycle

https://github.com/wordfence/wordfence-cli

Repozytorium ogłasza koniec Free 14 października 2026 i brak nowych licencji. Nie rekomendujemy jako obowiązkowego nowego backendu.

## S28 — MySQL 8.4 EXPLAIN

https://dev.mysql.com/doc/refman/8.4/en/explain.html

EXPLAIN ANALYZE wykonuje zapytanie; nie jest statycznym dry-run.

## S29 — Grype result interpretation

https://oss.anchore.com/docs/guides/vulnerability/interpreting-results/

Zachować matchDetails, źródło i kontekst dopasowania w prywatnym surowym artefakcie.

## S30 — Plesk WP Toolkit

https://docs.plesk.com/en-US/obsidian/administrator-guide/website-management/wp-toolkit.73391/

Wykrywa znane luki z baz Patchstack i Wordfence; publicznego GUI nie utożsamiać z dowolnym API.

## S31 — Plesk outgoing reports

https://docs.plesk.com/en-US/obsidian/administrator-guide/mail/protection-from-outbound-spam/statistics-and-reports.73371/

Statystyka panelu nie zastępuje precyzyjnej osi czasu logów MTA.

## S32 — Rspamd

https://docs.rspamd.com/

Antyspam i polityki poczty. Integracja z istniejącym MTA wymaga osobnego projektu i zgody.

## S33 — Postfix postqueue manual source

https://raw.githubusercontent.com/vdukhovni/postfix/master/postfix/man/man1/postqueue.1

Dokumentacja formatu JSON kolejki; snapshot to nie historia dostaw. Sprawdzić lokalną wersję postqueue.

## S34 — Debian Security Tracker

https://security-team.debian.org/security_tracker.html

Status dotyczy pakietów Debiana; pakiety dodatkowe i zmodyfikowane wymagają odrębnej oceny.

## S35 — Ubuntu OVAL

https://documentation.ubuntu.com/security/security-updates/oval/

Dane maszynowe per wydanie Ubuntu. Nie mylić wersji upstream z wersją pakietu Ubuntu.

## S36 — Red Hat Security Data

https://access.redhat.com/security/data

Dane bezpieczeństwa producenta: CSAF/VEX i statusy produktów. Nie przenosić bezwarunkowo na dowolny fork dystrybucji.
