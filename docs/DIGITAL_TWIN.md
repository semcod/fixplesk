# Digital twin: trzy odrębne warstwy

## 1. Repozytorium wskazane w zadaniu

https://github.com/uri-twin/uri-twin-plesk

Odczyt dokumentacji i kodu przez WWW: 2026-09-15. Repozytorium opisuje mapę usług,
zasobów i workflow; sam twin nie przechowuje sekretów i nie wykonuje komend.
README odróżnia podpisany baseline, obserwacje API oraz uprawnienia/kill switch
kontrolującej platformy. Nie jest to gotowy kontener z licencjonowanym Pleskiem.

`fixplesk.twin` to niezależny odczytowy adapter formatu `subactor.twin-fact/v1`
i trzech tras:

```
plesk://host/subscription/query/snapshot
plesk://host/site/query/docroot
plesk://host/dns/query/authority
```

Sprawdza typ, route, instance_id, wiek i SHA-256 payloadu; zwraca
`authority_change=none`, `signature_verified=false`. Nie implementuje resolvera
`src/map.mjs`, pobierania baseline z weryfikacją Ed25519 ani autoryzacji urirun.
Hash zapewnia kontrolę zgodności treści, nie autentyczność źródła. Obserwacja nie
zmienia inventory/ACL i nie jest podstawą automatycznego wykonania komendy.
Brak docroot pozostaje null, nie jest zgadywany z domeny. Nazwane klucze sekretów
są odrzucane; to nie gwarancja anonimizacji dowolnego tekstu w payloadzie.

```bash
fixplesk twin-export --snapshot snapshot.json --instance-id panel-lab --output fact.json
fixplesk twin-validate --fact fact.json --instance-id panel-lab
```

Przykładowy adapter Python buduje envelope według odczytanego kontraktu core 0.2.3.
Nie deklarujemy pełnej zgodności wszystkich edge-case serializacji liczb/Unicode
między JS/Python ani zgodności całego upstream resolvera.

Opcjonalne porównanie z konkretnym, przejrzanym checkoutem upstream:

```bash
bash scripts/verify_uri_twin.sh PELNY_40_ZNAKOWY_SHA_COMMITA
```

Wymaga sieci, git, Node 22+, npm oraz zainstalowanego fixplesk/PYTHONPATH=src.
Skrypt odrzuca gałąź `main` zamiast SHA, pobiera dokładny commit, uruchamia upstream
`npm test` oraz porównuje builder site/docroot JS z Python. `npm test` wykonuje
kod wybranego repozytorium — pin i jego przegląd są odpowiedzialnością operatora.
W tym środowisku test upstream nie był uruchomiony; nie podajemy fikcyjnego SHA
ani deklaracji zweryfikowanego podpisu. Wyniki własnego uruchomienia trafiają do
`test-results/uri-twin-contract.json` i `uri-twin-commit.txt`.

## 2. Stanowy symulator Plesk/WP (testy deterministyczne)

`lab/twin_server.py`: rzeczywisty lokalny HTTP, stan2tenantów alpha/beta, domeny,
subskrypcje, właściciele alice/bob, identyfikatory WP Toolkit, model pluginów,
maintenance, core, opcji i trzech ról użytkowników WP per instalacja.
To symulacja wybranych kontraktów, nie pełna implementacja REST/XML Pleska.

Interpretator przyjmuje tylko zamknięty zestaw argv i **nie uruchamia poleceń
systemowych z requestu**. Osobne tokeny tenantów wymuszają zakres także po stronie
serwera, niezależnie od konfiguracji klienta. Dane i hasła są wyłącznie syntetyczne.
Endpointy reset/state/command są laboratoryjne; nie instaluj ich na produkcji.

Fault injection: HTTP unhealthy, brak socketu, multisite, inna tożsamość WP Toolkit,
błąd przed/po zapisie, rozłączenie po efekcie, zmiana wersji w oknie kompensacji,
błąd rollbacku. Ten sam zestaw `tests/twin` działa z lokalnym serwerem albo z
`FIXPLESK_TWIN_URL` w Compose. Rejestrowane `lab.http_healthy` istnieje tylko w testach;
nie ma go w produkcyjnym rejestrze.

```bash
python -m pytest tests/twin -q
bash scripts/test_twin_docker.sh
```

Compose izoluje sieć, nie publikuje portów, nie montuje socketu Docker ani danych
produkcyjnych, wyłącza capabilities i używa read-only filesystem/tmpfs.
Obraz testów ma syntetyczne konta Unix alice/bob; HTTP twin symuluje ich kontrakty,
nie wykonuje SSH ani logowania do prawdziwego Pleska. Healthcheck/depends_on
`service_healthy` oddzielają uruchomienie procesu od gotowości do testu.

## 3. Rzeczywisty WordPress w Dockerze

`docker/compose.wordpress.yml`: oficjalne obrazy WordPress/PHP/WP-CLI + MariaDB,
z zamkniętą siecią i wyłącznie wolumenami laboratorium. Bootstrap zakłada admina,
redaktora, subskrybenta i lokalną wtyczkę `fixplesk-breaker`, która celowo zwraca 503.
Tu wykonywane są rzeczywiste komendy WP-CLI, żądania HTTP i eksport SQL.
Nie ma panelu/licencji Plesk ani prawdziwego WP Toolkit — ich kontrakty testuje twin.

```bash
bash scripts/test_wordpress_docker.sh
```

Pięć scenariuszy: rzeczywiste role, bezskutkowy dry-run, wyłączenie wadliwej wtyczki,
HTTP po błędnej zmianie i kompensacja, rzeczywisty zapis z symulowaną utratą
potwierdzenia. Sonda HTTP jest test-only; produkcyjne transporty nadal wymagają HTTPS.
Fixture resetuje tylko swój plugin, skrypt końcowy usuwa wolumeny laboratoryjne.
Uruchamiaj z kopii repozytorium bez danych produkcyjnych. Obrazy budowane `COPY .`
nie powinny zawierać prywatnego inventory, sekretów ani raportów.

`WORDPRESS_IMAGE`, `WP_CLI_IMAGE`, `MARIADB_IMAGE` pozwalają podać przejrzane obrazy
z `@sha256:...`. Domyślne tagi `wordpress:php8.3-apache`, `wordpress:cli-php8.3`,
`mariadb:11.4` są zmienne; ich nazwy sprawdzono w oficjalnym katalogu, ale nie
pobrano manifestów/digestów. Dla powtarzalnego CI przypnij wszystkie obrazy i zależności.
Tak samo bazowy Python w laboratorium można przypiąć build arg `PYTHON_IMAGE`.

## Dowody i ograniczenia

Faktyczne wykonanie: testy Python i stanowy twin HTTP bez Dockera.
Niewykonane tutaj: Docker build/compose, pięć testów prawdziwego WP, upstream npm,
instalacja/licencja Plesk, połączenie SSH, płatne żądanie modelu, pełny restore.
Nie utożsamiaj przygotowanego workflow CI z uruchomionym workflow.

Źródła (odczyt 2026-09-15):
https://github.com/uri-twin/uri-twin-plesk
https://raw.githubusercontent.com/uri-twin/uri-twin-plesk/main/src/index.mjs
https://raw.githubusercontent.com/uri-twin/uri-twin-plesk/main/catalog/query-routes.v1.json
https://docs.docker.com/compose/how-tos/startup-order/
https://raw.githubusercontent.com/docker-library/official-images/master/library/wordpress
https://raw.githubusercontent.com/docker-library/official-images/master/library/mariadb
https://developer.wordpress.org/cli/commands/plugin/get/
https://developer.wordpress.org/cli/commands/maintenance-mode/is-active/


## Dodatkowy model docroot 0.3.0

lab/docroot_twin.py utrzymuje parametr docroot, rewizję i syntetyczny dziennik w pamięci. Testuje obsługiwaną składnię, izolację tenantów, nieznany skutek zapisu i konflikt rollbacku. Nie uruchamia Pleska, PHP ani HTTP; nie jest pełnym emulatorem URI-twin. Profil docker/compose.offline.yml uruchamia tests/offline z network_mode: none. Budowanie wymaga zależności. Nowego profilu Docker tutaj nie uruchomiono. Istniejące scenariusze prawdziwego lokalnego HTTP twin pozostały w regresji.

## Demo jedną komendą (2026-09-16)

`scripts/demo_twin.sh` uruchamia `docker/compose.demo.yml`: kontener bliźniaka
(`Dockerfile.twin`, sieć wewnętrzna, read-only, cap_drop ALL) oraz kontener demo
(`Dockerfile.demo`, tylko zależności runtime), który wykonuje `scripts/demo_llm_twin.py`:
reset bliźniaka z wybraną usterką, offline diagnoza, podgląd dostawcy LLM, a po ustawieniu
`DEEPSEEK_API_KEY` lub `OPENROUTER_API_KEY` — jedna doradcza odpowiedź modelu.
Bez kluczy przepływ kończy się na diagnozie offline i podglądzie payloadu (kontrakt llm-preview).

```bash
DEEPSEEK_API_KEY=sk-... bash scripts/demo_twin.sh          # deepseek-flash (V4.1 Flash)
OPENROUTER_API_KEY=sk-or-... bash scripts/demo_twin.sh      # openrouter/z-ai/glm-5.3
bash scripts/demo_twin.sh                                   # tylko offline + preview
```

Wynik weryfikacji 2026-09-16: tests (744), offline-docker (187), twin-docker (pełny
pakiet w kontenerze), guard-docker (111), security-docker (102), real-wordpress (CI)
oraz demo_twin.sh — wszystkie zielone lokalnie i na GitHub Actions; raporty w
`test-results/` i `docs/validation*/`.
