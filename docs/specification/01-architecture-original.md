Najlepiej potraktować tę paczkę jako „silnik eksperta” osadzony w Plesk (rozszerzenie) + agent na poziomie WordPressa: zbiera maksymalnie dużo danych z kont admina/usera, normalizuje je, a decyzje podejmuje przez własny DSL (reguły) wspierany przez LLM przez LiteLLM + OpenRouter.[[docs.plesk](https://docs.plesk.com/en-US/obsidian/administrator-guide/website-management/wp-toolkit.73391/)][[plesk](https://www.plesk.com/kb/docs/plesk-extensions-basics/)][[pypi](https://pypi.org/project/litellm/)][[openrouter](https://openrouter.ai/docs/api_reference/overview)]

## Założenia i zakres danych

Paczkę warto zaprojektować tak, żeby:

- działała jako **rozszerzenie Plesk** z pełnym dostępem do danych serwera i kont (zgodnie z uprawnieniami admina i użytkowników).[[plesk](https://www.plesk.com/kb/docs/plesk-extensions-basics/)][[docs.plesk](https://docs.plesk.com/en-US/onyx/extensions-reference/files/Bootstrap.html)]
- używała wszystkich sensownych źródeł:
  - konfiguracje Plesk (domeny, subdomeny, vhosty, wersje PHP, ModSecurity, rozszerzenia, WP Toolkit).[[docs.plesk](https://docs.plesk.com/en-US/obsidian/administrator-guide/73383/)][[docs.plesk](https://docs.plesk.com/en-US/obsidian/administrator-guide/server-administration/monitoring-system-and-mail-server-logs.80012/)][[docs.plesk](https://docs.plesk.com/en-US/obsidian/administrator-guide/website-management/wp-toolkit.73391/)]
  - logi (Apache/nginx, PHP‑FPM, panel Plesk, WP Toolkit, systemowe).[[docs.plesk](https://docs.plesk.com/en-US/obsidian/administrator-guide/server-administration/monitoring-system-and-mail-server-logs.80012/)][[plesk](https://www.plesk.com/blog/product-technology/plesk-log-browser-tips-and-tricks/)]
  - dane WordPressa (wp-config.php, baza danych, lista wtyczek/motywów, wersje core, multi‑site).[[developer.wordpress](https://developer.wordpress.org/advanced-administration/wordpress/common-errors/)][[developer.wordpress](https://developer.wordpress.org/cli/commands/)]
  - narzędzia WP: WP‑CLI, WP Toolkit (instalacje, security scan, auto‑update, staging).[[developer.wordpress](https://developer.wordpress.org/cli/commands/)][[wordpress](https://wordpress.org/cli/)][[docs.plesk](https://docs.plesk.com/en-US/obsidian/administrator-guide/website-management/wp-toolkit.73391/)]

Całość musi działać per‑konto / per‑subskrypcja i nie wychodzić poza uprawnienia danego admina/usera (multi‑tenant).

## Architektura paczki

Proponowane główne moduły:

- **Collector** – zbiera dane z Plesk i WordPress.
- **Normalizer** – zamienia wszystko na standardowy model (DSL‑ready).
- **Rule Engine (DSL)** – interpretuje reguły diagnozy i akcji.
- **Tools Executor** – woła gotowe narzędzia (WP Toolkit, WP‑CLI, komendy Plesk) zamiast „kombinować” ręcznie.[[wordpress](https://wordpress.org/cli/)][[docs.plesk](https://docs.plesk.com/en-US/obsidian/administrator-guide/website-management/wp-toolkit.73391/)]
- **LLM Engine** – LiteLLM + OpenRouter do analizy korelacji, generowania propozycji reguł i planów naprawy.[[pypi](https://pypi.org/project/litellm/)][[openrouter](https://openrouter.ai/docs/api_reference/overview)][[docs.litellm](https://docs.litellm.ai/docs/)][[ithub.global.ssl.fastly](https://ithub.global.ssl.fastly.net/headroomlabs-ai/headroom-switchyard/blob/main/examples/experimental/litellm/README.md)]

Paczkę można zorganizować jako rozszerzenie Plesk (ZIP z meta‑informacją i katalogiem kodu), korzystające z Extensions API + WP Toolkit API.[[docs.plesk](https://docs.plesk.com/en-US/onyx/extensions-reference/files/Bootstrap.html)][[docs.plesk](https://docs.plesk.com/en-US/obsidian/administrator-guide/website-management/wp-toolkit.73391/)][[plesk](https://www.plesk.com/kb/docs/plesk-extensions-basics/)]

## Warstwa zbierania danych (Collector)

W ramach Plesk extension:

- **Plesk**:
  - odczyt listy subskrypcji, domen, subdomen, ich `document_root`, wersji PHP, ustawień ModSecurity, rozszerzeń.[[docs.plesk](https://docs.plesk.com/en-US/obsidian/administrator-guide/website-management/wp-toolkit.73391/)][[docs.plesk](https://docs.plesk.com/en-US/obsidian/administrator-guide/73383/)][[docs.plesk](https://docs.plesk.com/en-US/obsidian/administrator-guide/server-administration/monitoring-system-and-mail-server-logs.80012/)]
  - logi: przez Log Browser API / bezpośrednio z plików (`error_log`, `access_log`, `panel.log`, `wp-toolkit.log`).[[plesk](https://www.plesk.com/blog/product-technology/plesk-log-browser-tips-and-tricks/)][[docs.plesk](https://docs.plesk.com/en-US/obsidian/administrator-guide/server-administration/monitoring-system-and-mail-server-logs.80012/)]
- **WordPress**:
  - wykrycie instancji przez WP Toolkit (mapa: domena → ścieżka → instancja WP).[[support.plesk](https://support.plesk.com/hc/en-us/articles/12377061031063-WordPress-instances-marked-as-broken-in-Plesk-WP-Toolkit-has-found-WordPress-files-at-the-following-path)][[docs.plesk](https://docs.plesk.com/en-US/obsidian/administrator-guide/website-management/wp-toolkit.73391/)]
  - WP‑CLI z Plesk (np. `wp plugin list`, `wp theme list`, `wp core version`, `wp option get siteurl`).[[developer.wordpress](https://developer.wordpress.org/cli/commands/)][[wordpress](https://wordpress.org/cli/)]
  - odczyt podstawowych opcji (tryb debug, prefixy tabel, multi‑site) – bez nadmiernego grzebania w DB.[[wordpress](https://wordpress.org/documentation/article/faq-troubleshooting/)][[developer.wordpress](https://developer.wordpress.org/advanced-administration/wordpress/common-errors/)]

Collector powinien generować „snapshot” dla każdej instancji:

```
{
  "domain": "joanna.energiemam.pl",
  "plesk": {
    "php_version": "8.1",
    "php_handler": "fpm",
    "modsecurity_ruleset": "OWASP",
    "extensions": ["wp-toolkit", "imunify"]
  },
  "wordpress": {
    "core_version": "6.6.1",
    "plugins": [...],
    "themes": [...],
    "debug_mode": true
  },
  "logs": {
    "apache_errors": [...],
    "php_errors": [...],
    "wp_toolkit": [...]
  }
}
```

## Normalizacja i korelacje

Normalizer:

- zamienia surowe logi na znane **wzorce zdarzeń** (np. `AH01075`, `AH02454`, `ModSecurity: Output filter: Response body too large`, `PHP Fatal error`, `White Screen`).[[support.plesk](https://support.plesk.com/hc/en-us/articles/12377590069271-WordPress-website-shows-503-Service-Temporarily-Unavailable-on-Plesk-for-CentOS-7-AH01075-Error-dispatching-request-to)][[swiftlywp](https://swiftlywp.com/wordpress-white-screen-of-death-fix/)][[developer.wordpress](https://developer.wordpress.org/advanced-administration/wordpress/common-errors/)]
- normalizuje konfiguracje:
  - handler PHP (FPM/mod\_php),
  - wersja PHP vs wersja WordPress i pluginów,
  - tryb ModSecurity (Off / Detection only / On), zestaw reguł.[[docs.plesk](https://docs.plesk.com/en-US/obsidian/administrator-guide/server-administration/web-application-firewall-modsecurity.73383/)][[docs.plesk](https://docs.plesk.com/en-US/obsidian/administrator-guide/73383/)]

Silnik korelacji:

- patrzy na **zależności**: np. konkretna kombinacja wersji PHP + plugin + tryb FPM → znane błędy w KB Plesk / WP Common Errors.[[wpbeginner](https://www.wpbeginner.com/common-wordpress-errors-and-how-to-fix-them/)][[developer.wordpress](https://developer.wordpress.org/advanced-administration/wordpress/common-errors/)][[support.plesk](https://support.plesk.com/hc/en-us/articles/12377590069271-WordPress-website-shows-503-Service-Temporarily-Unavailable-on-Plesk-for-CentOS-7-AH01075-Error-dispatching-request-to)]
- buduje graf: instancja → konfiguracje → incydenty w logach → dostępne narzędzia (WP Toolkit / WP‑CLI / narzędzia Plesk).[[docs.plesk](https://docs.plesk.com/en-US/obsidian/administrator-guide/website-management/wp-toolkit.73391/)][[developer.wordpress](https://developer.wordpress.org/cli/commands/)]

## DSL do diagnozy i akcji

Potrzebny jest prosty, deklaratywny DSL, który opisuje:

- **Encje**: `Domain`, `WpInstance`, `Error`, `Tool`, `Config`.
- **Warunki** (`when`): błędy, stany, wersje, flagi.
- **Akcje** (`do`): „wołaj narzędzie”, „zaproponuj zmianę konfiguracji”, „wyświetl link do dokumentacji”.

Przykład DSL (np. YAML):

```
rules:
  - id: fix_503_php_fpm
    when:
      error.code: "503"
      error.pattern: "AH01075"
      config.php_handler: "fpm"
    then:
      steps:
        - call_tool: "plesk.restart_php_fpm"
        - verify:
            check: "socket_exists"
            path: "{{domain.php_fpm_socket}}"
        - suggest:
            text: "Sprawdź konfigurację docroot w Plesk dla {{domain.name}}"
            docs:
              - kb.plesk_503_ah01075
              - plesk_docs.logs
```

Inne reguły mogą dotyczyć:

- ModSecurity (`SecResponseBodyLimit`, wyłączanie reguły po ID).[[docs.plesk](https://docs.plesk.com/en-US/obsidian/administrator-guide/73383/)][[support.plesk](https://support.plesk.com/hc/en-us/articles/12377590069271-WordPress-website-shows-503-Service-Temporarily-Unavailable-on-Plesk-for-CentOS-7-AH01075-Error-dispatching-request-to)][[docs.plesk](https://docs.plesk.com/en-US/obsidian/administrator-guide/server-administration/web-application-firewall-modsecurity.73383/)]
- typowych błędów WordPress (baza, białe ekrany, permalinki).[[swiftlywp](https://swiftlywp.com/wordpress-white-screen-of-death-fix/)][[developer.wordpress](https://developer.wordpress.org/advanced-administration/wordpress/common-errors/)][[wordpress](https://wordpress.org/documentation/article/faq-troubleshooting/)]
- bezpieczeństwa (WP Toolkit security hardening, auto‑updates, block xmlrpc).[[plesk](https://www.plesk.com/wiki/wp-toolkit/)][[docs.plesk](https://docs.plesk.com/en-US/obsidian/administrator-guide/website-management/wp-toolkit.73391/)]

Silnik DSL:

- interpretuje reguły dla każdego snapshotu instancji,
- decyduje, jakie **gotowe narzędzia** należy uruchomić lub co zasugerować.

## Używanie gotowych narzędzi Plesk i WordPress

Moduł **Tools Executor** musi znać:

- komendy/akcje WP Toolkit (instalacja, aktualizacja, security scan, repair, clone, maintenance mode).[[plesk](https://www.plesk.com/extensions/wp-toolkit/)][[wplift](https://wplift.com/plesk-wordpress-toolkit/)][[docs.plesk](https://docs.plesk.com/en-US/obsidian/administrator-guide/website-management/wp-toolkit.73391/)]
- komendy WP‑CLI (update core, update plugins/themes, search‑replace, db check/repair, flush cache).[[wordpress](https://wordpress.org/cli/)][[developer.wordpress](https://developer.wordpress.org/cli/commands/)]
- narzędzia Plesk:
  - restart usług (php‑fpm, nginx, apache),
  - przełączanie wersji PHP,
  - przełączanie trybu ModSecurity (On/Detection only),
  - zarządzanie rozszerzeniami.[[docs.plesk](https://docs.plesk.com/en-US/obsidian/administrator-guide/server-administration/monitoring-system-and-mail-server-logs.80012/)][[docs.plesk](https://docs.plesk.com/en-US/obsidian/administrator-guide/server-administration/web-application-firewall-modsecurity.73383/)][[docs.plesk](https://docs.plesk.com/en-US/obsidian/administrator-guide/73383/)]

Reguła DSL nie robi „gołego” `systemctl`, tylko coś typu:

```
then:
  steps:
    - call_tool: "wp_toolkit.repair_instance"
      args:
        instance_id: "{{wp.instance_id}}"
    - call_tool: "wp_cli.plugin_update_all"
      args:
        domain: "{{domain.name}}"
    - call_tool: "plesk.modsecurity_switch_rule"
      args:
        domain: "{{domain.name}}"
        rule_id: 340003
        mode: "off"
```

Każda akcja jest zmapowana na bezpieczną operację w API Plesk/WP Toolkit/WP‑CLI.[[plesk](https://www.plesk.com/kb/docs/plesk-extensions-basics/)][[developer.wordpress](https://developer.wordpress.org/cli/commands/)][[docs.plesk](https://docs.plesk.com/en-US/obsidian/administrator-guide/website-management/wp-toolkit.73391/)]

## LLM + LiteLLM + OpenRouter w roli „mózgu”

LLM nie powinien wykonywać akcji bezpośrednio, tylko:

- **interpretować złożone korelacje**:
  - np. wiele błędów w różnych warstwach → zaproponować konkretny plan naprawy jako sekwencję DSL.
- **generować lub modyfikować reguły DSL**:
  - na podstawie nowych typów błędów, które pojawiły się w logach oraz nowych artykułów KB / dokumentacji.[[datacamp](https://www.datacamp.com/tutorial/litellm)][[pypi](https://pypi.org/project/litellm/)]
- **uzupełniać tekstowe rekomendacje** dla admina, np. „dlaczego ta akcja jest potrzebna, jakie ryzyka”.

Z LiteLLM:

- masz jednolity interfejs do OpenRouter (i innych providerów), korzystając z OpenAI‑kompatybilnego API.[[openrouter](https://openrouter.ai/docs/api_reference/overview)][[docs.litellm](https://docs.litellm.ai/docs/)][[ithub.global.ssl.fastly](https://ithub.global.ssl.fastly.net/headroomlabs-ai/headroom-switchyard/blob/main/examples/experimental/litellm/README.md)][[pypi](https://pypi.org/project/litellm/)]
- możesz definiować profile modeli (`fast`, `accurate`) w konfiguracji, jak w przykładach integracji.[[ithub.global.ssl.fastly](https://ithub.global.ssl.fastly.net/headroomlabs-ai/headroom-switchyard/blob/main/examples/experimental/litellm/README.md)][[docs.langchain](https://docs.langchain.com/oss/deepagents/code/providers)]

Przykład zapytania do LLM:

- wejście (messages):

```
[
  {"role": "system", "content": "Jesteś ekspertem Plesk+WordPress. Generujesz reguły DSL zgodne ze specyfikacją."},
  {"role": "user", "content": "Oto snapshot instancji i logi... Wygeneruj reguły DSL diagnozy i naprawy."}
]
```

LLM zwraca fragment DSL, który silnik **waliduje** i dopiero zapisuje (np. po akceptacji admina).

## Bezpieczeństwo i granice

Przy tak szerokim dostępie do danych:

- wszystkie destrukcyjne akcje (`restart`, `update`, `disable rule`, `delete`) powinny mieć:
  - tryb **dry‑run** (pokazanie co się stanie),
  - opcjonalne potwierdzenie admina.
- paczka musi respektować podział:
  - admin globalny (wszystkie subskrypcje),
  - user (tylko własne domeny).[[plesk](https://www.plesk.com/kb/docs/plesk-extensions-basics/)]
- LLM nie może „sam” wykonywać komend – wszystko idzie przez warstwę DSL + Tools Executor, który wie, co jest dozwolone.

---

Jeśli chcesz, w kolejnym kroku mogę zaproponować konkretną mini‑specyfikację DSL (pełną gramatykę + kilka przykładowych reguł dla ModSecurity, 503/AH01075, białych ekranów WP) albo szkic katalogu paczki (`setup.cfg`, `pyproject.toml`, podstawowe moduły).