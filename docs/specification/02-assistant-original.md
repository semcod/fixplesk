Proponuję paczkę Python, która działa jako „asystent naprawczy” dla Plesk + WordPress: przy pierwszym uruchomieniu zbiera konfigurację (klucze API, preferencje), a potem łączy logi/błędy z dokumentacją online i modelem LLM przez LiteLLM + OpenRouter.[[pypi](https://pypi.org/project/litellm/)][[docs.litellm](https://docs.litellm.ai/docs/)][[openrouter](https://openrouter.ai/docs/api_reference/overview)][[ithub.global.ssl.fastly](https://ithub.global.ssl.fastly.net/headroomlabs-ai/headroom-switchyard/blob/main/examples/experimental/litellm/README.md)]

## Cel i ogólny pomysł

- Paczka: np. `plesk_wp_fixassistant`
- Zadanie:
  - analizować logi (Apache/nginx/PHP‑FPM, Plesk, WordPress),
  - kojarzyć je z bazą znanych problemów (KB Plesk, dokumentacja WP, blogi),
  - zadawać pytania do LLM (przez LiteLLM z backendem OpenRouter) o konkretne kroki naprawy, dopasowane do danej instalacji.[[docs.litellm](https://docs.litellm.ai/docs/)][[openrouter](https://openrouter.ai/docs/api_reference/overview)][[pypi](https://pypi.org/project/litellm/)]

## Struktura paczki

Proponowana struktura:

- `plesk_wp_fixassistant/`
  - `__init__.py`
  - `config.py` – obsługa pierwszej konfiguracji i plików konfiguracyjnych.
  - `sources.py` – katalog źródeł online (linki, bazy wiedzy) i funkcje do ich pobierania.
  - `litellm_client.py` – integracja z LiteLLM + OpenRouter.
  - `diagnostics.py` – parsowanie logów, rozpoznawanie wzorców błędów.
  - `playbooks.py` – szablony „scenariuszy naprawy” (np. 503 + AH01075 → sprawdź php‑fpm, ścieżki, ModSecurity).
  - `cli.py` – interfejs wiersza poleceń (np. komenda `plesk-wp-fix run`).
  - `models/` – pliki YAML/JSON z definicjami źródeł i reguł.

Taka separacja pozwala łatwo rozwijać narzędzie: aktualizujesz tylko `sources.yml` / `playbooks.yml`, a logika CLI i LiteLLM zostaje.

## Katalog źródeł online (links + bazy)

W `models/sources.yml` możesz trzymać uporządkowaną listę:

- Dokumentacja Plesk (WP Toolkit, ModSecurity, logi, rozszerzenia).[[docs.plesk](https://docs.plesk.com/en-US/obsidian/administrator-guide/website-management/wp-toolkit.73391/)][[docs.plesk](https://docs.plesk.com/en-US/obsidian/administrator-guide/73383/)][[docs.plesk](https://docs.plesk.com/en-US/obsidian/administrator-guide/server-administration/monitoring-system-and-mail-server-logs.80012/)]
- KB Plesk (typowe błędy 503/AH01075, problemy z WP Toolkit, ModSecurity, PHP‑FPM).[[support.plesk](https://support.plesk.com/hc/en-us/articles/12377590069271-WordPress-website-shows-503-Service-Temporarily-Unavailable-on-Plesk-for-CentOS-7-AH01075-Error-dispatching-request-to)][[support.plesk](https://support.plesk.com/hc/en-us/articles/12377061031063-WordPress-instances-marked-as-broken-in-Plesk-WP-Toolkit-has-found-WordPress-files-at-the-following-path)]
- Dokumentacja WordPress (Common Errors, FAQ Troubleshooting).[[developer.wordpress](https://developer.wordpress.org/advanced-administration/wordpress/common-errors/)][[wordpress](https://wordpress.org/documentation/article/faq-troubleshooting/)]
- Dokumentacja WP‑CLI (komendy naprawcze dla WP).[[developer.wordpress](https://developer.wordpress.org/cli/commands/)][[wordpress](https://wordpress.org/cli/)]
- Blogi i poradniki (Plesk Debugging, Plesk Log Browser, white screen triage).[[plesk](https://www.plesk.com/blog/various/debugging-in-wordpress-explained/)][[plesk](https://www.plesk.com/blog/product-technology/plesk-log-browser-tips-and-tricks/)][[swiftlywp](https://swiftlywp.com/wordpress-white-screen-of-death-fix/)][[wpbeginner](https://www.wpbeginner.com/common-wordpress-errors-and-how-to-fix-them/)]

Struktura przykładowego `sources.yml`:

```
plesk_docs:
  wp_toolkit:
    url: https://docs.plesk.com/en-US/obsidian/administrator-guide/website-management/wp-toolkit.73391/
    tags: [wordpress, plesk, management]
  modsecurity:
    url: https://docs.plesk.com/en-US/obsidian/administrator-guide/server-administration/web-application-firewall-modsecurity.73383/
    tags: [security, waf]

wordpress_docs:
  common_errors:
    url: https://developer.wordpress.org/advanced-administration/wordpress/common-errors/
    tags: [wordpress, errors]

kb:
  plesk_503_ah01075:
    url: https://support.plesk.com/...
    tags: [plesk, 503, php-fpm]
```

Narzędzie może na tej podstawie:

- podpowiadać użytkownikowi odpowiednie linki,
- przekazywać do LLM kontekst: „problem = AH01075 / 503; dostępne źródła: X,Y,Z; wygeneruj instrukcję naprawy korzystając z tych źródeł”.

## Integracja LiteLLM + OpenRouter

LiteLLM daje jednolity interfejs do wielu LLM (OpenAI, Anthropic, Gemini itd.) i może działać jako Python SDK bez dodatkowego proxy.[[deepwiki](https://deepwiki.com/BerriAI/litellm/2-core-sdk)][[pypi](https://pypi.org/project/litellm/)][[docs.litellm](https://docs.litellm.ai/docs/)]
OpenRouter udostępnia endpoint `/api/v1/chat/completions` kompatybilny ze stylem OpenAI, który LiteLLM potrafi obsłużyć przez konfigurację odpowiedniego providera/klienta.[[openrouter](https://openrouter.ai/docs/api_reference/overview)][[ithub.global.ssl.fastly](https://ithub.global.ssl.fastly.net/headroomlabs-ai/headroom-switchyard/blob/main/examples/experimental/litellm/README.md)][[openrouter](https://openrouter.ai/docs/quickstart)]

W module `litellm_client.py`:

- konfigurujesz LiteLLM z kluczem OpenRouter (np. `OPENROUTER_API_KEY` w środowisku).[[ithub.global.ssl.fastly](https://ithub.global.ssl.fastly.net/headroomlabs-ai/headroom-switchyard/blob/main/examples/experimental/litellm/README.md)][[openrouter](https://openrouter.dev/docs)]
- tworzysz prostą funkcję:

```
import os
import litellm  # użycie core SDK [web:36]

OPENROUTER_API_KEY = os.getenv("OPENROUTER_API_KEY")

def ask_llm(messages, model="openrouter/gpt-4o-like"):
    # model alias według konfiguracji LiteLLM / OpenRouter [web:31][web:41]
    response = litellm.completion(
        model=model,
        messages=messages,
        api_key=OPENROUTER_API_KEY,
        base_url="https://openrouter.dev/api/v1"  # lub .ai zależnie od API [web:34][web:43]
    )
    return response.choices[0].message["content"]
```

Dodatkowo można:

- trzymać mapę aliasów modeli (np. `fast`, `strong`) jak w przykładach integracji LiteLLM+OpenRouter, gdzie `fast` → jeden model, `strong` → inny.[[docs.langchain](https://docs.langchain.com/oss/deepagents/code/providers)][[ithub.global.ssl.fastly](https://ithub.global.ssl.fastly.net/headroomlabs-ai/headroom-switchyard/blob/main/examples/experimental/litellm/README.md)]
- liczyć koszty/tokeny, robić fallback na inne modele, co LiteLLM wspiera.[[datacamp](https://www.datacamp.com/tutorial/litellm)][[deepwiki](https://deepwiki.com/BerriAI/litellm/2-core-sdk)]

## Konfiguracja przy pierwszym użyciu (wizard)

Przy pierwszym wywołaniu `plesk-wp-fix`:

1. Sprawdzasz, czy istnieje plik konfiguracyjny, np. `~/.plesk_wp_fixassistant/config.toml`.
2. Jeśli nie: uruchamiasz prosty wizard w CLI:
   - pytania o:
     - `OPENROUTER_API_KEY` (pobierany z konta OpenRouter).[[openrouter](https://openrouter.ai/docs/quickstart)][[openrouter](https://openrouter.dev/docs)]
     - preferowany „profil” modeli: `fast` vs `accurate` (do mapowania aliasów).[[ithub.global.ssl.fastly](https://ithub.global.ssl.fastly.net/headroomlabs-ai/headroom-switchyard/blob/main/examples/experimental/litellm/README.md)][[docs.langchain](https://docs.langchain.com/oss/deepagents/code/providers)]
     - lokalizację logów (ścieżki do katalogów Plesk/WordPress).
     - język odpowiedzi (np. PL/EN).
   - zapisujesz config w pliku TOML/YAML + ustawiasz zmienne środowiskowe (lub używasz np. `python-dotenv`).[[datacamp](https://www.datacamp.com/tutorial/litellm)]

Konfig może wyglądać tak:

```
[llm]
provider = "openrouter"
api_key_env = "OPENROUTER_API_KEY"
default_model = "openrouter/gpt-4o-like"
profile = "accurate"

[paths]
plesk_logs = "/var/log/plesk/"
vhosts_root = "/var/www/vhosts/"
```

Przy kolejnych uruchomieniach:

- wczytujesz config,
- jeśli czegoś brakuje (np. brak klucza w env), robisz „partial wizard” tylko dla brakujących elementów.

## Moduł diagnostyczny i playbooki

### diagnostics.py

- Funkcje do parsowania logów:
  - Apache/nginx (`error_log`, `access_log`),
  - PHP‑FPM,
  - logi Plesk (panel, WP Toolkit).[[docs.plesk](https://docs.plesk.com/en-US/obsidian/administrator-guide/server-administration/monitoring-system-and-mail-server-logs.80012/)][[plesk](https://www.plesk.com/blog/product-technology/plesk-log-browser-tips-and-tricks/)]
- Rozpoznawanie wzorców:
  - regexy typu `AH01075`, `AH02454`, `ModSecurity: Output filter: Response body too large`, `503 Service Temporarily Unavailable`, `PHP Fatal error` itd.[[swiftlywp](https://swiftlywp.com/wordpress-white-screen-of-death-fix/)][[support.plesk](https://support.plesk.com/hc/en-us/articles/12377590069271-WordPress-website-shows-503-Service-Temporarily-Unavailable-on-Plesk-for-CentOS-7-AH01075-Error-dispatching-request-to)][[developer.wordpress](https://developer.wordpress.org/advanced-administration/wordpress/common-errors/)]

### playbooks.py

- Zawiera „reguły” w formie danych:

```
- pattern: "AH01075"
  context: "apache"
  description: "Błąd proxy_fcgi: problem z PHP-FPM / backendem"
  steps:
    - "Sprawdź, czy socket php-fpm istnieje"
    - "Sprawdź konfigurację vhost w Plesk (paths)"
    - "Zrestartuj usługę plesk-php-fpm"
  docs_refs:
    - kb.plesk_503_ah01075
    - plesk_docs.modsecurity
```

- Narzędzie:
  - najpierw wybiera pasujące playbooki do wykrytych błędów,
  - potem przekazuje te playbooki jako „szkic” do LLM: „zrób z tego konkretną, krok po kroku instrukcję dla danego systemu (np. Debian + Plesk Obsidian)”.

## CLI – jak wygląda użycie

Przykładowy workflow użytkownika:

- Pierwsze uruchomienie:

```
plesk-wp-fix init
# wizard pyta o OPENROUTER_API_KEY, ścieżki, język
```

- Analiza konkretnego vhosta:

```
plesk-wp-fix diagnose --domain joanna.energiemam.pl
# narzędzie:
# - znajduje odpowiednie logi
# - rozpoznaje błędy
# - ściąga/konsultuje źródła z sources.yml
# - woła LLM przez LiteLLM+OpenRouter z kontekstem
# - drukuje instrukcje + linki do dokumentacji
```

Możesz też dodać tryb „batch”:

```
plesk-wp-fix scan-all --limit 10
# przegląda ostatnie błędy dla wszystkich domen i generuje raport
```

## Dlaczego LiteLLM + OpenRouter

- LiteLLM zapewnia spójny interfejs OpenAI‑kompatybilny do ponad 100 modeli (w tym OpenRouter jako router).[[pypi](https://pypi.org/project/litellm/)][[docs.litellm](https://docs.litellm.ai/docs/)][[deepwiki](https://deepwiki.com/BerriAI/litellm/2-core-sdk)][[docs.langchain](https://docs.langchain.com/oss/deepagents/code/providers)]
- OpenRouter daje dostęp do wielu modeli różnych dostawców przez jedno API, z prostym endpointem `/api/v1/chat/completions`.[[openrouter](https://openrouter.dev/docs)][[openrouter](https://openrouter.ai/docs/api_reference/overview)][[openrouter](https://openrouter.ai/docs/quickstart)]
- Przykłady integracji (np. Switchyard + LiteLLM + OpenRouter) pokazują, że aliasy modeli (`fast`, `strong`) i użycie `OPENROUTER_API_KEY` przez `.env` są standardowym wzorcem – możesz go bezpośrednio skopiować do swojego narzędzia.[[ithub.global.ssl.fastly](https://ithub.global.ssl.fastly.net/headroomlabs-ai/headroom-switchyard/blob/main/examples/experimental/litellm/README.md)]

Jeśli chcesz, mogę w kolejnym kroku rozpisać konkretny szkic kodu paczki (struktura plików + kilka funkcji startowych) albo zaproponować format `config.toml` i `sources.yml` gotowy do zaimplementowania.