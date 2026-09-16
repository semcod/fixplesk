"""Summarize executed evidence; never count skipped Docker tests as passed."""
from __future__ import annotations

import importlib.metadata
import json
import platform
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]

def main():
    path=ROOT/'docs/validation'
    suite=ET.parse(path/'pytest.xml').getroot().find('testsuite')
    attrs=suite.attrib
    tests=int(attrs['tests']); skipped=int(attrs['skipped']); failures=int(attrs['failures']); errors=int(attrs['errors'])
    passed=tests-skipped-failures-errors
    totals=json.loads((path/'coverage.json').read_text())['totals']
    cases=list(suite.findall('testcase'))
    twin_count=sum(c.attrib['classname'].startswith('tests.twin.') for c in cases)
    versions={}
    for name in ['pydantic','httpx','PyYAML','packaging','defusedxml','pytest','pytest-cov','setuptools','wheel']:
        try:
            versions[name]=importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            versions[name]='not_installed_as_separate_distribution'
    summary={'release':'fixplesk 0.2.0','timestamp':attrs['timestamp'],'python':platform.python_version(),
        'platform':platform.platform(),'pytest':{'collected':tests,'passed':passed,'failed':failures,'errors':errors,
        'skipped':skipped,'duration_seconds':float(attrs['time']),'synthetic_twin_tests':twin_count},
        'coverage':totals,'versions':versions,
        'docker':{'available':False,'build_executed':False,'compose_executed':False,'real_wordpress_tests_executed':False},
        'upstream_uri_twin':{'sources_reviewed':True,'npm_tests_executed':False,'signed_baseline_verified':False},
        'real_plesk_tested':False,'real_ssh_tested':False,'paid_llm_called':False,
        'full_backup_restore_tested':False,'ruff_executed':False}
    smoke_file=path/'wheel-smoke.json'
    if smoke_file.exists():
        summary['installed_wheel_smoke']=json.loads(smoke_file.read_text())
    (path/'summary.json').write_text(json.dumps(summary,ensure_ascii=False,indent=2)+'\n')
    text=f'''# Wyniki weryfikacji fixplesk 0.2.0

Data rzeczywistego uruchomienia: **{attrs['timestamp']}**. Środowisko: Linux,
Python **{platform.python_version()}**. Nie deklarujemy uruchomienia macierzy CI dla Pythona 3.11 i 3.12.

## Testy wykonane

**{passed} zaliczonych, {failures} nieudanych, {errors} błędów wykonania, {skipped} pominiętych.**
Zebrano {tests} testów. Czas pytest: {attrs['time']}s. **Pokrycie instrukcji Python:
{totals['percent_covered']:.2f}% ({totals['covered_lines']}/{totals['num_statements']}).**
To nie pokrycie wszystkich gałęzi ani dowód gotowości produkcyjnej.

Wśród zaliczonych są **{twin_count} scenariusze stanowego twin HTTP**:
Dwóch tenantów i trzy role WordPress, izolacja zakresów po obu stronach, brak efektów dry-run,
preflight/preconditions, udana zmiana i postcheck, cofanie odwrotną kolejnością,
błąd przed/po efekcie, utrata odpowiedzi po zapisie, konflikt wersji, nieudany rollback,
kill switch, zapis przerwania i kwarantanna, multisite i kontrolowane uzgodnienie.
Osobny test naprawdę zabija proces SIGKILL po zatwierdzonym wpisie journal i sprawdza
blokadę po ponownym otwarciu bazy. Nie zabija on prawdziwej komendy Plesk/WP.

Testy prywatności obejmują tryby strict/redacted, dane osobowe/sekrety w logach
oraz strukturach, HMAC per-request, brak niebezpiecznego fallbacku i obydwie ścieżki
wysyłki. HTTP i SDK dostawcy są atrapami, nie realnym API. Zachowano i uruchomiono
testy regresyjne pierwotnych kolektorów, DSL, transportów, zakresów i dodatków PHP.

Dodatkowo wykonano cztery scenariusze pokazowe przez rzeczywisty lokalny serwer HTTP,
z zapisanymi raportami: succeeded, compensated, needs_recovery i rollback_failed.
Stan drugiego tenanta pozostał niezmieniony. To osobne asercje demonstracji, nie
cztery dodatkowe testy doliczane do pytest. Raporty: twin-execution-examples.json.

## Inne wykonane kontrole

Sprawdzono składnię czterech plików PHP/PHTML, czterech skryptów Bash, skryptu Node oraz compileall
Python dla src/tests/lab/scripts. Parsowanie YAML obu Compose i obu workflow CI
zakończyło się poprawnie; to **nie** uruchomienie Docker Compose ani walidacja jego
modelu usług przez engine. Sprawdzono też brak portów hosta, privileged i docker.sock
w definicjach usług. Wyniki: validation/static-checks.json.

## Pominięte i niewykonane

Pięć skipów to **testy rzeczywistego WordPress + MariaDB w Dockerze**.
Docker CLI/daemon nie był dostępny. Nie wykonano budowania obrazów, compose up,
ani instalacji realnego WordPressa. Przygotowane profile i workflow nie są dowodem
ich wykonania. Uruchomienie na hoście z Dockerem:

```bash
bash scripts/test_twin_docker.sh
bash scripts/test_wordpress_docker.sh
```

Nie połączono się z rzeczywistym Pleskiem/WP Toolkit/SSH; nie wdrożono dodatków PHP
w panelu, nie wykonano płatnego żądania LLM ani pełnego restore kopii. Nie potwierdzono
podpisu Ed25519 upstream URI-twin i nie uruchomiono jego npm test (brak sieci w runtime).
Kod i dokumentacja wskazanego repozytorium zostały odczytane przez WWW.
Nie uruchomiono Ruff (brak modułu), audytu zależności ani niezależnego audytu bezpieczeństwa.
Nie gwarantujemy rozpoznania wszystkich danych osobowych w alternatywnym redacted.

## Powtarzanie testów lokalnie

```bash
python -m pip install -e '.[dev]'
python -m pytest -q --junitxml=docs/validation/pytest.xml \\
  --cov=fixplesk --cov-report=json:docs/validation/coverage.json
PYTHONPATH=src:. python scripts/run_twin_showcase.py
PYTHONPATH=src python scripts/write_validation_summary.py
```

Pełne dowody: validation/pytest.xml, pytest-output.txt, coverage.json, summary.json,
static-checks.json i twin-execution-examples.json. Skipped nie oznacza passed.
'''
    if smoke_file.exists():
        text+='''\n## Instalacja z wheel\n\nSprawdzono instalację lokalnego wheel w osobnym venv z już dostępnymi zależnościami\n(udostępnionymi przez plik .pth z istniejącego środowiska), poza katalogiem źródeł i bez PYTHONPATH. Nie była to sieciowa\ninstalacja zależności od zera. CLI --version/demo/rules/llm-preview/schematy/dry-run\nprzeszły smoke test; import wskazuje site-packages/fixplesk, nie kod źródłowy.\nWyniki poleceń są w validation/wheel-smoke.json.\n'''
    (ROOT/'docs/TESTING.md').write_text(text,encoding='utf-8')
    print(json.dumps(summary['pytest']))

if __name__=='__main__':
    main()
