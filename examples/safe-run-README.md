# Przykład bez serwera

`safe-run/` zawiera syntetyczny plan i rzeczywisty wynik wyjaśnienia statycznego,
nie zapis wykonanej operacji. `llm-preview.json` jest rzeczywistym wynikiem granicy
prywatności na sztucznych danych; nic nie zostało wysłane do LLM.

Plan wygasa domyślnie po godzinie. Utwórz nowy przykład lokalnie:

```bash
PYTHONPATH=src python scripts/make_safe_example.py
chmod 600 examples/safe-run/config.toml
fixplesk --config examples/safe-run/config.toml explain --plan examples/safe-run/plan.json
```

Nie uruchamiaj `--execute` tego przykładu na rzeczywistym panelu. Zawiera fikcyjne
mapowanie instancji1 i domenu alpha.test. Potwierdzenie HTTP503 w opisie pochodzi
z definicji fixture, a nie z kontaktu tego skryptu z serwerem.
