# LLM advisory benchmark

| engine | runs | ok | latency mean/max [s] | prompt tok | completion tok | reported $ | est. $ |
|---|---|---|---|---|---|---|---|
| deepseek-v4.1-flash-direct | 15 | 1 | 9.357/9.357 | 7901 | 1567 | None | 0.002125 |
| deepseek-v4-pro-direct | 15 | 9 | 40.083/58.153 | 73091 | 23414 | None | 0.19187 |

## Single runs

| engine | scenario | ok | latency [s] | usage | error |
|---|---|---|---|---|---|
| deepseek-v4.1-flash-direct | example-deepseek | False | 18.856 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: deepseek-flash: ValidationError |
| deepseek-v4.1-flash-direct | example-deepseek | False | 19.51 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: deepseek-flash: ValidationError |
| deepseek-v4.1-flash-direct | example-deepseek | True | 9.357 | 7901/1567 |  |
| deepseek-v4.1-flash-direct | example-offline | False | 19.273 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: deepseek-flash: ValidationError |
| deepseek-v4.1-flash-direct | example-offline | False | 19.297 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: deepseek-flash: ValidationError |
| deepseek-v4.1-flash-direct | example-offline | False | 26.634 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: deepseek-flash: ValidationError |
| deepseek-v4.1-flash-direct | twin-healthy | False | 22.375 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: deepseek-flash: ValidationError |
| deepseek-v4.1-flash-direct | twin-healthy | False | 19.115 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: deepseek-flash: ValidationError |
| deepseek-v4.1-flash-direct | twin-healthy | False | 20.205 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: deepseek-flash: ValidationError |
| deepseek-v4.1-flash-direct | twin-multisite | False | 36.494 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: deepseek-flash: ValidationError |
| deepseek-v4.1-flash-direct | twin-multisite | False | 25.488 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: deepseek-flash: ValidationError |
| deepseek-v4.1-flash-direct | twin-multisite | False | 32.342 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: deepseek-flash: ValidationError |
| deepseek-v4.1-flash-direct | twin-http_failure | False | 22.933 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: deepseek-flash: ValidationError |
| deepseek-v4.1-flash-direct | twin-http_failure | False | 24.403 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: deepseek-flash: ValidationError |
| deepseek-v4.1-flash-direct | twin-http_failure | False | 25.653 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: deepseek-flash: ValidationError |
| deepseek-v4-pro-direct | example-deepseek | True | 28.737 | 7953/1780 |  |
| deepseek-v4-pro-direct | example-deepseek | False | 77.713 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: deepseek-v4-pro: ValidationError |
| deepseek-v4-pro-direct | example-deepseek | True | 14.829 | 7952/867 |  |
| deepseek-v4-pro-direct | example-offline | False | 68.464 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: deepseek-v4-pro: RuleError |
| deepseek-v4-pro-direct | example-offline | True | 58.153 | 8090/3723 |  |
| deepseek-v4-pro-direct | example-offline | True | 28.646 | 8088/1801 |  |
| deepseek-v4-pro-direct | twin-healthy | False | 85.602 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: deepseek-v4-pro: RuleError |
| deepseek-v4-pro-direct | twin-healthy | True | 49.067 | 8199/3027 |  |
| deepseek-v4-pro-direct | twin-healthy | True | 35.685 | 8203/2392 |  |
| deepseek-v4-pro-direct | twin-multisite | False | 77.825 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: deepseek-v4-pro: ValidationError |
| deepseek-v4-pro-direct | twin-multisite | True | 49.106 | 8204/3251 |  |
| deepseek-v4-pro-direct | twin-multisite | True | 40.165 | 8200/2787 |  |
| deepseek-v4-pro-direct | twin-http_failure | False | 79.823 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: deepseek-v4-pro: ValidationError |
| deepseek-v4-pro-direct | twin-http_failure | True | 56.357 | 8202/3786 |  |
| deepseek-v4-pro-direct | twin-http_failure | False | 97.252 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: deepseek-v4-pro: ValidationError |
