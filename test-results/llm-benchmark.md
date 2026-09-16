# LLM advisory benchmark

| engine | runs | ok | latency mean/max [s] | prompt tok | completion tok | reported $ | est. $ |
|---|---|---|---|---|---|---|---|
| deepseek-v4.1-flash-direct | 5 | 0 | None/None | 0 | 0 | None | 0.0 |
| deepseek-v4-pro-direct | 5 | 0 | None/None | 0 | 0 | None | 0.0 |

## Single runs

| engine | scenario | ok | latency [s] | usage | error |
|---|---|---|---|---|---|
| deepseek-v4.1-flash-direct | example-deepseek | False | 1.133 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: deepseek-flash: DeepSeekAPIError/HTTP_402/insufficient_balance |
| deepseek-v4.1-flash-direct | example-offline | False | 0.879 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: deepseek-flash: DeepSeekAPIError/HTTP_402/insufficient_balance |
| deepseek-v4.1-flash-direct | twin-healthy | False | 0.966 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: deepseek-flash: DeepSeekAPIError/HTTP_402/insufficient_balance |
| deepseek-v4.1-flash-direct | twin-multisite | False | 1.036 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: deepseek-flash: DeepSeekAPIError/HTTP_402/insufficient_balance |
| deepseek-v4.1-flash-direct | twin-http_failure | False | 0.922 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: deepseek-flash: DeepSeekAPIError/HTTP_402/insufficient_balance |
| deepseek-v4-pro-direct | example-deepseek | False | 1.159 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: deepseek-v4-pro: DeepSeekAPIError/HTTP_402/insufficient_balance |
| deepseek-v4-pro-direct | example-offline | False | 1.203 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: deepseek-v4-pro: DeepSeekAPIError/HTTP_402/insufficient_balance |
| deepseek-v4-pro-direct | twin-healthy | False | 0.945 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: deepseek-v4-pro: DeepSeekAPIError/HTTP_402/insufficient_balance |
| deepseek-v4-pro-direct | twin-multisite | False | 0.888 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: deepseek-v4-pro: DeepSeekAPIError/HTTP_402/insufficient_balance |
| deepseek-v4-pro-direct | twin-http_failure | False | 0.927 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: deepseek-v4-pro: DeepSeekAPIError/HTTP_402/insufficient_balance |
