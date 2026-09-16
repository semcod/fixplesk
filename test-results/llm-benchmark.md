# LLM advisory benchmark

| engine | runs | ok | latency mean/max [s] | prompt tok | completion tok | reported $ | est. $ |
|---|---|---|---|---|---|---|---|
| deepseek-v4.1-flash-direct | 10 | 3 | 21.834/23.773 | 24676 | 13077 | None | 0.011548 |
| deepseek-v4-pro-direct | 10 | 9 | 47.45/64.073 | 73765 | 43287 | None | 0.256542 |
| zai-glm-5.3-direct | 10 | 6 | 157.065/199.37 | 47082 | 44634 | None | 0.262304 |
| zai-glm-5.3-flash-direct | 10 | 3 | 258.946/305.886 | 23699 | 30443 | None | 0.011266 |

## Single runs

| engine | scenario | ok | latency [s] | usage | error |
|---|---|---|---|---|---|
| deepseek-v4.1-flash-direct | example-deepseek | False | 18.923 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: deepseek-flash: RuleError |
| deepseek-v4.1-flash-direct | example-deepseek | False | 15.859 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: deepseek-flash: ValidationError |
| deepseek-v4.1-flash-direct | example-offline | False | 19.455 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: deepseek-flash: RuleError |
| deepseek-v4.1-flash-direct | example-offline | False | 21.625 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: deepseek-flash: RuleError |
| deepseek-v4.1-flash-direct | twin-healthy | True | 19.007 | 8226/3844 |  |
| deepseek-v4.1-flash-direct | twin-healthy | False | 22.61 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: deepseek-flash: ValidationError |
| deepseek-v4.1-flash-direct | twin-multisite | True | 23.773 | 8226/4996 |  |
| deepseek-v4.1-flash-direct | twin-multisite | True | 22.722 | 8224/4237 |  |
| deepseek-v4.1-flash-direct | twin-http_failure | False | 21.502 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: deepseek-flash: RuleError |
| deepseek-v4.1-flash-direct | twin-http_failure | False | 23.074 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: deepseek-flash: ValidationError |
| deepseek-v4-pro-direct | example-deepseek | True | 33.37 | 8029/3244 |  |
| deepseek-v4-pro-direct | example-deepseek | True | 30.235 | 8031/2902 |  |
| deepseek-v4-pro-direct | example-offline | True | 48.792 | 8165/4892 |  |
| deepseek-v4-pro-direct | example-offline | True | 30.715 | 8165/2797 |  |
| deepseek-v4-pro-direct | twin-healthy | True | 64.073 | 8282/6775 |  |
| deepseek-v4-pro-direct | twin-healthy | False | 54.065 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: deepseek-v4-pro: ValidationError |
| deepseek-v4-pro-direct | twin-multisite | True | 49.6 | 8267/5084 |  |
| deepseek-v4-pro-direct | twin-multisite | True | 46.421 | 8275/4509 |  |
| deepseek-v4-pro-direct | twin-http_failure | True | 63.922 | 8272/6925 |  |
| deepseek-v4-pro-direct | twin-http_failure | True | 59.923 | 8279/6159 |  |
| zai-glm-5.3-direct | example-deepseek | True | 130.283 | 7721/6156 |  |
| zai-glm-5.3-direct | example-deepseek | True | 130.921 | 7722/6485 |  |
| zai-glm-5.3-direct | example-offline | False | 169.312 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: glm-5.3: ValidationError |
| zai-glm-5.3-direct | example-offline | True | 139.269 | 7829/6299 |  |
| zai-glm-5.3-direct | twin-healthy | True | 164.297 | 7936/6798 |  |
| zai-glm-5.3-direct | twin-healthy | False | 183.551 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: glm-5.3: ValidationError |
| zai-glm-5.3-direct | twin-multisite | True | 178.249 | 7935/8512 |  |
| zai-glm-5.3-direct | twin-multisite | True | 199.37 | 7939/10384 |  |
| zai-glm-5.3-direct | twin-http_failure | False | 144.249 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: glm-5.3: RuleError |
| zai-glm-5.3-direct | twin-http_failure | False | 141.7 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: glm-5.3: ValidationError |
| zai-glm-5.3-flash-direct | example-deepseek | False | 167.307 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: glm-5.3-flash: ValidationError |
| zai-glm-5.3-flash-direct | example-deepseek | False | 182.828 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: glm-5.3-flash: ValidationError |
| zai-glm-5.3-flash-direct | example-offline | False | 279.73 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: glm-5.3-flash: ValidationError |
| zai-glm-5.3-flash-direct | example-offline | True | 305.886 | 7834/10967 |  |
| zai-glm-5.3-flash-direct | twin-healthy | True | 272.786 | 7935/11265 |  |
| zai-glm-5.3-flash-direct | twin-healthy | True | 198.165 | 7930/8211 |  |
| zai-glm-5.3-flash-direct | twin-multisite | False | 290.746 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: glm-5.3-flash: RuleError |
| zai-glm-5.3-flash-direct | twin-multisite | False | 307.334 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: glm-5.3-flash: ValidationError |
| zai-glm-5.3-flash-direct | twin-http_failure | False | 276.359 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: glm-5.3-flash: RuleError |
| zai-glm-5.3-flash-direct | twin-http_failure | False | 200.665 | -/- | TransportError: Żaden model nie zwrócił poprawnej odpowiedzi: glm-5.3-flash: RuleError |
