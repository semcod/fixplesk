# Źródła zewnętrzne i zakres wykorzystania

Weryfikacja dokumentacji: 15 września 2026. Dokumentacja online może się zmienić;
własne testy kontraktowe nie potwierdzają bieżącej dostępności dostawcy.

| ID | Dokumentacja pierwotna | Zastosowanie |
|---|---|---|
| S1 | https://haveibeenpwned.com/API/v3 | Rozdzielone kontrakty e-mail k-anon i Pwned Passwords; autoryzacja i ograniczenia |
| S2 | https://github.com/HaveIBeenPwned/PwnedPasswordsDownloader | Gotowy downloader legalnego korpusu hashy, zamiast implementacji pobierania list kont |
| S3 | https://make.wordpress.org/core/2025/02/17/wordpress-6-8-will-use-bcrypt-for-password-hashing/ | Zmiana formatu hashy WP; brak założenia równoważności SHA-1 i hasha konta |
| S4 | https://www.wordfence.com/help/wordfence-intelligence/v3-accessing-and-consuming-the-vulnerability-data-feed/ | Feed v3, zakresy, prawa do rekordów, autoryzacja |
| S5 | https://developer.wordpress.org/cli/commands/core/verify-checksums/ | Punkt odniesienia weryfikacji integralności core |
| S6 | https://developer.wordpress.org/cli/commands/plugin/verify-checksums/ | Istniejące narzędzie dla sum wtyczek; nowy moduł nie rozszerza go na pakiety premium |
| S7 | https://github.com/cisagov/kev-data | Oficjalny mirror katalogu KEV w JSON/CSV |
| S8 | https://www.php.net/manual/en/function.version-compare.php | Semantyka wersji; test różnicowy numerycznego podzbioru z lokalnym PHP |
| S9 | https://www.first.org/epss/ | Źródło EPSS; adapter CSV kontroluje datę rekordu i zakres wartości |

Nowy kod nie zawiera zrzutów komercyjnych feedów, list wykradzionych loginów ani kopii pełnych artykułów.
Zachowanie informacji licencyjnych rekordów Wordfence stanowi część formatu wyniku i cache.
Pobierane źródła pozostają danymi; nie mogą zmienić listy dozwolonych operacji, inventory ani uprawnień.

**Ważne:** próby odczytu KEV i sum WordPressa przez nowy klient HTTPS w środowisku budowania zakończyły się
błędem transportu. Nie omijano TLS ani ochrony przed proxy/redirectami. Plik `feed-live-smoke.json`
zawiera ten wynik. Adaptery sieciowe przetestowano z `httpx.MockTransport`, nie z produkcyjnymi kluczami.
