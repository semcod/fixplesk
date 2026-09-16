"""Test-only HTTP probe for an isolated unencrypted Docker network."""
import sys
from urllib.error import HTTPError
from urllib.request import Request, urlopen

try:
    with urlopen(Request("http://127.0.0.1/", headers={"Host": "wordpress.test"}), timeout=5) as response:
        status = response.status
except HTTPError as exc:
    status = exc.code
except Exception:
    print("HTTP unavailable")
    sys.exit(2)
print(f"HTTP {status}")
sys.exit(0 if status == 200 else 1)
