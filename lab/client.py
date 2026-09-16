"""Test-only HTTP runner. Production transports never permit insecure HTTP."""
from __future__ import annotations

import json
from urllib.error import URLError
from urllib.request import Request, urlopen

from fixplesk.errors import TransportError
from fixplesk.transport import CommandResult


def request(base: str, path: str, payload=None, token="lab-admin"):
    req = Request(base.rstrip("/")+path, data=None if payload is None else json.dumps(payload).encode(),
                  headers={"X-Lab-Token": token, "Content-Type": "application/json"})
    with urlopen(req, timeout=3) as response:
        return json.load(response)


class TwinRunner:
    def __init__(self, base: str, token="lab-admin"):
        if request(base, "/health").get("environment") != "fixplesk-synthetic-only":
            raise RuntimeError("Refusing non-lab server")
        self.base, self.token = base, token
        self.calls = []

    def run(self, argv):
        self.calls.append(argv)
        try:
            result = request(self.base, "/command", {"argv": argv}, self.token)
            return CommandResult(tuple(argv), result["returncode"], result["stdout"], result["stderr"])
        except Exception as exc:
            raise TransportError("Synthetic transport lost acknowledgement") from exc
