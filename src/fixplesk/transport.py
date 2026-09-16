"""Bounded subprocess and HTTPS transports; writes are never retried automatically."""
from __future__ import annotations

import contextlib
import json
import os
import selectors
import shlex
import signal
import ssl
import subprocess
import time
from dataclasses import dataclass
from typing import Any, Protocol

import httpx

from .config import Config
from .errors import TransportError
from .security import redact


@dataclass(frozen=True)
class CommandResult:
    argv: tuple[str, ...]
    returncode: int
    stdout: str = ""
    stderr: str = ""

    def checked(self) -> CommandResult:
        if self.returncode != 0:
            detail = redact(self.stderr.strip() or self.stdout.strip())[:1500]
            raise TransportError(f"Polecenie zakończyło się kodem {self.returncode}: {detail}")
        return self

    def json(self) -> Any:
        self.checked()
        try:
            return json.loads(self.stdout)
        except json.JSONDecodeError as exc:
            raise TransportError("Polecenie nie zwróciło poprawnego JSON (nie parsuję częściowego wyniku)") from exc


class Runner(Protocol):
    def run(self, argv: list[str]) -> CommandResult: ...


class LocalRunner:
    """No shell, no inherited API secrets, finite time and finite stdout+stderr."""
    def __init__(self, timeout: int = 60, max_output_bytes: int = 2_000_000):
        self.timeout = timeout
        self.max_output_bytes = max_output_bytes

    def run(self, argv: list[str]) -> CommandResult:
        if not argv or not os.path.isabs(argv[0]) or any("\x00" in x for x in argv):
            raise TransportError("Polecenie wymaga bezwzględnej ścieżki i argumentów bez NUL")
        if os.name != "posix":
            raise TransportError("Wykonywanie poleceń jest obsługiwane na Linux/POSIX")
        env = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
               "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "HOME": os.path.expanduser("~")}
        try:
            proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, shell=False, env=env,
                                    start_new_session=True, cwd="/")
        except OSError as exc:
            raise TransportError(f"Nie można uruchomić {argv[0]} ({exc.errno})") from exc
        chunks: dict[str, list[bytes]] = {"stdout": [], "stderr": []}
        total = 0
        deadline = time.monotonic() + self.timeout
        try:
            with selectors.DefaultSelector() as selector:
                for name in chunks:
                    pipe = getattr(proc, name)
                    assert pipe is not None
                    os.set_blocking(pipe.fileno(), False)
                    selector.register(pipe, selectors.EVENT_READ, name)
                while selector.get_map():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TransportError("Przekroczono czas polecenia; stan operacji może być nieznany")
                    for key, _ in selector.select(min(0.1, remaining)):
                        data = os.read(key.fileobj.fileno(), 65536)
                        if not data:
                            selector.unregister(key.fileobj)
                            continue
                        total += len(data)
                        if total > self.max_output_bytes:
                            raise TransportError("Przekroczono limit wyjścia polecenia; wynik odrzucony")
                        chunks[key.data].append(data)
                try:
                    code = proc.wait(timeout=max(0.001, deadline - time.monotonic()))
                except subprocess.TimeoutExpired as exc:
                    raise TransportError("Przekroczono czas oczekiwania na zakończenie polecenia") from exc
            return CommandResult(tuple(argv), code, *(b"".join(chunks[k]).decode("utf-8", "replace")
                                                      for k in ("stdout", "stderr")))
        finally:
            if proc.poll() is None:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
            for stream in (proc.stdout, proc.stderr):
                if stream:
                    stream.close()


class SSHRunner:
    """OpenSSH transport. Only pre-built argv is quoted for the remote POSIX shell.

    Remote sshd necessarily invokes a shell; shlex.join preserves each argument.
    Host-key checks and BatchMode cannot be disabled through configuration.
    """
    def __init__(self, config: Config, local: Runner | None = None):
        if config.ssh is None:
            raise TransportError("Brak konfiguracji SSH")
        self.config = config
        self.local = local or LocalRunner(config.commands.timeout, config.commands.max_output_bytes)

    def wrap(self, argv: list[str]) -> list[str]:
        c = self.config
        s = c.ssh
        assert s is not None
        if not argv or not os.path.isabs(argv[0]) or any("\x00" in arg for arg in argv):
            raise TransportError("Nieprawidłowe zdalne polecenie")
        result = [c.commands.ssh, "-F", "/dev/null", "-T", "-o", "BatchMode=yes",
                  "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=10",
                  "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes",
                  "-o", "PermitLocalCommand=no", "-p", str(s.port)]
        if s.identity_file:
            result += ["-o", "IdentitiesOnly=yes", "-i", str(s.identity_file)]
        if s.known_hosts:
            result += ["-o", f"UserKnownHostsFile={s.known_hosts}"]
        result += ["-l", s.user, "--", s.host, shlex.join(argv)]
        return result

    def run(self, argv: list[str]) -> CommandResult:
        result = self.local.run(self.wrap(argv))
        return CommandResult(tuple(argv), result.returncode, result.stdout, result.stderr)


def make_runner(config: Config) -> Runner:
    local = LocalRunner(config.commands.timeout, config.commands.max_output_bytes)
    return SSHRunner(config, local) if config.ssh else local


class HTTP:
    """TLS is mandatory. Never follow redirects carrying credentials."""
    def __init__(self, *, timeout: float = 20, max_bytes: int = 2_000_000,
                 ca_bundle: str | None = None, client: httpx.Client | None = None):
        self.max_bytes = max_bytes
        self._owns_client = client is None
        verify = ssl.create_default_context(cafile=ca_bundle) if ca_bundle else True
        self.client = client or httpx.Client(timeout=timeout, verify=verify,
                                             follow_redirects=False, trust_env=False)

    def close(self) -> None:
        if self._owns_client:
            self.client.close()

    def __enter__(self) -> HTTP:
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    def request(self, method: str, url: str, *, read_only: bool = False,
                attempts: int = 2, allow_error_status: bool = False, **kwargs: Any) -> tuple[int, bytes, dict[str, str]]:
        if not url.lower().startswith("https://"):
            raise TransportError("Transport HTTP wymaga HTTPS")
        count = attempts if read_only else 1
        for attempt in range(count):
            try:
                with self.client.stream(method, url, follow_redirects=False, **kwargs) as response:
                    if response.status_code in {429, 502, 503, 504} and read_only and attempt + 1 < count:
                        time.sleep(min(0.2 * 2 ** attempt, 2))
                        continue
                    if 300 <= response.status_code < 400:
                        if allow_error_status:
                            return response.status_code, b"", dict(response.headers)
                        raise TransportError("Przekierowanie odrzucone; ustaw docelowy adres HTTPS")
                    if response.status_code >= 400 and not allow_error_status:
                        raise TransportError(f"API zwróciło HTTP {response.status_code}")
                    size = 0
                    parts = []
                    for chunk in response.iter_bytes():
                        size += len(chunk)
                        if size > self.max_bytes:
                            raise TransportError("Przekroczono limit odpowiedzi HTTP")
                        parts.append(chunk)
                    return response.status_code, b"".join(parts), dict(response.headers)
            except httpx.HTTPError as exc:
                if read_only and attempt + 1 < count:
                    time.sleep(0.2)
                    continue
                # httpx exception strings can contain URLs or credential-bearing bodies.
                raise TransportError(f"Błąd połączenia HTTPS ({type(exc).__name__})") from exc
        raise TransportError("Brak odpowiedzi HTTP")

    def json(self, method: str, url: str, **kwargs: Any) -> Any:
        _, body, _ = self.request(method, url, **kwargs)
        try:
            return json.loads(body)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise TransportError("API nie zwróciło poprawnego JSON") from exc
