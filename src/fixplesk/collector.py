"""Composable collection with explicit partial-failure and provenance reporting."""
from __future__ import annotations

import json
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from .config import Config, Target
from .errors import CapabilityError, FixpleskError
from .models import Snapshot
from .normalizer import normalize
from .providers.files import FileCollector
from .providers.plesk import PleskCLI, PleskREST, PleskXML, WPToolkit
from .providers.wordpress import WordPressAgent, WordPressCLI
from .security import redact
from .transport import HTTP, Runner, make_runner


class Collector:
    def __init__(self, config: Config, runner: Runner | None = None, http: HTTP | None = None):
        self.config = config
        self.runner = runner or make_runner(config)
        self.http = http

    def _collect_method(self, method: str, target: Target, http: HTTP) -> dict[str, Any]:
        c = self.config
        if method == "files":
            return FileCollector(c).collect(target)
        if method in {"wp_cli", "wp_toolkit"}:
            if method == "wp_toolkit":
                WPToolkit(c, self.runner).verify_identity(target)
            wp, warnings = WordPressCLI(c, self.runner, method).collect(target)
            if not wp:
                raise CapabilityError("Nie odczytano żadnych danych WordPress")
            if method == "wp_toolkit":
                wp["instance_id"] = target.instance_id
                try:
                    wp["toolkit"] = WPToolkit(c, self.runner).info(target)
                except FixpleskError as exc:
                    warnings.append(str(exc))
            return {"wordpress": wp, "warnings": warnings}
        if method == "plesk_cli":
            return {"plesk": PleskCLI(c, self.runner).collect(target)}
        if method == "plesk_rest":
            return {"plesk": PleskREST(c, http).collect(target)}
        if method == "plesk_xml":
            return {"plesk": PleskXML(c, http).collect(target)}
        if method == "agent":
            return {"wordpress": WordPressAgent(c, http).collect(target)}
        if method == "http":
            if not target.probe_url:
                raise CapabilityError("Uzupełnij probe_url, aby jawnie włączyć sondę HEAD")
            status, _, headers = http.request("HEAD", target.probe_url, attempts=1,
                                              allow_error_status=True)
            return {"observations": {"http_status": status, "http_probe_method": "HEAD",
                                     "http_server": headers.get("server", "")}}
        if method == "journal":
            c.authorize(target, admin=True)
            units = [u for u in (target.php_fpm_service, c.commands.apache_service,
                                  c.commands.nginx_service) if u]
            pattern = re.compile(r"(?<![A-Za-z0-9.-])" + re.escape(target.domain) + r"(?![A-Za-z0-9.-])")
            logs = {}
            for unit in dict.fromkeys(units):
                result = self.runner.run([c.commands.journalctl, "--unit", unit, "--since", "2 hours ago",
                                          "--lines", str(c.max_log_lines), "--output", "json", "--no-pager"]).checked()
                lines = []
                for line in result.stdout.splitlines():
                    try:
                        msg = json.loads(line).get("MESSAGE", "")
                        if isinstance(msg, str) and pattern.search(msg):
                            lines.append(redact(msg))
                    except (ValueError, AttributeError):
                        continue
                logs[f"journal/{unit}"] = lines
            return {"logs": logs, "warnings": ["journald: tylko wiersze zawierające domenę; zdarzenia bez korelacji pominięte"]}
        raise CapabilityError(f"Nieznana metoda: {method}")

    def collect(self, domain: str) -> Snapshot:
        target = self.config.target(domain)  # authorization BEFORE any I/O
        snapshot = Snapshot(domain=target.domain, tenant_id=target.tenant_id,
                            subscription_id=target.subscription_id)
        for key in ("php_version", "php_handler", "php_fpm_socket", "domain_id"):
            value = getattr(target, key)
            if value is not None:
                snapshot.plesk[key] = str(value) if key == "php_fpm_socket" else value
                snapshot.provenance[f"plesk.{key}"] = "inventory (deklaracja operatora, nie pomiar)"
        owned_http = self.http is None
        http = self.http or HTTP(ca_bundle=self.config.plesk.ca_bundle)
        succeeded = []
        try:
            for method in self.config.methods:
                try:
                    data = self._collect_method(method, target, http)
                    self._merge(snapshot, data, method)
                    succeeded.append(method)
                except (FixpleskError, OSError, ValueError) as exc:
                    snapshot.warnings.append(f"{method}: {redact(str(exc))}")
            if self.config.plugins:
                from .plugins import load_collector_plugins
                for name, collector in load_collector_plugins(self.config.plugins).items():
                    try:
                        self._merge(snapshot, collector(self.config, target), f"plugin:{name}")
                        succeeded.append(f"plugin:{name}")
                    except Exception as exc:
                        snapshot.warnings.append(f"plugin:{name}: {type(exc).__name__}")
        finally:
            if owned_http:
                http.close()
        snapshot.observations["successful_sources"] = succeeded
        if not succeeded:
            snapshot.warnings.append("Brak skutecznego źródła: brak wykrytych błędów NIE oznacza zdrowej witryny")
        return normalize(snapshot)

    @staticmethod
    def _merge(snapshot: Snapshot, payload: dict[str, Any], source: str) -> None:
        for section in ("plesk", "wordpress", "logs", "observations"):
            values = payload.get(section, {})
            if not isinstance(values, dict):
                raise CapabilityError(f"Kolektor zwrócił niepoprawną sekcję {section}")
            destination = getattr(snapshot, section)
            for key, value in values.items():
                if value is None:
                    continue
                if key in destination and destination[key] != value:
                    snapshot.warnings.append(f"Rozbieżność {section}.{key}: użyto nowszego odczytu z {source}")
                destination[key] = redact(value)
                snapshot.provenance[f"{section}.{key}"] = source
        snapshot.warnings.extend(redact(payload.get("warnings", [])))

    def scan_all(self, *, limit: int = 100, workers: int = 4) -> tuple[list[Snapshot], dict[str, str]]:
        if not 1 <= limit <= 1000 or not 1 <= workers <= 16:
            raise ValueError("limit: 1–1000; workers: 1–16")
        targets = self.config.visible_targets()[:limit]
        results, errors = [], {}
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {pool.submit(self.collect, t.domain): t.domain for t in targets}
            for future in as_completed(futures):
                try:
                    results.append(future.result())
                except Exception as exc:
                    errors[futures[future]] = f"Nie udało się zebrać snapshot ({type(exc).__name__})"
        return sorted(results, key=lambda s: s.domain), errors
