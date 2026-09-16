"""Documented Plesk interfaces. Discovery never grants inventory permissions."""
from __future__ import annotations

import os
import re
from typing import Any
from xml.etree.ElementTree import Element, SubElement, tostring

from defusedxml.ElementTree import fromstring

from ..config import Config, Target
from ..errors import AuthorizationError, CapabilityError, TransportError
from ..models import domain_name
from ..security import redact
from ..transport import HTTP, Runner


def require_env(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise CapabilityError(f"Brak zmiennej środowiskowej {name}")
    if any(c in value for c in "\r\n"):
        raise CapabilityError(f"Nieprawidłowa wartość nagłówka w {name}")
    return value


def rows(payload: Any) -> list[dict[str, Any]]:
    """Accept a list, or documented/common result containers; fail on unknown data."""
    if isinstance(payload, list) and all(isinstance(x, dict) for x in payload):
        return payload
    if isinstance(payload, dict):
        for key in ("data", "items", "instances", "domains"):
            if key in payload:
                return rows(payload[key])
    raise TransportError("Nierozpoznany format listy API; sprawdź wersję serwera")


class PleskREST:
    def __init__(self, config: Config, http: HTTP):
        if config.principal.role != "admin":
            raise AuthorizationError("REST API Plesk jest dostępne wyłącznie administratorowi")
        if not config.plesk.base_url:
            raise CapabilityError("Brak plesk.base_url")
        self.config, self.http = config, http
        self.base = config.plesk.base_url + "/api/v2"

    def _get(self, path: str) -> Any:
        return self.http.json("GET", self.base + path, read_only=True,
                              headers={"X-API-Key": require_env(self.config.plesk.api_key_env),
                                       "Accept": "application/json"})

    def discover(self) -> list[dict[str, Any]]:
        return redact(rows(self._get("/domains")))

    def collect(self, target: Target) -> dict[str, Any]:
        self.config.authorize(target, admin=True)
        record = next((r for r in self.discover() if r.get("name") == target.domain), None)
        if record is None:
            raise CapabilityError("Domena nie została odnaleziona przez REST API")
        if target.domain_id and str(record.get("id")) != str(target.domain_id):
            raise AuthorizationError("REST domain_id nie zgadza się z inventory")
        # Keep only metadata, not contacts or authentication fields.
        return {"rest_domain": {k: record[k] for k in ("id", "name", "guid", "hosting_type") if k in record}}


class PleskXML:
    def __init__(self, config: Config, http: HTTP):
        if not config.plesk.base_url:
            raise CapabilityError("Brak plesk.base_url")
        self.config, self.http = config, http

    def get(self, operator: str, name: str | None = None) -> list[dict[str, Any]]:
        if operator not in {"site", "webspace"}:
            raise CapabilityError("Obsługiwany odczyt XML: site, webspace")
        packet = Element("packet")  # Plesk recommends omitting the protocol version.
        get = SubElement(SubElement(packet, operator), "get")
        filters = SubElement(get, "filter")
        if name:
            SubElement(filters, "name").text = domain_name(name)
        dataset = SubElement(get, "dataset")
        SubElement(dataset, "gen_info")
        SubElement(dataset, "hosting")
        headers = {"HTTP_AUTH_LOGIN": require_env(self.config.plesk.xml_login_env),
                   "HTTP_AUTH_PASSWD": require_env(self.config.plesk.xml_password_env),
                   "Content-Type": "text/xml"}
        _, body, _ = self.http.request("POST", self.config.plesk.base_url + "/enterprise/control/agent.php",
                                        read_only=True, headers=headers, content=tostring(packet))
        try:
            root = fromstring(body)
        except Exception as exc:
            raise TransportError("Nieprawidłowy lub niebezpieczny XML") from exc
        results = []
        for result in root.findall(f"./{operator}/get/result"):
            if result.findtext("status") != "ok":
                code = result.findtext("errcode", "unknown")
                if code == "1013" and name is not None:
                    continue  # Object not found in this operator; try site/webspace counterpart.
                raise TransportError(f"XML API zgłosiło błąd {redact(code)}")
            info = result.find("data/gen_info")
            properties = {p.findtext("name"): p.findtext("value")
                          for p in result.findall("data/hosting/vrt_hst/property")}
            record: dict[str, Any] = {"id": result.findtext("id"), "kind": operator}
            if info is not None:
                for key in ("name", "status", "webspace-id", "parent-domain-id", "htype"):
                    if info.findtext(key) is not None:
                        record[key.replace("-", "_")] = info.findtext(key)
            record["hosting"] = {k: v for k, v in properties.items()
                                  if k in {"www_root", "php", "php_handler_id", "ssl", "sys_user"}}
            results.append(record)
        if not root.findall(f"./{operator}/get/result"):
            error = root.find("./system/errcode")
            if error is not None:
                raise TransportError("XML API odrzuciło pakiet")
        return results

    def discover(self) -> list[dict[str, Any]]:
        # Server enforces ownership of the credentials; local inventory applies on use.
        return self.get("webspace") + self.get("site")

    def collect(self, target: Target) -> dict[str, Any]:
        self.config.authorize(target)
        records = self.get("webspace", target.domain) + self.get("site", target.domain)
        record = next((r for r in records if r.get("name") == target.domain), None)
        if not record:
            raise CapabilityError("Domena niedostępna w XML API")
        if target.domain_id and str(record.get("id")) != str(target.domain_id):
            raise AuthorizationError("XML domain_id nie zgadza się z inventory")
        hosting = record.get("hosting", {})
        return {"xml_domain": record, **({"php_handler": hosting["php_handler_id"]}
                                          if hosting.get("php_handler_id") else {})}


class PleskCLI:
    def __init__(self, config: Config, runner: Runner):
        self.config, self.runner = config, runner

    def _admin(self) -> None:
        if self.config.principal.role != "admin":
            raise AuthorizationError("Plesk CLI wymaga administratora; użyj XML API dla klienta")

    def discover(self) -> list[dict[str, Any]]:
        self._admin()
        result = self.runner.run([self.config.commands.plesk, "bin", "domain", "--list"]).checked()
        output = []
        for line in result.stdout.splitlines():
            try:
                output.append({"name": domain_name(line.strip()), "kind": "domain"})
            except ValueError:
                continue
        return output

    def collect(self, target: Target) -> dict[str, Any]:
        self._admin()
        self.config.authorize(target, admin=True)
        result = self.runner.run([self.config.commands.plesk, "bin", "domain", "--info", target.domain]).checked()
        # --info is locale/version dependent. Preserve redacted text as evidence and
        # normalize only well-defined keys; never use it to confer access or pick paths.
        values = {}
        for line in result.stdout.splitlines():
            match = re.match(r"^\s*([^:]+):\s*(.*?)\s*$", line)
            if match:
                values[match[1].strip().lower()] = match[2]
        out: dict[str, Any] = {"cli_domain_info": redact(values)}
        for key in ("php handler", "php handler id"):
            if key in values:
                out["php_handler"] = values[key]
        if "php version" in values:
            out["php_version"] = values["php version"]
        return out


class WPToolkit:
    def __init__(self, config: Config, runner: Runner):
        self.config, self.runner = config, runner

    def _admin(self) -> None:
        if self.config.principal.role != "admin":
            raise AuthorizationError("CLI WP Toolkit dostępne w tej paczce tylko dla administratora")

    def discover(self) -> list[dict[str, Any]]:
        self._admin()
        result = self.runner.run([self.config.commands.plesk, "ext", "wp-toolkit", "--list", "-format", "json"])
        return redact(rows(result.json()))

    def info(self, target: Target) -> dict[str, Any]:
        self._admin()
        self.config.authorize(target, admin=True)
        if target.instance_id is None:
            raise CapabilityError("Uzupełnij zaufane instance_id WP Toolkit")
        result = self.runner.run([self.config.commands.plesk, "ext", "wp-toolkit", "--info",
                                  "-instance-id", str(target.instance_id), "-format", "json"]).json()
        if not isinstance(result, dict):
            raise TransportError("WP Toolkit --info nie zwróciło obiektu")
        return redact(result)

    def verify_identity(self, target: Target) -> dict[str, Any]:
        from urllib.parse import urlsplit
        result = self.info(target)
        names = []
        def inspect(value: Any, depth: int = 0) -> None:
            if depth > 4 or not isinstance(value, dict):
                return
            for key, item in value.items():
                if key in {"url", "siteUrl", "site_url"} and isinstance(item, str):
                    host = urlsplit(item if "://" in item else "https://" + item).hostname
                    if host:
                        names.append(host.lower())
                if key in {"domain", "domainName", "domain_name"} and isinstance(item, str):
                    try:
                        names.append(domain_name(item))
                    except ValueError:
                        pass
                if isinstance(item, dict):
                    inspect(item, depth + 1)
        inspect(result)
        if not names:
            raise CapabilityError("WP Toolkit --info nie podał rozpoznawalnego URL/domeny; odmowa wykonania dla niezweryfikowanego ID")
        if target.domain not in names or any(name != target.domain for name in names):
            raise AuthorizationError("Instance ID WP Toolkit nie jest związany wyłącznie z tą domeną")
        return result
