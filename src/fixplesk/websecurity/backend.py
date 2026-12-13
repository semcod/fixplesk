"""Optional security backends from the semcod ecosystem.

`pentests` is executed for website audits. `fixop` and `pyqual` are detected as
optional companions; they are not invoked implicitly because they need explicit
host/repository scope and may be mutating.
"""
from __future__ import annotations

import importlib
import importlib.metadata
import importlib.util
import inspect
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from ..errors import CapabilityError, ConfigurationError
from ..security import private_dir

BACKENDS = (
    {"name": "pentests", "module": "pentests", "extra": "websecurity", "purpose": "Pasywny audyt HTTPS/headerów/cookies/CSP i higieny stron"},
    {"name": "fixop", "module": "fixop", "extra": "infra", "purpose": "DNS/TLS/firewall/kontenery/systemd — diagnostyka infrastruktury"},
    {"name": "pyqual", "module": "pyqual", "extra": "quality", "purpose": "Quality/security gates dla kodu (ruff, bandit, coverage, iteracje)"},
)


def _version(module: str) -> str | None:
    try:
        return importlib.metadata.version(module)
    except importlib.metadata.PackageNotFoundError:
        return None


def backend_status() -> list[dict[str, Any]]:
    out = []
    for backend in BACKENDS:
        available = importlib.util.find_spec(backend["module"]) is not None
        out.append({**backend, "available": available, "version": _version(backend["module"])})
    return out


def _patch_pentests_compat(backend: Any) -> dict[str, bool]:
    """Narrow compatibility shims for pentests 0.1.4 false positives.

    - Script checks ignore external, JSON-LD, importmap, speculationrules,
      template and module blocks; classic inline JavaScript is still checked.
    - Sensitive-path probes treat an HTML fallback as denied, not as an exposed
      dotfile. A real `.env`/`.git/config` is normally text/plain.
    Newer versions are not modified.
    """
    result = {"script_types": False, "sensitive_html": False}
    if getattr(backend, "__version__", "") != "0.1.4":
        return result
    try:
        from pentests import checks_http
    except ImportError:
        return result
    pattern = getattr(getattr(checks_http, "SCRIPT_RE", None), "pattern", "")
    expected = r"<script\b[^>]*>(.*?)</script>"
    if pattern == expected:
        checks_http.SCRIPT_RE = re.compile(
            r"<script\b(?![^>]*\bsrc\s*=)(?![^>]*\btype\s*=\s*[\"'](?:application/(?:ld\+json|json)|text/(?:html|template)|importmap|speculationrules|module)[\"'])[^>]*>(.*?)</script>",
            re.IGNORECASE | re.DOTALL,
        )
        result["script_types"] = True
    original = getattr(checks_http, "http_request", None)
    sensitive = tuple(path for path, _ in getattr(checks_http, "SENSITIVE_PATHS", ()))
    if callable(original) and sensitive:
        def filtered(method: str, url: str, **kwargs: Any):
            response = original(method, url, **kwargs)
            if any(str(url).endswith(path) for path in sensitive):
                ctype = str(response.headers.get("content-type", "")).lower()
                body = response.body.lstrip().lower()
                if "text/html" in ctype or body.startswith((b"<!doctype", b"<html")):
                    return type(response)(status=403, headers=response.headers, header_list=response.header_list, body=b"", error="")
            return response
        checks_http.http_request = filtered
        result["sensitive_html"] = True
    return result


def _scope_for_manifest(backend: Any, manifest: dict[str, Any]) -> Any:
    parser = getattr(backend, "parse_scope_policy", None)
    if not callable(parser):
        return None
    hosts = set()
    for target in manifest.get("targets", []):
        host = (urlsplit(str(target.get("base_url") or "")).hostname or "").lower()
        if not host:
            continue
        hosts.add(host)
        if host.startswith("www."):
            hosts.add(host[4:])
        else:
            hosts.add("www." + host)
    if not hosts:
        return None
    return parser({
        "schema": "wellmanifest.pentest/scope/v1",
        "mode": "passive",
        "allowed_hosts": sorted(hosts),
        "allowed_schemes": ["https"],
        "max_qps": 1.0,
    })


def run_pentests(
    manifest: dict[str, Any],
    *,
    out_dir: Path,
    only_ids: set[str] | None = None,
    enable_docker: bool = False,
    create_tickets: bool = False,
    apply_tickets: bool = False,
    skip_sensitive_paths: bool = False,
) -> dict[str, Any]:
    """Run the optional `pentests` backend against an already-built manifest."""
    try:
        backend = importlib.import_module("pentests")
    except ImportError as exc:
        raise CapabilityError(
            "Brak projektu pentests. Zainstaluj: python -m pip install 'fixplesk[websecurity]' "
            "albo dodaj /home/tom/github/semcod/pentests/src do PYTHONPATH."
        ) from exc
    run_manifest = getattr(backend, "run_manifest", None)
    if not callable(run_manifest):
        raise CapabilityError("Zainstalowany pentests nie udostępnia run_manifest")
    compat = _patch_pentests_compat(backend)
    scope = _scope_for_manifest(backend, manifest)
    compat["scope"] = scope is not None
    private_dir(out_dir)
    kwargs = {
        "out_dir": str(out_dir),
        "enable_docker": enable_docker,
        "only_ids": only_ids,
        "create_tickets": create_tickets,
        "apply_tickets": apply_tickets,
    }
    if scope is not None and "scope" in inspect.signature(run_manifest).parameters:
        kwargs["scope"] = scope
    effective_manifest = manifest
    if skip_sensitive_paths:
        if "skip_sensitive_paths" in inspect.signature(run_manifest).parameters:
            kwargs["skip_sensitive_paths"] = True
        else:
            effective_manifest = {
                **manifest,
                "targets": [
                    {**t, "skip_sensitive_paths": True} if isinstance(t, dict) else t
                    for t in manifest.get("targets", [])
                ],
            }
    try:
        result = run_manifest(effective_manifest, **kwargs)
    except (TypeError, ValueError) as exc:
        raise ConfigurationError(f"pentests odrzucił manifest: {exc}") from exc
    if not isinstance(result, dict) or not isinstance(result.get("report"), dict):
        raise CapabilityError("pentests nie zwrócił raportu w oczekiwanym formacie")
    result["compat"] = compat
    return result
