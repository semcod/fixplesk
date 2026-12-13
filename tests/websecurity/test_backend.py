from __future__ import annotations

import re
import sys
import types

from fixplesk.websecurity.backend import _patch_pentests_compat


def test_jsonld_compat_regex(monkeypatch):
    checks = types.ModuleType("pentests.checks_http")
    checks.SCRIPT_RE = re.compile(r"<script\b[^>]*>(.*?)</script>", re.IGNORECASE | re.DOTALL)
    package = types.ModuleType("pentests")
    package.__version__ = "0.1.4"
    package.checks_http = checks
    monkeypatch.setitem(sys.modules, "pentests", package)
    monkeypatch.setitem(sys.modules, "pentests.checks_http", checks)
    result = _patch_pentests_compat(package)
    assert result["script_types"] is True
    html = (
        '<script type="application/ld+json">{"a":1}</script>'
        '<script src="app.js"></script>'
        '<script type="module">import "x"</script>'
        '<script type="text/html"><div></div></script>'
        '<script>let x = 1;</script>'
    )
    scripts = checks.SCRIPT_RE.findall(html)
    assert len(scripts) == 1
    assert "let x" in scripts[0]


def test_html_sensitive_path_filter(monkeypatch):
    class Response:
        def __init__(self, status, headers, header_list, body, error=""):
            self.status, self.headers, self.header_list, self.body, self.error = status, headers, header_list, body, error

    checks = types.ModuleType("pentests.checks_http")
    checks.SCRIPT_RE = re.compile(r"<script\b[^>]*>(.*?)</script>", re.IGNORECASE | re.DOTALL)
    checks.SENSITIVE_PATHS = [("/.env", [])]
    checks.http_request = lambda method, url, **kwargs: Response(200, {"content-type": "text/html"}, [], b"<html>SECRET</html>")
    package = types.ModuleType("pentests")
    package.__version__ = "0.1.4"
    package.checks_http = checks
    monkeypatch.setitem(sys.modules, "pentests", package)
    monkeypatch.setitem(sys.modules, "pentests.checks_http", checks)
    result = _patch_pentests_compat(package)
    assert result["sensitive_html"] is True
    filtered = checks.http_request("GET", "https://example.com/.env")
    assert filtered.status == 403 and filtered.body == b""


def test_newer_pentests_not_patched(monkeypatch):
    package = types.ModuleType("pentests")
    package.__version__ = "0.2.0"
    assert _patch_pentests_compat(package) == {"script_types": False, "sensitive_html": False}


def test_scope_for_manifest_includes_www_and_apex():
    from fixplesk.websecurity.backend import _scope_for_manifest

    class Backend:
        @staticmethod
        def parse_scope_policy(data):
            return data

    scope = _scope_for_manifest(Backend, {"targets": [{"base_url": "https://example.com"}]})
    assert {"example.com", "www.example.com"} <= set(scope["allowed_hosts"])
    assert scope["mode"] == "passive"
