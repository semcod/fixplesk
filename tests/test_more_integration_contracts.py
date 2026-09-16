from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from fixplesk.cli import main
from fixplesk.collector import Collector
from fixplesk.config import init_config
from fixplesk.errors import AuthorizationError, CapabilityError, ConfigurationError
from fixplesk.plugins import load_collector_plugins
from fixplesk.providers.wordpress import WordPressAgent, WordPressCLI, wp_argv
from fixplesk.transport import HTTP
from conftest import FakeRunner


def test_wpcli_collection_and_boolean_unknown(config):
    runner = FakeRunner(['6.6.1', '[{"name":"a","status":"active"}]', '[]', 'https://example.com', 'https://example.com', 'wp_', 'true', 'false', (1, '', 'Error: Constant MULTISITE is not defined.')])
    data, warnings = WordPressCLI(config, runner).collect(config.targets[0])
    assert data["core_version"] == "6.6.1"
    assert data["plugins"][0]["name"] == "a"
    assert data["debug_mode"] is True and data["multisite"] is False
    assert not warnings
    assert all("--allow-root" not in call for call in runner.calls)


def test_wpcli_partial_failures(config):
    runner = FakeRunner([(1, '', 'failure')] * 9)
    data, warnings = WordPressCLI(config, runner).collect(config.targets[0])
    assert not data and len(warnings) == 9


def test_wpt_argv_and_collector_verifies_first(config):
    args = wp_argv(config, config.targets[0], ['plugin', 'list'], backend='wp_toolkit')
    assert args[:8] == [config.commands.plesk, 'ext', 'wp-toolkit', '--wp-cli', '-instance-id', '7', '--', 'plugin']
    config.methods = ['wp_toolkit']
    runner = FakeRunner([{'url':'https://wrong.example'}])
    snapshot = Collector(config, runner).collect('example.com')
    assert not snapshot.observations['successful_sources']
    assert len(runner.calls) == 1 and '--wp-cli' not in runner.calls[0]


def test_agent_auth_and_whitelist(config, monkeypatch):
    t = config.targets[0]
    t.agent_url = 'https://example.com'
    monkeypatch.setenv(t.agent_user_env, 'admin')
    monkeypatch.setenv(t.agent_password_env, 'app-pass')
    def handler(req):
        assert req.url.path == '/wp-json/fixplesk/v1/snapshot'
        assert req.headers['Authorization'].startswith('Basic ')
        return httpx.Response(200, json={'schema_version':1, 'wordpress':{'site_url':'https://example.com','core_version':'6.6.1','password':'SECRET','unrecognized':'x'}})
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = WordPressAgent(config, HTTP(client=client)).collect(t)
        assert result == {'site_url':'https://example.com','core_version':'6.6.1'}


def test_http_probe_collector(config):
    config.methods = ['http']
    with httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(503))) as client:
        snapshot = Collector(config, http=HTTP(client=client)).collect('example.com')
        assert snapshot.observations['http_status'] == 503
        assert snapshot.events[0].pattern == 'HTTP_503'


def test_scan_only_visible_targets(user_config, monkeypatch):
    target = user_config.targets[0]
    user_config.targets.append(target.model_copy(update={'domain':'other.example','tenant_id':'tenant-b','instance_id':8}))
    collector = Collector(user_config)
    calls = []
    from fixplesk.models import Snapshot
    def collect(domain):
        calls.append(domain)
        return Snapshot(domain=domain, tenant_id='tenant-a')
    monkeypatch.setattr(collector, 'collect', collect)
    snapshots, errors = collector.scan_all(workers=2)
    assert calls == ['example.com'] and len(snapshots) == 1 and not errors


def test_plugins_explicit(monkeypatch):
    from fixplesk import plugins
    calls = []
    class Entry:
        name = 'custom'
        def load(self):
            calls.append('loaded')
            return lambda c, t: {'wordpress': {}}
    monkeypatch.setattr(plugins, 'entry_points', lambda **kw: [Entry()])
    assert load_collector_plugins([]) == {} and not calls
    assert 'custom' in load_collector_plugins(['custom'])
    with pytest.raises(ConfigurationError):
        load_collector_plugins(['unavailable'])


def test_cli_live_dryrun_and_export(tmp_path):
    config = tmp_path / 'config.toml'
    root = tmp_path / 'site'
    root.mkdir()
    (root / 'wp-config.php').write_text("<?php\ndefine('WP_DEBUG', true);\n")
    (root / 'wp-includes').mkdir()
    (root / 'wp-includes/version.php').write_text("<?php $wp_version='6.6.1';")
    (root / 'wp-content').mkdir()
    (root / 'wp-content/debug.log').write_text('AH01075\n')
    init_config(config, domain='example.com', tenant='42', root=str(root), role='admin')
    text = config.read_text().replace('methods = ["files"]', 'methods = ["files"]\nstate_dir = ' + json.dumps(str(tmp_path / 'state')))
    text = text.replace('[[targets]]', '[[targets]]\ndomain_id = 17\nplesk_client_id = 42')
    config.write_text(text)
    base = ['--config', str(config)]
    report = tmp_path / 'report.json'
    assert main(base + ['diagnose', '--domain', 'example.com', '--output', str(report)]) == 0
    assert main(base + ['collect', '--domain', 'example.com', '--save', '--output', str(tmp_path/'snapshot.json')]) == 0
    assert main(base + ['scan-all', '--output', str(tmp_path/'scan.json')]) == 0
    plan = tmp_path/'plan.json'
    assert main(base + ['make-plan', '--domain', 'example.com', '--tool', 'checks.document_root', '--output', str(plan)]) == 0
    assert main(base + ['apply', '--plan', str(plan), '--output', str(tmp_path/'dry.json')]) == 0
    assert main(base + ['export-plesk', '--report', str(report), '--output-dir', str(tmp_path/'export')]) == 0
    exported = json.loads((tmp_path/'export/17.json').read_text())
    assert exported['owner_id'] == 42 and exported['domain_id'] == 17
    assert 'logs' not in exported and 'wordpress' not in exported


@pytest.mark.parametrize("site_url", [None, "", "not-a-url", "https://wrong.example", "https://["])
def test_agent_requires_matching_identity(config, monkeypatch, site_url):
    target = config.targets[0]
    target.agent_url = "https://example.com"
    monkeypatch.setenv(target.agent_user_env, "admin")
    monkeypatch.setenv(target.agent_password_env, "app-password")
    payload = {"schema_version": 1, "wordpress": {"site_url": site_url}}
    with httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(200, json=payload))) as client:
        with pytest.raises(AuthorizationError):
            WordPressAgent(config, HTTP(client=client)).collect(target)
