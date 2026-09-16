from __future__ import annotations

import gzip

import pytest

from fixplesk.cli import demo_snapshot
from fixplesk.collector import Collector
from fixplesk.models import Snapshot
from fixplesk.normalizer import extract_events, normalize
from fixplesk.providers.files import FileCollector, php_metadata, read_log

CASES = [
    ("AH01075", "AH01075: Error dispatching request to"),
    ("AH02454", "AH02454: FCGI connect failed"),
    ("AH01079", "AH01079: failed connection"),
    ("WAF_RESPONSE_TOO_LARGE", "ModSecurity: Output filter: Response body too large"),
    ("WAF_BLOCK", 'ModSecurity: Access denied [id "340003"]'),
    ("PHP_FATAL", "PHP Fatal error: unexpected error"),
    ("PHP_PARSE", "PHP Parse error: syntax error"),
    ("PHP_MEMORY", "Allowed memory size of 100 bytes exhausted"),
    ("PHP_TIMEOUT", "Maximum execution time of 30 seconds exceeded"),
    ("FPM_MAX_CHILDREN", "server reached pm.max_children"),
    ("DB_CONNECTION", "Error establishing a database connection"),
    ("DB_ACCESS_DENIED", "Access denied for user 'a' using password"),
    ("DB_TABLE_CORRUPT", "Table x is marked as crashed"),
    ("DISK_FULL", "No space left on device"),
    ("PERMISSION_DENIED", "Permission denied"),
    ("UPSTREAM_TIMEOUT", "upstream timed out"),
    ("UPSTREAM_REFUSED", "connect() failed (111) while connecting to upstream"),
    ("WP_MAINTENANCE", "Briefly unavailable for scheduled maintenance"),
    ("WP_TOOLKIT_BROKEN", "WP Toolkit: BROKEN"),
    ("CHECKSUM_MISMATCH", "Checksum verification failed"),
    ("SSL_HANDSHAKE", "SSL_do_handshake() failed"),
    ("REDIRECT_LOOP", "ERR_TOO_MANY_REDIRECTS"),
    ("WHITE_SCREEN", "white screen of death"),
    ("CRON_FAILURE", "WP-Cron request failed"),
]


@pytest.mark.parametrize("pattern,line", CASES)
def test_signatures(pattern, line):
    events = extract_events({"apache": [line, line]})
    assert pattern in {e.pattern for e in events}
    assert next(e for e in events if e.pattern == pattern).count == 2


def test_no_invented_http_status():
    event = extract_events({"a": ["AH01075"]})[0]
    assert event.code is None
    assert {e.pattern for e in extract_events({"a": ['1.2.3.4 - - [x] "GET / HTTP/1.1" 503 20']})} == {"HTTP_503"}


def test_normalization_idempotent():
    snapshot = normalize(demo_snapshot())
    assert snapshot.model_dump() == normalize(snapshot).model_dump()
    assert snapshot.plesk["php_handler"] == "fpm"
    assert snapshot.plesk["php_handler_id"] == "plesk-php82-fpm"


def test_php_min_requirement():
    s = Snapshot(domain="example.com", tenant_id="x", plesk={"php_version": "7.4"}, wordpress={"required_php_version": "8.1"})
    assert normalize(s).observations["php_below_core_requirement"] is True


def test_php_parser_no_execution_or_secrets():
    text = """<?php
// define('WP_DEBUG', false);
define('DB_PASSWORD', 'TOPSECRET');
define('WP_DEBUG', true); define('MULTISITE', false);
define('WP_MEMORY_LIMIT', '256M');
$table_prefix = 'wp_';
define('WP_CACHE', getenv('CACHE'));
/* define('DISABLE_WP_CRON', true); */
"""
    result = php_metadata(text)
    assert result == {"debug_mode": True, "multisite": False, "memory_limit": "256M", "table_prefix": "wp_"}
    assert "TOPSECRET" not in str(result)


def test_bounded_plain_and_gzip(tmp_path):
    p = tmp_path / "error_log"
    p.write_text("first\nsecond\nthird\n")
    assert read_log(p, [tmp_path], 100, 2) == (["second", "third"], True)
    assert read_log(p, [tmp_path], 8, 100)[1] is True
    gz = tmp_path / "error_log.gz"
    with gzip.open(gz, "wb") as f:
        f.write(p.read_bytes())
    assert read_log(gz, [tmp_path], 100, 100)[0] == ["first", "second", "third"]
    assert read_log(gz, [tmp_path], 10, 100)[1] is True


def test_file_collector(config, tmp_path):
    target = config.targets[0]
    target.document_root.mkdir()
    (target.document_root / "wp-config.php").write_text("<?php\ndefine('WP_DEBUG', true);\n")
    includes = target.document_root / "wp-includes"
    includes.mkdir()
    (includes / "version.php").write_text("<?php $wp_version = '6.6.1'; $required_php_version='7.2.24';")
    log = tmp_path / "error_log"
    log.write_text("AH01075\n")
    target.log_files = [log]
    data = FileCollector(config).collect(target)
    assert data["wordpress"]["debug_mode"] is True
    assert data["wordpress"]["core_version"] == "6.6.1"
    snapshot = Collector(config).collect(target.domain)
    assert snapshot.events[0].pattern == "AH01075"
    assert snapshot.observations["successful_sources"] == ["files"]


def test_global_log_refused_before_read(user_config, tmp_path, monkeypatch):
    from fixplesk.providers import files
    target = user_config.targets[0]
    target.document_root = None
    target.log_files = [tmp_path / "panel.log"]
    called = []
    monkeypatch.setattr(files, "read_log", lambda *a: called.append(a))
    snapshot = Collector(user_config).collect(target.domain)
    assert not called
    assert snapshot.observations["successful_sources"] == []
    assert snapshot.warnings


def test_no_sources_not_healthy(config):
    snapshot = Collector(config).collect("example.com")
    assert snapshot.observations["successful_sources"] == []
    assert any("NIE oznacza" in warning for warning in snapshot.warnings)


@pytest.mark.parametrize("name", ["panel.log.1", "panel.log.gz", "wp-toolkit.log.2.gz", "panel.log-20260915"])
def test_rotated_global_logs_still_admin_only(user_config, tmp_path, name):
    target = user_config.targets[0]
    target.document_root.mkdir()
    (target.document_root / "wp-config.php").write_text("<?php\ndefine('WP_DEBUG', true);\n")
    path = tmp_path / name
    if name.endswith(".gz"):
        with gzip.open(path, "wb") as stream:
            stream.write(b"other.example: private log\n")
    else:
        path.write_text("other.example: private log\n")
    target.log_files = [path]
    result = FileCollector(user_config).collect(target)
    assert not result["logs"]
    assert "private log" not in str(result)
    assert result["warnings"]
