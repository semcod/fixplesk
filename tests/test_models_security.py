from __future__ import annotations

import os
import stat

import pytest
from pydantic import ValidationError

from fixplesk.config import Target, init_config, load_config
from fixplesk.errors import AuthorizationError, ConfigurationError
from fixplesk.models import Snapshot, Step, domain_name
from fixplesk.security import (
    atomic_write,
    check_private_file,
    confined_file,
    https_url,
    private_dir,
    read_bounded,
    redact,
)


@pytest.mark.parametrize("name", ["example.com", "EXAMPLE.COM.", "sub.example.com", "żółw.example"])
def test_domains(name):
    assert domain_name(name) == domain_name(domain_name(name))


@pytest.mark.parametrize("name", ["https://example.com", "--foo", "127.0.0.1", "*.example.com", "a..com", "a/.com", "a.com;ls", "localhost", "-x.com"])
def test_bad_domains(name):
    with pytest.raises(ValueError):
        domain_name(name)


@pytest.mark.parametrize("url", ["http://example.com", "https://user:pass@example.com", "https://example.com?a=1", "https://example.com/#hi", "https://example.com\\evil", "https://example.com\n"])
def test_bad_urls(url):
    with pytest.raises(ValueError):
        https_url(url)


def test_target_binding_urls():
    with pytest.raises(ValidationError):
        Target(domain="example.com", tenant_id="a", probe_url="https://evil.example")


def test_redaction():
    result = redact({"password": "abc", "access_token": "bbb", "refresh_token": "ccc", "prompt_tokens": 12,
                     "log": "Authorization: Bearer abcdef\nhttps://user:secret@example.com/?token=hello&ok=1",
                     "nested": [{"api_key": "don't leak", "ok": "x\x1b[31m\x00"}]})
    assert result["password"] == result["access_token"] == result["refresh_token"] == "[REDACTED]"
    assert result["prompt_tokens"] == 12
    assert "abcdef" not in result["log"] and "hello" not in result["log"] and "user:secret" not in result["log"]
    assert result["nested"][0]["ok"] == "x"


def test_steps_exclusive():
    for data in ({}, {"call_tool": "a.b", "suggest": {"text": "x"}}, {"verify": {"check": "path_exists"}, "args": {"path": "/"}}):
        with pytest.raises(ValidationError):
            Step.model_validate(data)


def test_snapshot_bounds_and_tz():
    with pytest.raises(ValidationError):
        Snapshot(domain="example.com", tenant_id="x", collected_at="2026-09-15T10:00:00")
    with pytest.raises(ValidationError):
        Snapshot(domain="example.com", tenant_id="x", logs={str(i): [] for i in range(33)})


def test_file_containment(tmp_path):
    safe = tmp_path / "safe"
    safe.mkdir()
    p = safe / "log"
    p.write_text("hello\n")
    assert read_bounded(p, [safe], 100) == b"hello\n"
    with pytest.raises(ConfigurationError):
        read_bounded(p, [safe], 2)
    with pytest.raises(AuthorizationError):
        read_bounded(tmp_path / "outside", [safe], 100)
    link = safe / "link"
    link.symlink_to(p)
    with pytest.raises(AuthorizationError):
        read_bounded(link, [safe], 100)
    directory_link = tmp_path / "alias"
    directory_link.symlink_to(safe, target_is_directory=True)
    with pytest.raises(AuthorizationError):
        read_bounded(directory_link / "log", [directory_link], 100)


def test_fifo_not_opened(tmp_path):
    p = tmp_path / "fifo"
    os.mkfifo(p)
    with pytest.raises(AuthorizationError):
        with confined_file(p, [tmp_path]):
            pass


def test_atomic_and_permissions(tmp_path):
    p = tmp_path / "config"
    atomic_write(p, "abc", overwrite=False)
    assert stat.S_IMODE(p.stat().st_mode) == 0o600
    check_private_file(p)
    with pytest.raises(FileExistsError):
        atomic_write(p, "evil", overwrite=False)
    assert p.read_text() == "abc"
    p.chmod(0o644)
    with pytest.raises(ConfigurationError):
        check_private_file(p)
    q = tmp_path / "link"
    q.symlink_to(p)
    with pytest.raises(ConfigurationError):
        atomic_write(q, "evil")


def test_config_wizard_roundtrip(tmp_path):
    p = tmp_path / "config.toml"
    init_config(p, domain="example.com", tenant="a")
    config = load_config(p)
    assert config.principal.role == "user"
    assert not config.targets[0].allow_mutations
    assert config.llm.profiles["fast"] == []
    assert "api_key_env" in p.read_text()


def test_private_dir_rejects_open_permissions(tmp_path):
    p = tmp_path / "bad"
    p.mkdir(mode=0o755)
    with pytest.raises(ConfigurationError):
        private_dir(p)


def test_user_scope(user_config):
    target = user_config.target("example.com")
    with pytest.raises(AuthorizationError):
        user_config.authorize(target, admin=True)
    with pytest.raises(AuthorizationError):
        user_config.target("other.example")
    foreign = target.model_copy(update={"tenant_id": "tenant-b"})
    with pytest.raises(AuthorizationError):
        user_config.authorize(foreign)
    user_config.targets.append(foreign.model_copy(update={"domain": "other.example"}))
    assert len(user_config.visible_targets()) == 1
