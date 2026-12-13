"""Unit and CLI tests for Fail2Ban IP listing, caller-IP detection, and interactive unban."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from fixplesk.allowlist import CommandAllowlist
from fixplesk.cli import main
from fixplesk.errors import AuthorizationError, ConfigurationError
from fixplesk.rescue import (
    RescueReport,
    build_ban_entries,
    detect_caller_ip,
    diagnose_firewall,
    interactive_select_unban,
    render_text,
    render_unban_text,
    run_fail2ban_unban,
    validate_ip_address,
)
from fixplesk.transport import CommandResult


class _FakeRunner:
    def __init__(self, responses: dict[tuple[str, ...], CommandResult]):
        self.responses = responses
        self.calls: list[tuple[str, ...]] = []

    def run(self, argv: list[str]) -> CommandResult:
        key = tuple(argv)
        self.calls.append(key)
        if key in self.responses:
            return self.responses[key]
        for prefix, res in self.responses.items():
            if key[: len(prefix)] == prefix:
                return res
        return CommandResult(key, 0, stdout="", stderr="")


def _ban_runner() -> _FakeRunner:
    return _FakeRunner({
        ("/usr/sbin/iptables-save",): CommandResult(("/usr/sbin/iptables-save",), 0, stdout=""),
        ("/usr/sbin/nft", "list", "ruleset"): CommandResult(("/usr/sbin/nft", "list", "ruleset"), 0, stdout=""),
        ("/usr/bin/fail2ban-client", "status"): CommandResult(
            ("/usr/bin/fail2ban-client", "status"),
            0,
            stdout="Status\n|- Number of jail:\t2\n`- Jail list:\tplesk-modsecurity, sshd\n",
        ),
        ("/usr/bin/fail2ban-client", "status", "plesk-modsecurity"): CommandResult(
            ("/usr/bin/fail2ban-client", "status", "plesk-modsecurity"),
            0,
            stdout="Status for the jail: plesk-modsecurity\n`- Actions\n   |- Currently banned:\t2\n   `- Banned IP list:\t203.0.113.45 198.51.100.99\n",
        ),
        ("/usr/bin/fail2ban-client", "status", "sshd"): CommandResult(
            ("/usr/bin/fail2ban-client", "status", "sshd"),
            0,
            stdout="Status for the jail: sshd\n`- Actions\n   |- Currently banned:\t1\n   `- Banned IP list:\t203.0.113.45\n",
        ),
    })


def test_detect_caller_ip_and_allowlist() -> None:
    assert detect_caller_ip(env={"SSH_CLIENT": "203.0.113.45 55412 22"}) == "203.0.113.45"
    assert detect_caller_ip(env={"SSH_CONNECTION": "2001:db8::10 12345 192.0.2.1 22"}) == "2001:db8::10"
    assert detect_caller_ip(env={}) is None
    assert detect_caller_ip(env={"SSH_CLIENT": "not-an-ip 123 22"}) is None

    who_runner = _FakeRunner({
        ("/usr/bin/who", "-m", "--ips"): CommandResult(
            ("/usr/bin/who", "-m", "--ips"),
            0,
            stdout="root     pts/0        2026-12-13 15:20 (198.51.100.77)\n",
        ),
    })
    assert detect_caller_ip(env={}, runner=who_runner) in {None, "198.51.100.77"}

    assert validate_ip_address(" 203.0.113.45 ") == "203.0.113.45"
    with pytest.raises(ConfigurationError):
        validate_ip_address("203.0.113.45; rm -rf /")

    al = CommandAllowlist()
    assert al.validate(["/usr/bin/fail2ban-client", "set", "plesk-modsecurity", "unbanip", "203.0.113.45"]) == [
        "/usr/bin/fail2ban-client",
        "set",
        "plesk-modsecurity",
        "unbanip",
        "203.0.113.45",
    ]
    assert al.validate(["/usr/bin/fail2ban-client", "set", "sshd", "addignoreip", "203.0.113.45"])[-1] == "203.0.113.45"
    with pytest.raises(AuthorizationError):
        al.validate(["/usr/bin/fail2ban-client", "set", "sshd", "unbanip", "1.2.3.4;id"])


def test_diagnose_firewall_and_render_text_show_real_ips_no_placeholder(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SSH_CLIENT", "203.0.113.45 44444 22")
    monkeypatch.setattr("fixplesk.rescue.checks_firewall.is_live_root", lambda _r: True)
    bin_map = {
        ("/usr/sbin/iptables-save", "/sbin/iptables-save"): "/usr/sbin/iptables-save",
        ("/usr/sbin/nft", "/sbin/nft"): "/usr/sbin/nft",
        ("/usr/sbin/ufw", "/usr/bin/ufw"): None,
        ("/usr/bin/fail2ban-client", "/usr/sbin/fail2ban-client"): "/usr/bin/fail2ban-client",
    }
    monkeypatch.setattr("fixplesk.rescue.checks_firewall.resolve_bin", lambda c: bin_map.get(tuple(c)))
    findings, _gaps = diagnose_firewall(_ban_runner(), root=Path("/"))
    assert len(findings) == 1
    f = findings[0]
    assert "<TWOJE_IP>" not in " ".join(f.suggested_commands)
    assert "203.0.113.45" in f.detail
    assert f.evidence["caller_ip"] == "203.0.113.45"
    assert "198.51.100.99" in f.evidence["banned_ips"]
    assert any("fixplesk rescue unban" in cmd for cmd in f.suggested_commands)

    report = RescueReport(
        mode="live",
        root_path="/",
        overall_status="degraded",
        checks_run=["firewall"],
        findings=findings,
    )
    txt = render_text(report)
    assert "jail plesk-modsecurity: 203.0.113.45, 198.51.100.99" in txt
    assert "jail sshd: 203.0.113.45" in txt
    assert "twoje_ip: 203.0.113.45" in txt


def test_interactive_select_unban_paths() -> None:
    entries = build_ban_entries(
        {"plesk-modsecurity": ["203.0.113.45", "198.51.100.99"], "sshd": ["203.0.113.45"]},
        caller_ip="203.0.113.45",
    )
    assert entries[0].ip == "203.0.113.45"
    assert entries[0].is_caller_ip is True

    # Enter picks pre-filled caller_ip, confirm 't', whitelist 't'
    answers_me = iter(["", "t", "t"])
    ips, apply_ok, wl_ok = interactive_select_unban(
        entries, caller_ip="203.0.113.45", input_fn=lambda _p: next(answers_me), output_fn=lambda _m: None
    )
    assert ips == ["203.0.113.45"]
    assert apply_ok is True
    assert wl_ok is True

    # KVM (no caller_ip): choose multiple by index "1,2", confirm 't', no whitelist
    entries_kvm = build_ban_entries(
        {"plesk-modsecurity": ["203.0.113.45", "198.51.100.99"], "sshd": ["203.0.113.45"]},
        caller_ip=None,
    )
    answers_multi = iter(["1,2", "t", ""])
    ips2, apply2, wl2 = interactive_select_unban(
        entries_kvm, caller_ip=None, input_fn=lambda _p: next(answers_multi), output_fn=lambda _m: None
    )
    assert ips2 == ["203.0.113.45", "198.51.100.99"]
    assert apply2 is True
    assert wl2 is False

    # Fail-closed default on Enter at confirmation prompt -> cancelled/False
    answers_abort = iter(["all", "", ""])
    ips3, apply3, wl3 = interactive_select_unban(
        entries_kvm, caller_ip=None, input_fn=lambda _p: next(answers_abort), output_fn=lambda _m: None
    )
    assert len(ips3) == 2
    assert apply3 is False
    assert wl3 is False

    # Cancel with 'n'
    ips4, apply4, wl4 = interactive_select_unban(
        entries_kvm, caller_ip=None, input_fn=lambda _p: "n", output_fn=lambda _m: None
    )
    assert ips4 == []
    assert apply4 is False


def test_run_fail2ban_unban_dry_run_apply_and_cli(capsys: pytest.CaptureFixture[str]) -> None:
    runner = _ban_runner()
    dry = run_fail2ban_unban(
        runner,
        use_caller_ip=True,
        whitelist=True,
        dry_run=True,
        fail2ban_bin="/usr/bin/fail2ban-client",
        env={"SSH_CLIENT": "203.0.113.45 1234 22"},
    )
    assert dry.applied is False
    assert dry.selected_ips == ["203.0.113.45"]
    assert ["/usr/bin/fail2ban-client", "set", "sshd", "unbanip", "203.0.113.45"] in dry.commands
    assert ["/usr/bin/fail2ban-client", "set", "sshd", "addignoreip", "203.0.113.45"] in dry.commands
    assert not any("unbanip" in c for c in runner.calls)

    applied = run_fail2ban_unban(
        runner,
        ips=["203.0.113.45"],
        apply=True,
        fail2ban_bin="/usr/bin/fail2ban-client",
        env={},
    )
    assert applied.applied is True
    assert ("/usr/bin/fail2ban-client", "set", "plesk-modsecurity", "unbanip", "203.0.113.45") in runner.calls
    assert ("/usr/bin/fail2ban-client", "set", "sshd", "unbanip", "203.0.113.45") in runner.calls
    assert "EXECUTED COMMANDS" in render_unban_text(applied)

    with pytest.raises(ConfigurationError):
        run_fail2ban_unban(runner, use_caller_ip=True, fail2ban_bin="/usr/bin/fail2ban-client", env={})

    assert main(["rescue", "unban", "--dry-run", "--ip", "203.0.113.45", "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema_version"] == "fixplesk.rescue-unban/v1"
    assert payload["applied"] is False
    assert payload["selected_ips"] == ["203.0.113.45"]
