"""Unit and CLI tests for zero-config inside-the-server host rescue diagnostics."""
from __future__ import annotations

import json
import os
from pathlib import Path

from fixplesk.cli import main
from fixplesk.rescue import (
    PortBinding,
    diagnose_filesystem,
    diagnose_firewall,
    diagnose_plesk_core,
    diagnose_ssh,
    inspect_df_usage,
    inspect_firewall_outputs,
    inspect_kernel_messages,
    inspect_proc_mounts,
    inspect_rescue_packages,
    inspect_ssh_config_files,
    parse_ss_listening,
    parse_systemctl_show,
    render_markdown,
    render_text,
    run_rescue_triage,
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


def test_parse_ss_and_systemctl_show() -> None:
    ss_out = "\n".join([
        "Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process",
        'tcp   LISTEN 0      128    0.0.0.0:22         0.0.0.0:*    users:(("sshd",pid=101,fd=3))',
        'tcp   LISTEN 0      511    [::]:443           [::]:*       users:(("nginx",pid=202,fd=6))',
        'tcp   LISTEN 0      128    *:8443             *:*          users:(("sw-cp-serverd",pid=303,fd=4))',
    ])
    bindings = parse_ss_listening(ss_out)
    assert [(b.port, b.process) for b in bindings] == [(22, "sshd"), (443, "nginx"), (8443, "sw-cp-serverd")]

    show_out = "\n".join([
        "Id=ssh.service",
        "LoadState=loaded",
        "ActiveState=failed",
        "SubState=failed",
        "",
        "Id=ssh.socket",
        "LoadState=loaded",
        "ActiveState=inactive",
        "SubState=dead",
        "",
    ])
    probes = parse_systemctl_show(show_out)
    assert [(p.unit, p.active_state, p.sub_state) for p in probes] == [
        ("ssh.service", "failed", "failed"),
        ("ssh.socket", "inactive", "dead"),
    ]


def test_inspect_ssh_config_files_offline_root(tmp_path: Path) -> None:
    ssh_dir = tmp_path / "etc" / "ssh"
    conf_d = ssh_dir / "sshd_config.d"
    pam_d = tmp_path / "etc" / "pam.d"
    conf_d.mkdir(parents=True)
    pam_d.mkdir(parents=True)
    (ssh_dir / "sshd_config").write_text("PermitRootLogin no\nPasswordAuthentication no\n", encoding="utf-8")
    (conf_d / "50-custom.conf").write_text("Port 2222\n", encoding="utf-8")
    host_key = ssh_dir / "ssh_host_ed25519_key"
    host_key.write_text("PRIVATE KEY MATERIAL\n", encoding="utf-8")
    os.chmod(host_key, 0o644)

    findings, meta = inspect_ssh_config_files(tmp_path, expected_port=22)
    ids = {f.id for f in findings}
    assert meta["ports"] == [2222]
    assert {"ssh-port-mismatch", "ssh-host-key-perms", "ssh-pam-missing", "ssh-root-auth-lockout"} <= ids


def test_diagnose_ssh_live_with_socket_conflict_syntax_and_redaction(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr("fixplesk.rescue.checks_ssh.is_live_root", lambda _r: True)
    (tmp_path / "etc" / "ssh").mkdir(parents=True)
    (tmp_path / "etc" / "ssh" / "sshd_config").write_text("Port 22\n", encoding="utf-8")

    bin_map = {
        ("/usr/sbin/sshd", "/sbin/sshd"): "/usr/sbin/sshd",
        ("/usr/bin/systemctl", "/bin/systemctl"): "/usr/bin/systemctl",
        ("/usr/bin/journalctl", "/bin/journalctl"): "/usr/bin/journalctl",
        ("/usr/bin/ss", "/bin/ss", "/usr/sbin/ss"): "/usr/bin/ss",
    }
    monkeypatch.setattr("fixplesk.rescue.checks_ssh.resolve_bin", lambda c: bin_map.get(tuple(c)))

    runner = _FakeRunner({
        ("/usr/sbin/sshd", "-t"): CommandResult(
            ("/usr/sbin/sshd", "-t"), 255, stderr="/etc/ssh/sshd_config line 9: Bad option secret=tok123\n"
        ),
        ("/usr/bin/systemctl", "show"): CommandResult(
            ("/usr/bin/systemctl", "show"),
            0,
            stdout="Id=sshd.service\nLoadState=loaded\nActiveState=failed\nSubState=failed\n\nId=ssh.socket\nLoadState=loaded\nActiveState=active\nSubState=listening\n\n",
        ),
        ("/usr/bin/journalctl", "-u", "sshd.service"): CommandResult(
            ("/usr/bin/journalctl", "-u", "sshd.service"), 0, stdout="error: API_KEY=supersecret failed to bind\n"
        ),
        ("/usr/bin/ss", "-tulpn"): CommandResult(("/usr/bin/ss", "-tulpn"), 0, stdout="Netid State Recv-Q Send-Q Local:Port Peer:Port\n"),
    })

    findings, ports, services, gaps = diagnose_ssh(runner, root=tmp_path, expected_port=22)
    ids = {f.id for f in findings}
    assert {"ssh-missing-run-dir", "ssh-sshd-config-syntax", "ssh-socket-conflict", "ssh-not-listening"} <= ids
    assert ports == []
    assert any("supersecret" not in line for probe in services for line in probe.recent_errors)
    assert gaps == []


def test_diagnose_plesk_core_detects_down_services_nginx_dpkg_and_ports(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr("fixplesk.rescue.checks_plesk.is_live_root", lambda _r: True)
    log_dir = tmp_path / "var" / "log" / "plesk" / "install"
    log_dir.mkdir(parents=True)
    (log_dir / "autoinstaller3.log").write_text("FATAL: package sw-cp-server failed with exit 1\n", encoding="utf-8")

    bin_map = {
        ("/usr/bin/systemctl", "/bin/systemctl"): "/usr/bin/systemctl",
        ("/usr/bin/journalctl", "/bin/journalctl"): "/usr/bin/journalctl",
        ("/usr/sbin/nginx", "/sbin/nginx"): "/usr/sbin/nginx",
        ("/usr/sbin/apache2ctl", "/usr/sbin/httpd"): "/usr/sbin/apache2ctl",
        ("/usr/bin/dpkg",): "/usr/bin/dpkg",
    }
    monkeypatch.setattr("fixplesk.rescue.checks_plesk.resolve_bin", lambda c: bin_map.get(tuple(c)))

    runner = _FakeRunner({
        ("/usr/bin/systemctl", "show"): CommandResult(
            ("/usr/bin/systemctl", "show"),
            0,
            stdout=(
                "Id=sw-cp-server.service\nLoadState=loaded\nActiveState=failed\nSubState=failed\n\n"
                "Id=nginx.service\nLoadState=loaded\nActiveState=inactive\nSubState=dead\n\n"
            ),
        ),
        ("/usr/bin/journalctl", "-u", "sw-cp-server.service"): CommandResult(
            ("/usr/bin/journalctl", "-u", "sw-cp-server.service"), 0, stdout="bind 8443 failed\n"
        ),
        ("/usr/bin/systemctl", "--failed"): CommandResult(
            ("/usr/bin/systemctl", "--failed"), 0, stdout="mariadb.service loaded failed failed MariaDB\n"
        ),
        ("/usr/sbin/nginx", "-t"): CommandResult(("/usr/sbin/nginx", "-t"), 1, stderr="nginx: [emerg] unknown directive"),
        ("/usr/sbin/apache2ctl", "-t"): CommandResult(("/usr/sbin/apache2ctl", "-t"), 0, stdout="Syntax OK"),
        ("/usr/bin/dpkg", "--audit"): CommandResult(("/usr/bin/dpkg", "--audit"), 1, stdout="plesk-core unpacked only"),
    })

    findings, _svcs, gaps = diagnose_plesk_core(
        runner,
        root=tmp_path,
        listening_ports=[PortBinding(proto="tcp", local_addr="0.0.0.0", port=22, process="sshd")],
    )
    ids = {f.id for f in findings}
    assert {
        "plesk-installer-errors",
        "plesk-unit-down:sw-cp-server.service",
        "plesk-unit-down:nginx.service",
        "plesk-other-failed-units",
        "plesk-web-config-invalid:nginx",
        "plesk-dpkg-audit-dirty",
        "plesk-panel-port-missing",
        "plesk-https-port-missing",
    } <= ids
    assert gaps == []


def test_firewall_reject_drop_and_fail2ban_bans(monkeypatch) -> None:
    findings_pure = inspect_firewall_outputs(
        iptables_stdout=":INPUT DROP [0:0]\n-A INPUT -p tcp --dport 22 -j REJECT --reject-with tcp-reset\n",
        nft_stdout="tcp dport { 80, 443 } reject with tcp reset\n",
        ufw_stdout="Status: active\nDefault: deny (incoming), allow (outgoing)\n80/tcp ALLOW IN Anywhere\n",
    )
    ids_pure = {f.id for f in findings_pure}
    assert {"fw-port-blocked-reject", "fw-ufw-missing-ssh-allow"} <= ids_pure

    monkeypatch.setattr("fixplesk.rescue.checks_firewall.is_live_root", lambda _r: True)
    bin_map = {
        ("/usr/sbin/iptables-save", "/sbin/iptables-save"): "/usr/sbin/iptables-save",
        ("/usr/sbin/nft", "/sbin/nft"): "/usr/sbin/nft",
        ("/usr/sbin/ufw", "/usr/bin/ufw"): None,
        ("/usr/bin/fail2ban-client", "/usr/sbin/fail2ban-client"): "/usr/bin/fail2ban-client",
    }
    monkeypatch.setattr("fixplesk.rescue.checks_firewall.resolve_bin", lambda c: bin_map.get(tuple(c)))
    runner = _FakeRunner({
        ("/usr/sbin/iptables-save",): CommandResult(("/usr/sbin/iptables-save",), 0, stdout="-A INPUT -p tcp --dport 443 -j DROP\n"),
        ("/usr/sbin/nft", "list", "ruleset"): CommandResult(("/usr/sbin/nft", "list", "ruleset"), 0, stdout=""),
        ("/usr/bin/fail2ban-client", "status"): CommandResult(
            ("/usr/bin/fail2ban-client", "status"), 0, stdout="Status\n|- Number of jail:\t1\n`- Jail list:\tsshd\n"
        ),
        ("/usr/bin/fail2ban-client", "status", "sshd"): CommandResult(
            ("/usr/bin/fail2ban-client", "status", "sshd"),
            0,
            stdout="Status for the jail: sshd\n`- Actions\n   |- Currently banned:\t1\n   `- Banned IP list:\t203.0.113.10\n",
        ),
    })
    findings, gaps = diagnose_firewall(runner, root=Path("/"))
    assert {"fw-port-blocked-drop", "fw-fail2ban-active-bans"} <= {f.id for f in findings}
    assert gaps == []


def test_filesystem_ro_inodes_lsof_and_oom(tmp_path: Path, monkeypatch) -> None:
    assert {f.id for f in inspect_proc_mounts("/dev/sda1 / ext4 ro,relatime 0 0\n")} == {"fs-readonly-mount"}
    df_inodes = "Filesystem Inodes IUsed IFree IUse% Mounted on\n/dev/sda1 100000 100000 0 100% /\n"
    assert {f.id for f in inspect_df_usage(df_inodes, inode_mode=True)} == {"fs-inode-exhausted:/"}
    kmsg = "Out of memory: Killed process 444 (mysqld) total-vm:2000kB\nEXT4-fs error (device sda1): Remounting filesystem read-only\n"
    assert {f.id for f in inspect_kernel_messages(kmsg)} == {"fs-kernel-oom-killer", "fs-kernel-io-errors"}

    monkeypatch.setattr("fixplesk.rescue.checks_fs.is_live_root", lambda _r: True)
    (tmp_path / "proc").mkdir()
    (tmp_path / "proc" / "mounts").write_text("/dev/sda1 /var ext4 ro,errors=remount-ro 0 0\n", encoding="utf-8")
    bin_map = {
        ("/usr/bin/df", "/bin/df"): "/usr/bin/df",
        ("/usr/bin/lsof", "/sbin/lsof", "/usr/sbin/lsof"): "/usr/bin/lsof",
        ("/usr/bin/journalctl", "/bin/journalctl"): "/usr/bin/journalctl",
        ("/usr/bin/dmesg", "/bin/dmesg"): None,
    }
    monkeypatch.setattr("fixplesk.rescue.checks_fs.resolve_bin", lambda c: bin_map.get(tuple(c)))
    lsof_rows = "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NLINK NAME\n" + "\n".join(
        f"nginx {i} root 1w REG 8,1 1000 0 /var/log/nginx/access.log (deleted)" for i in range(6)
    )
    runner = _FakeRunner({
        ("/usr/bin/df", "-PT"): CommandResult(("/usr/bin/df", "-PT"), 0, stdout="Filesystem Type 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 ext4 100 96 4 96% /\n"),
        ("/usr/bin/df", "-Pi"): CommandResult(("/usr/bin/df", "-Pi"), 0, stdout=df_inodes),
        ("/usr/bin/lsof", "+L1"): CommandResult(("/usr/bin/lsof", "+L1"), 0, stdout=lsof_rows),
        ("/usr/bin/journalctl", "-k"): CommandResult(("/usr/bin/journalctl", "-k"), 0, stdout=kmsg),
    })
    findings, gaps = diagnose_filesystem(runner, root=tmp_path)
    assert {"fs-readonly-mount", "fs-disk-full:/", "fs-inode-exhausted:/", "fs-deleted-open-files", "fs-kernel-oom-killer", "fs-kernel-io-errors"} <= {f.id for f in findings}
    assert gaps == []


def test_rescue_packages_and_cli_integration(tmp_path: Path, capsys) -> None:
    pkgs = inspect_rescue_packages()
    names = {p.package for p in pkgs}
    assert {"openssh-server", "iproute2", "lsof", "tmux", "etckeeper", "psutil", "fixop", "fixos"} <= names

    # Unprivileged access to authorized_keys must not crash inspect_ssh_config_files
    unpriv = tmp_path / "unpriv"
    (unpriv / "etc" / "ssh").mkdir(parents=True)
    (unpriv / "etc" / "ssh" / "sshd_config").write_text("PermitRootLogin no\nPasswordAuthentication no\n", encoding="utf-8")
    (unpriv / "root" / ".ssh").mkdir(parents=True)
    ak = unpriv / "root" / ".ssh" / "authorized_keys"
    ak.write_text("", encoding="utf-8")
    os.chmod(ak, 0o000)
    try:
        unpriv_findings, _ = inspect_ssh_config_files(unpriv, expected_port=22)
        assert not [f for f in unpriv_findings if f.id == "ssh-config-missing"]
    finally:
        os.chmod(ak, 0o600)

    # Healthy chroot root -> ok exit 0
    healthy = tmp_path / "healthy"
    (healthy / "etc" / "ssh").mkdir(parents=True)
    (healthy / "etc" / "ssh" / "sshd_config").write_text("Port 22\n", encoding="utf-8")
    report = run_rescue_triage(root=healthy, sections=("ssh", "packages"))
    assert report.overall_status == "ok"
    assert "fixplesk rescue [chroot_root]" in render_text(report)
    assert "# Raport ratunkowy hosta Plesk" in render_markdown(report)

    out_json = tmp_path / "rescue.json"
    assert main(["rescue", "triage", "--root", str(healthy), "--format", "json", "--output", str(out_json)]) == 0
    payload = json.loads(out_json.read_text(encoding="utf-8"))
    assert payload["schema_version"] == "fixplesk.rescue-report/v1"
    assert payload["overall_status"] == "ok"

    # Broken root missing sshd_config -> exit 3
    broken = tmp_path / "broken"
    broken.mkdir()
    rc = main(["rescue", "ssh-doctor", "--root", str(broken), "--format", "text"])
    assert rc == 3
    out = capsys.readouterr().out
    assert "ssh-config-missing" in out or "Brak pliku konfiguracji" in out
