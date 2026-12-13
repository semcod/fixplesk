"""Unit and CLI tests for extended rescue checks: network, vhosts, and system."""
from __future__ import annotations

import json
import os
from pathlib import Path

from fixplesk.cli import main
from fixplesk.rescue import (
    diagnose_network,
    diagnose_system,
    diagnose_vhosts,
    inspect_hosts_deny,
    inspect_hung_processes,
    inspect_ip_state,
    inspect_loadavg,
    inspect_meminfo,
    inspect_mysql_error_log,
    inspect_nginx_ulimit,
    inspect_php_fpm_units,
    inspect_plesk_firewall_script,
    inspect_psa_configurations,
    inspect_rescue_cmdline,
    inspect_resolv_conf,
    inspect_timedatectl,
    inspect_vhost_nginx_confs,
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


def test_network_checks_static_live_and_cli(tmp_path: Path, monkeypatch) -> None:
    assert {f.id for f in inspect_hosts_deny("# comment\nsshd: ALL\n")} == {"net-tcpwrappers-deny"}
    assert {f.id for f in inspect_resolv_conf("# empty resolv\n")} == {"net-dns-no-nameserver"}
    assert inspect_resolv_conf("nameserver 1.1.1.1\n") == []
    assert {f.id for f in inspect_rescue_cmdline("BOOT_IMAGE=/vmlinuz root=/dev/sda1 systemd.unit=rescue.target\n")} == {
        "net-rescue-or-emergency-boot"
    }
    assert {
        f.id
        for f in inspect_ip_state(
            ip_addr_stdout="lo UNKNOWN 127.0.0.1/8\neth0 DOWN \n",
            ip_route_stdout="10.0.0.0/24 dev eth0 proto kernel\n",
        )
    } == {"net-no-up-interface", "net-no-default-route"}
    assert {
        f.id
        for f in inspect_plesk_firewall_script("iptables -A INPUT -p tcp --dport 22 -j REJECT\n")
    } == {"net-plesk-firewall-blocking"}

    chroot = tmp_path / "netroot"
    (chroot / "etc").mkdir(parents=True)
    (chroot / "proc").mkdir(parents=True)
    fw_dir = chroot / "usr" / "local" / "psa" / "var" / "modules" / "firewall"
    fw_dir.mkdir(parents=True)
    (chroot / "etc" / "hosts.deny").write_text("ALL: ALL\n", encoding="utf-8")
    (chroot / "etc" / "resolv.conf").write_text("# none\n", encoding="utf-8")
    (chroot / "proc" / "cmdline").write_text("rescue\n", encoding="utf-8")
    (fw_dir / "firewall-active.sh").write_text("iptables -A INPUT -p tcp --dport 443 -j DROP\n", encoding="utf-8")

    out_json = tmp_path / "net-report.json"
    rc = main(["rescue", "network", "--root", str(chroot), "--format", "json", "--output", str(out_json)])
    assert rc == 3
    ids = {f["id"] for f in json.loads(out_json.read_text(encoding="utf-8"))["findings"]}
    assert {
        "net-tcpwrappers-deny",
        "net-dns-no-nameserver",
        "net-rescue-or-emergency-boot",
        "net-plesk-firewall-blocking",
    } <= ids

    monkeypatch.setattr("fixplesk.rescue.checks_network.is_live_root", lambda _r: True)
    bin_map = {
        ("/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"): "/sbin/ip",
        ("/usr/bin/systemctl", "/bin/systemctl"): "/usr/bin/systemctl",
    }
    monkeypatch.setattr("fixplesk.rescue.checks_network.resolve_bin", lambda c: bin_map.get(tuple(c)))
    runner = _FakeRunner({
        ("/sbin/ip", "-br", "addr"): CommandResult(("/sbin/ip", "-br", "addr"), 0, stdout="lo UNKNOWN 127.0.0.1/8\neth0 DOWN\n"),
        ("/sbin/ip", "route"): CommandResult(("/sbin/ip", "route"), 0, stdout="192.168.1.0/24 dev eth0\n"),
        ("/usr/bin/systemctl", "is-active", "rescue.target"): CommandResult(("/usr/bin/systemctl", "is-active", "rescue.target"), 0, stdout="active\n"),
        ("/usr/bin/systemctl", "is-active", "emergency.target"): CommandResult(("/usr/bin/systemctl", "is-active", "emergency.target"), 3, stdout="inactive\n"),
    })
    live_findings, live_gaps = diagnose_network(runner, root=tmp_path / "missing-live")
    assert {"net-dns-no-nameserver", "net-no-up-interface", "net-no-default-route", "net-rescue-or-emergency-boot"} <= {
        f.id for f in live_findings
    }
    assert live_gaps == []


def test_vhost_checks_and_cli(tmp_path: Path, monkeypatch) -> None:
    sys_dir = tmp_path / "var" / "www" / "vhosts" / "system" / "subactor.com" / "conf"
    sys_dir.mkdir(parents=True)
    (sys_dir / "vhost_nginx.conf").write_text("location / {\n  proxy_pass http://127.0.0.1:8080;\n}\n", encoding="utf-8")

    out_json = tmp_path / "vhosts.json"
    assert main(["rescue", "vhosts", "--root", str(tmp_path), "--domain", "subactor.com", "--format", "json", "--output", str(out_json)]) == 3
    assert {f["id"] for f in json.loads(out_json.read_text(encoding="utf-8"))["findings"]} == {"vhost-duplicate-location-root"}

    assert inspect_vhost_nginx_confs(tmp_path, domains=["other.com"]) == []
    ulimit_findings = inspect_nginx_ulimit(limit_nofile=16384, worker_rlimit_nofile=8192, domain_count=120)
    assert len(ulimit_findings) == 1
    assert ulimit_findings[0].evidence["recommended_target"] == 32768
    assert inspect_nginx_ulimit(limit_nofile=16384, worker_rlimit_nofile=32768, domain_count=120) == []
    assert {f.id for f in inspect_psa_configurations("subactor.com\ncybermysz.pl\n")} == {"vhost-psa-configurations-broken"}
    assert {
        f.id
        for f in inspect_php_fpm_units("plesk-php82-fpm.service loaded failed failed Plesk PHP 8.2\n")
    } == {"vhost-php-fpm-down"}

    monkeypatch.setattr("fixplesk.rescue.checks_vhosts.is_live_root", lambda _r: True)
    ulimit_dir = tmp_path / "etc" / "nginx"
    ulimit_dir.mkdir(parents=True)
    (ulimit_dir / "ulimit.global_params").write_text("worker_rlimit_nofile 8192;\n", encoding="utf-8")
    bin_map = {
        ("/usr/sbin/plesk", "/sbin/plesk"): "/usr/sbin/plesk",
        ("/usr/bin/systemctl", "/bin/systemctl"): "/usr/bin/systemctl",
    }
    monkeypatch.setattr("fixplesk.rescue.checks_vhosts.resolve_bin", lambda c: bin_map.get(tuple(c)))
    runner = _FakeRunner({
        ("/usr/bin/systemctl", "list-units"): CommandResult(
            ("/usr/bin/systemctl", "list-units"), 0, stdout="plesk-php83-fpm.service loaded inactive dead PHP\n"
        ),
        ("/usr/sbin/plesk", "db"): CommandResult(("/usr/sbin/plesk", "db"), 0, stdout="subactor.com\n"),
        ("/usr/sbin/plesk", "bin", "site", "-l"): CommandResult(
            ("/usr/sbin/plesk", "bin", "site", "-l"), 0, stdout="\n".join(f"d{i}.com" for i in range(105))
        ),
        ("/usr/bin/systemctl", "show", "nginx"): CommandResult(("/usr/bin/systemctl", "show", "nginx"), 0, stdout="16384\n"),
        ("/usr/sbin/plesk", "bin", "site", "--info", "subactor.com"): CommandResult(("/usr/sbin/plesk", "bin", "site", "--info", "subactor.com"), 0, stdout="WWW-Root: /var/www/vhosts/subactor.com/httpdocs\n"),
        ("/usr/sbin/plesk", "repair", "fs", "-n", "subactor.com"): CommandResult(("/usr/sbin/plesk", "repair", "fs", "-n", "subactor.com"), 1, stdout="Incorrect permissions\n"),
        ("/usr/sbin/plesk", "bin", "site", "--info", "umami.ifuri.com"): CommandResult(("/usr/sbin/plesk", "bin", "site", "--info", "umami.ifuri.com"), 1, stderr="Not found"),
    })
    findings, gaps = diagnose_vhosts(runner, root=tmp_path, domains=("subactor.com", "umami.ifuri.com"))
    assert {
        "vhost-duplicate-location-root",
        "vhost-php-fpm-down",
        "vhost-psa-configurations-broken",
        "vhost-nginx-ulimit-low",
        "vhost-fs-permissions-error:subactor.com",
        "vhost-domain-not-found:umami.ifuri.com",
    } <= {f.id for f in findings}
    assert gaps == []


def test_system_checks_and_cli(tmp_path: Path, monkeypatch) -> None:
    assert {
        f.id
        for f in inspect_meminfo("MemTotal:        1000000 kB\nMemAvailable:     30000 kB\nSwapTotal: 100000 kB\nSwapFree: 5000 kB\n")
    } == {"sys-memory-low", "sys-swap-high"}
    assert {f.id for f in inspect_loadavg("14.50 11.20 8.10 3/400 1234", cpu_count=2)} == {"sys-high-load"}
    assert {f.id for f in inspect_timedatectl("NTPSynchronized=no\n")} == {"sys-clock-unsynced"}
    assert {
        f.id for f in inspect_mysql_error_log(["2026-12-13 [ERROR] InnoDB: Database page corruption on disk, password=secret123"])
    } == {"sys-mariadb-errors"}
    assert {
        f.id for f in inspect_hung_processes("D    101 mysqld\nD    102 nginx\nD+   103 sync\nS    104 sshd\n")
    } == {"sys-io-hung-processes"}

    sys_root = tmp_path / "sysroot"
    (sys_root / "proc").mkdir(parents=True)
    (sys_root / "var" / "log" / "mysql").mkdir(parents=True)
    (sys_root / "proc" / "meminfo").write_text("MemTotal: 1000000 kB\nMemAvailable: 20000 kB\n", encoding="utf-8")
    (sys_root / "proc" / "loadavg").write_text("25.00 20.00 18.00 2/200 1\n", encoding="utf-8")
    (sys_root / "var" / "log" / "mysql" / "error.log").write_text("mysqld: error Too many connections\n", encoding="utf-8")

    monkeypatch.setattr(os, "cpu_count", lambda: 4)
    out_json = tmp_path / "system.json"
    assert main(["rescue", "system", "--root", str(sys_root), "--format", "json", "--output", str(out_json)]) == 3
    ids = {f["id"] for f in json.loads(out_json.read_text(encoding="utf-8"))["findings"]}
    assert {"sys-memory-low", "sys-high-load", "sys-mariadb-errors"} <= ids

    monkeypatch.setattr("fixplesk.rescue.checks_system.is_live_root", lambda _r: True)
    bin_map = {
        ("/usr/bin/timedatectl", "/bin/timedatectl"): "/usr/bin/timedatectl",
        ("/usr/bin/ps", "/bin/ps"): "/usr/bin/ps",
        ("/usr/sbin/plesk", "/sbin/plesk"): "/usr/sbin/plesk",
    }
    monkeypatch.setattr("fixplesk.rescue.checks_system.resolve_bin", lambda c: bin_map.get(tuple(c)))
    runner = _FakeRunner({
        ("/usr/bin/timedatectl", "show"): CommandResult(("/usr/bin/timedatectl", "show"), 0, stdout="NTPSynchronized=no\n"),
        ("/usr/bin/ps", "-eo"): CommandResult(("/usr/bin/ps", "-eo"), 0, stdout="D 1 a\nD 2 b\nD 3 c\n"),
        ("/usr/sbin/plesk", "db"): CommandResult(("/usr/sbin/plesk", "db"), 1, stderr="Can't connect to local MySQL server"),
    })
    live_findings, live_gaps = diagnose_system(runner, root=sys_root)
    assert {"sys-clock-unsynced", "sys-io-hung-processes", "sys-plesk-db-unreachable"} <= {f.id for f in live_findings}
    assert live_gaps == []
