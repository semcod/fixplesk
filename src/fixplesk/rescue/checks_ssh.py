"""Inside-the-host SSH daemon, socket-activation, permissions, and port diagnostics."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ..security import redact
from ..transport import Runner
from ._exec import (
    JOURNALCTL_CANDIDATES,
    SS_CANDIDATES,
    SSHD_CANDIDATES,
    SYSTEMCTL_CANDIDATES,
    is_live_root,
    resolve_bin,
    safe_run,
)
from .models import PortBinding, RescueFinding, ServiceProbe

_SS_LINE_RE = re.compile(r"^(tcp|udp)\s+\S+\s+\d+\s+\d+\s+(\S+)\s+\S+(?:\s+(.*))?$", re.IGNORECASE)
_PROC_RE = re.compile(r'users:\(\("([^"]+)"')
_KV_RE = re.compile(r"^(?:Id|LoadState|ActiveState|SubState)=(.*)$")


def parse_ss_listening(stdout: str) -> list[PortBinding]:
    """Parse ``ss -tulpn`` output into structured PortBinding entries."""
    bindings: list[PortBinding] = []
    for raw in stdout.splitlines():
        line = raw.strip()
        m = _SS_LINE_RE.match(line)
        if not m:
            continue
        proto, local_endpoint, rest = m.group(1).lower(), m.group(2), m.group(3) or ""
        if ":" not in local_endpoint:
            continue
        addr, _, port_str = local_endpoint.rpartition(":")
        try:
            port = int(port_str)
        except ValueError:
            continue
        proc_match = _PROC_RE.search(rest)
        proc = proc_match.group(1) if proc_match else ""
        bindings.append(PortBinding(proto=proto, local_addr=addr.strip("[]"), port=port, process=proc))
    return bindings


def _parse_sshd_config(root: Path) -> tuple[list[int], str | None, str | None, list[Path]]:
    main_cfg = root / "etc" / "ssh" / "sshd_config"
    files: list[Path] = [main_cfg] if main_cfg.is_file() else []
    conf_d = root / "etc" / "ssh" / "sshd_config.d"
    if conf_d.is_dir():
        files.extend(sorted(p for p in conf_d.glob("*.conf") if p.is_file()))

    ports: list[int] = []
    permit_root: str | None = None
    password_auth: str | None = None
    for path in files:
        try:
            content = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for raw in content.splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split(None, 1)
            if len(parts) < 2:
                continue
            key, val = parts[0].lower(), parts[1].strip()
            if key == "port":
                try:
                    ports.append(int(val.split()[0]))
                except ValueError:
                    continue
            elif key == "permitrootlogin":
                permit_root = val.lower()
            elif key == "passwordauthentication":
                password_auth = val.lower()
    return (ports or [22]), permit_root, password_auth, files


def inspect_ssh_config_files(root: Path, expected_port: int = 22) -> tuple[list[RescueFinding], dict[str, Any]]:
    """Inspect static SSH configuration, host key permissions, PAM, and authorized_keys."""
    findings: list[RescueFinding] = []
    ssh_dir = root / "etc" / "ssh"
    main_cfg = ssh_dir / "sshd_config"
    meta: dict[str, Any] = {"ports": [], "files": []}

    if not main_cfg.is_file():
        findings.append(RescueFinding(
            id="ssh-config-missing",
            area="ssh",
            severity="critical",
            title="Brak pliku konfiguracji /etc/ssh/sshd_config",
            detail=f"Nie znaleziono {main_cfg}; demon sshd nie uruchomi się poprawnie.",
            suggested_commands=["apt-get install --reinstall -y openssh-server"],
        ))
        return findings, meta

    ports, permit_root, password_auth, files = _parse_sshd_config(root)
    meta = {"ports": ports, "files": [str(f) for f in files], "permit_root": permit_root, "password_auth": password_auth}

    if expected_port not in ports:
        findings.append(RescueFinding(
            id="ssh-port-mismatch",
            area="ssh",
            severity="warning",
            title=f"SSH skonfigurowane na innym porcie niż {expected_port}: {ports}",
            detail=f"Pliki sshd_config definiują porty {ports}; połączenie na port {expected_port} zwróci Connection refused.",
            evidence={"configured_ports": ports, "expected_port": expected_port},
            suggested_commands=["grep -rnE '^\\s*Port\\b' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/"],
        ))

    if ssh_dir.is_dir():
        loose_keys = []
        for kp in sorted(ssh_dir.glob("ssh_host_*_key")):
            if kp.name.endswith(".pub") or not kp.is_file():
                continue
            try:
                mode = kp.stat().st_mode & 0o777
            except OSError:
                continue
            if mode & 0o077:
                loose_keys.append(f"{kp}:{oct(mode)}")
        if loose_keys:
            findings.append(RescueFinding(
                id="ssh-host-key-perms",
                area="ssh",
                severity="critical",
                title="Zbyt szerokie uprawnienia prywatnych kluczy hosta SSH",
                detail="sshd odmawia startu, jeśli prywatne klucze /etc/ssh/ssh_host_*_key są czytelne dla grupy lub innych.",
                evidence={"keys": loose_keys},
                suggested_commands=["chmod 600 /etc/ssh/ssh_host_*_key"],
            ))

    pam_dir = root / "etc" / "pam.d"
    if pam_dir.is_dir() and not (pam_dir / "sshd").is_file():
        findings.append(RescueFinding(
            id="ssh-pam-missing",
            area="ssh",
            severity="error",
            title="Brak konfiguracji PAM /etc/pam.d/sshd",
            detail="System używa /etc/pam.d, ale brakuje profilu sshd — logowanie będzie odrzucane.",
            suggested_commands=["apt-get install --reinstall -y openssh-server"],
        ))

    auth_keys = root / "root" / ".ssh" / "authorized_keys"
    try:
        has_keys: bool | None = auth_keys.is_file() and bool(auth_keys.read_text(encoding="utf-8", errors="replace").strip())
    except OSError:
        has_keys = None
    if permit_root == "no" and password_auth == "no" and has_keys is False:
        findings.append(RescueFinding(
            id="ssh-root-auth-lockout",
            area="ssh",
            severity="warning",
            title="Konfiguracja SSH blokuje logowanie root bez obecnych kluczy authorized_keys",
            detail="PermitRootLogin=no i PasswordAuthentication=no przy pustym /root/.ssh/authorized_keys.",
            evidence={"authorized_keys": str(auth_keys)},
        ))

    return findings, meta


def parse_systemctl_show(stdout: str) -> list[ServiceProbe]:
    """Parse ``systemctl show --property=Id,LoadState,ActiveState,SubState`` blocks."""
    probes: list[ServiceProbe] = []
    block: dict[str, str] = {}
    for raw in stdout.splitlines() + [""]:
        line = raw.strip()
        if not line:
            unit = block.get("Id", "").strip()
            if unit:
                load_state = block.get("LoadState", "")
                active_state = block.get("ActiveState", "unknown")
                probes.append(ServiceProbe(
                    unit=unit,
                    active_state=active_state,
                    sub_state=block.get("SubState", ""),
                    exists=(load_state != "not-found"),
                ))
            block = {}
            continue
        if "=" in line and _KV_RE.match(line):
            k, _, v = line.partition("=")
            block[k] = v.strip()
    return probes


def diagnose_ssh(
    runner: Runner | None,
    *,
    root: Path = Path("/"),
    expected_port: int = 22,
) -> tuple[list[RescueFinding], list[PortBinding], list[ServiceProbe], list[str]]:
    """Run read-only SSH configuration, systemd unit, and port-listener checks."""
    findings, meta = inspect_ssh_config_files(root, expected_port=expected_port)
    ports: list[PortBinding] = []
    services: list[ServiceProbe] = []
    gaps: list[str] = []

    if not is_live_root(root) or runner is None:
        return findings, ports, services, gaps

    if (root / "etc" / "ssh" / "sshd_config").is_file() and not (root / "run" / "sshd").is_dir():
        findings.append(RescueFinding(
            id="ssh-missing-run-dir",
            area="ssh",
            severity="critical",
            title="Brak katalogu izolacji przywilejów /run/sshd",
            detail="sshd bez katalogu /run/sshd natychmiast kończy pracę błędem 'Missing privilege separation directory: /run/sshd'.",
            suggested_commands=["mkdir -p /run/sshd && chmod 0755 /run/sshd"],
        ))

    sshd_bin = resolve_bin(SSHD_CANDIDATES)
    if sshd_bin:
        res = safe_run(runner, [sshd_bin, "-t"], label="sshd -t", gaps=gaps)
        if res is not None and res.returncode != 0:
            findings.append(RescueFinding(
                id="ssh-sshd-config-syntax",
                area="ssh",
                severity="critical",
                title="Błąd składni konfiguracji SSH (sshd -t)",
                detail=str(redact(res.stderr.strip() or res.stdout.strip() or "sshd -t zwrócił błąd"))[:600],
                suggested_commands=[f"{sshd_bin} -t"],
            ))
    else:
        gaps.append("sshd: brak binarki sshd w PATH")

    sys_bin = resolve_bin(SYSTEMCTL_CANDIDATES)
    jnl_bin = resolve_bin(JOURNALCTL_CANDIDATES)
    if sys_bin:
        res = safe_run(
            runner,
            [sys_bin, "show", "--property=Id,LoadState,ActiveState,SubState", "ssh.service", "sshd.service", "ssh.socket"],
            label="systemctl show ssh",
            gaps=gaps,
        )
        if res is not None and res.returncode == 0:
            probes = [p for p in parse_systemctl_show(res.stdout) if p.exists]
            for probe in probes:
                if probe.active_state != "active" and jnl_bin:
                    jres = safe_run(runner, [jnl_bin, "-u", probe.unit, "-n", "10", "--no-pager"], label=f"journalctl {probe.unit}", gaps=gaps)
                    if jres is not None and jres.stdout.strip():
                        probe.recent_errors = [str(redact(x)) for x in jres.stdout.splitlines()[-6:] if x.strip()]
                services.append(probe)

            by_id = {p.unit: p for p in probes}
            svc_active = any(by_id[u].active_state == "active" for u in ("ssh.service", "sshd.service") if u in by_id)
            sock = by_id.get("ssh.socket")
            if sock and sock.active_state != "active" and not svc_active:
                findings.append(RescueFinding(
                    id="ssh-socket-inactive",
                    area="ssh",
                    severity="critical",
                    title="Ani ssh.service/sshd.service, ani ssh.socket nie są aktywne",
                    detail="Usługa i gniazdo aktywacji SSH są zatrzymane/w stanie failed.",
                    evidence={"units": [p.model_dump(mode="json") for p in probes]},
                    suggested_commands=["sshd -t && systemctl restart ssh || systemctl restart sshd"],
                ))
            elif sock and sock.active_state == "active" and "sshd.service" in by_id and by_id["sshd.service"].active_state == "failed":
                findings.append(RescueFinding(
                    id="ssh-socket-conflict",
                    area="ssh",
                    severity="warning",
                    title="Możliwy konflikt socket-activation ssh.socket vs ssh.service/sshd.service",
                    detail="ssh.socket jest aktywny, a jednostka demona zgłasza failed (częste po upgrade Ubuntu 22.10+/24.04).",
                    suggested_commands=["systemctl status ssh.socket ssh.service --no-pager", "sshd -t"],
                ))
            elif not svc_active and not (sock and sock.active_state == "active"):
                findings.append(RescueFinding(
                    id="ssh-service-down",
                    area="ssh",
                    severity="critical",
                    title="Usługa SSH nie jest aktywna",
                    detail="Żadna załadowana jednostka SSH (ssh.service/sshd.service) nie ma stanu active.",
                    evidence={"units": [p.model_dump(mode="json") for p in probes]},
                    suggested_commands=["sshd -t && systemctl restart ssh || systemctl restart sshd"],
                ))
    else:
        gaps.append("systemctl: niedostępne w tym środowisku")

    ss_bin = resolve_bin(SS_CANDIDATES)
    if ss_bin:
        res = safe_run(runner, [ss_bin, "-tulpn"], label="ss -tulpn", gaps=gaps)
        if res is not None and res.returncode == 0:
            ports = parse_ss_listening(res.stdout)
            target_ports = set(meta.get("ports") or [expected_port]) | {expected_port}
            if not any(b.proto == "tcp" and b.port in target_ports for b in ports):
                findings.append(RescueFinding(
                    id="ssh-not-listening",
                    area="ssh",
                    severity="critical",
                    title=f"Brak nasłuchu TCP dla SSH (oczekiwano portów {sorted(target_ports)})",
                    detail="Żaden proces nie nasłuchuje na porcie SSH; połączenia przychodzące dostają Connection refused.",
                    evidence={"expected_ports": sorted(target_ports), "listening_count": len(ports)},
                    suggested_commands=[
                        "sshd -t && systemctl restart ssh sshd",
                        "journalctl -u ssh -u sshd -n 40 --no-pager",
                    ],
                ))
    else:
        gaps.append("ss: brak narzędzia iproute2 (ss)")

    return findings, ports, services, gaps


__all__ = [
    "diagnose_ssh",
    "inspect_ssh_config_files",
    "parse_ss_listening",
    "parse_systemctl_show",
]
