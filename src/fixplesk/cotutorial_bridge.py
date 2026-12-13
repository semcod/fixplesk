"""Dynamic Cotutorial & contract-mandate bridge for guarded Plesk server recovery."""
from __future__ import annotations

import hashlib
import json
import re
import shlex
import shutil
import socket
import ssl
import subprocess
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Literal, Sequence

from pydantic import Field

from .allowlist import CommandAllowlist
from .errors import ConfigurationError
from .models import Model, Plan
from .recipes import RemediationRecipe, builtin_recipes, verify_recipe_pin
from .rescue.models import RescueReport
from .security import atomic_write

_HOST_OR_DOMAIN_RE = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
    r"|^(?:(?:25[0-5]|2[0-4]\d|1?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|1?\d\d?)$"
)
_SSH_ENTRY_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")
_SLUG_RE = re.compile(r"[^a-z0-9-]+")


class PortProbeResult(Model):
    port: int = Field(ge=1, le=65535)
    reachable: bool
    status: Literal["open", "connection_refused", "timeout", "dns_error", "error"]
    latency_ms: float | None = Field(default=None, ge=0.0)
    detail: str = ""


class HttpProbeResult(Model):
    domain: str
    url: str
    reachable: bool
    status_code: int | None = None
    error: str = ""


class ServerReachabilityReport(Model):
    host: str
    resolved_ips: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)
    domain_ips: dict[str, list[str]] = Field(default_factory=dict)
    ports: list[PortProbeResult] = Field(default_factory=list)
    http_checks: list[HttpProbeResult] = Field(default_factory=list)
    diagnosis: Literal[
        "unreachable_all_refused",
        "unreachable_timeout",
        "ssh_unreachable",
        "web_degraded",
        "reachable_healthy",
        "dns_failed",
        "offline_unprobed",
    ]
    recommended_recipe: str
    summary: str
    probed_at: str


class LockerlessReadiness(Model):
    ssh_entry: str
    host: str
    lockerless_available: bool
    entry_configured: bool
    detected_entries: list[str] = Field(default_factory=list)
    recommended_commands: list[str] = Field(default_factory=list)
    summary: str


class CotutorialDoctorReport(Model):
    host: str
    ssh_entry: str
    domains: list[str] = Field(default_factory=list)
    reachability: ServerReachabilityReport
    lockerless: LockerlessReadiness
    ready_for_remote_cotutorial: bool
    blockers: list[str] = Field(default_factory=list)
    kvm_rescue_commands: list[str] = Field(default_factory=list)
    next_actions: list[str] = Field(default_factory=list)
    recommended_recipe: str


def validate_host_or_domain(value: str) -> str:
    cleaned = str(value or "").strip()
    if not cleaned or not _HOST_OR_DOMAIN_RE.fullmatch(cleaned):
        raise ConfigurationError(
            f"Nieprawidłowa nazwa hosta lub domeny: {value!r}",
            error_code="FIXPLESK-COTUTORIAL-INPUT-001",
        )
    return cleaned.lower()


def validate_ssh_entry(value: str) -> str:
    cleaned = str(value or "").strip()
    if not cleaned or not _SSH_ENTRY_RE.fullmatch(cleaned):
        raise ConfigurationError(
            f"Nieprawidłowa nazwa wpisu Lockerless SSH: {value!r}",
            error_code="FIXPLESK-COTUTORIAL-INPUT-002",
        )
    return cleaned


def safe_tutorial_id(host: str, recipe_id: str) -> str:
    """Produce a deterministic Cotutorial ID without any 'sk-' secret-prefix collision."""
    raw = f"{host}-{recipe_id}".lower().replace(".", "-")
    slug = _SLUG_RE.sub("-", raw).strip("-")
    # Avoid 'sk-' anywhere in the tutorial ID (compat with older token boundary redactors).
    while "sk-" in slug:
        slug = slug.replace("sk-", "srv-")
    if not slug:
        slug = "target"
    return f"fixvhost-{slug[:64].strip('-')}"


def _default_resolver(name: str) -> list[str]:
    infos = socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for info in infos:
        ip = str(info[4][0])
        if ip not in ips:
            ips.append(ip)
    return ips


def _default_tcp_checker(ip: str, port: int, timeout: float) -> PortProbeResult:
    started = time.monotonic()
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            elapsed = round((time.monotonic() - started) * 1000.0, 2)
            return PortProbeResult(port=port, reachable=True, status="open", latency_ms=elapsed, detail="TCP open")
    except ConnectionRefusedError as exc:
        elapsed = round((time.monotonic() - started) * 1000.0, 2)
        return PortProbeResult(
            port=port,
            reachable=False,
            status="connection_refused",
            latency_ms=elapsed,
            detail=f"Connection refused ({exc.errno})",
        )
    except (TimeoutError, socket.timeout):
        elapsed = round((time.monotonic() - started) * 1000.0, 2)
        return PortProbeResult(port=port, reachable=False, status="timeout", latency_ms=elapsed, detail="TCP timeout")
    except OSError as exc:
        elapsed = round((time.monotonic() - started) * 1000.0, 2)
        return PortProbeResult(port=port, reachable=False, status="error", latency_ms=elapsed, detail=str(exc))


def _default_http_checker(domain: str, timeout: float) -> HttpProbeResult:
    url = f"https://{domain}/"
    req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "fixplesk-cotutorial-probe/1.0"})
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            return HttpProbeResult(domain=domain, url=url, reachable=True, status_code=int(resp.status))
    except urllib.error.HTTPError as exc:
        return HttpProbeResult(
            domain=domain,
            url=url,
            reachable=exc.code < 500,
            status_code=int(exc.code),
            error=f"HTTP {exc.code}",
        )
    except Exception as exc:
        return HttpProbeResult(domain=domain, url=url, reachable=False, status_code=None, error=str(exc))


def probe_server_reachability(
    host: str,
    domains: list[str] | tuple[str, ...] = (),
    *,
    ports: tuple[int, ...] = (22, 80, 443, 8443),
    ssh_port: int = 22,
    timeout: float = 3.0,
    check_http: bool = True,
    resolver: Callable[[str], list[str]] | None = None,
    tcp_checker: Callable[[str, int, float], PortProbeResult] | None = None,
    http_checker: Callable[[str, float], HttpProbeResult] | None = None,
) -> ServerReachabilityReport:
    """Run read-only external DNS, TCP port, and HTTPS checks (zero SSH connections)."""
    clean_host = validate_host_or_domain(host)
    clean_domains = [validate_host_or_domain(d) for d in (domains or [clean_host])]
    resolve_fn = resolver or _default_resolver
    tcp_fn = tcp_checker or _default_tcp_checker
    http_fn = http_checker or _default_http_checker

    try:
        resolved_ips = resolve_fn(clean_host)
    except OSError:
        resolved_ips = []

    domain_ips: dict[str, list[str]] = {}
    for domain in clean_domains:
        try:
            domain_ips[domain] = resolve_fn(domain)
        except OSError:
            domain_ips[domain] = []

    probed_at = datetime.now(timezone.utc).isoformat()

    if not resolved_ips:
        port_results = [
            PortProbeResult(port=p, reachable=False, status="dns_error", detail=f"DNS resolution failed for {clean_host}")
            for p in ports
        ]
        return ServerReachabilityReport(
            host=clean_host,
            resolved_ips=[],
            domains=clean_domains,
            domain_ips=domain_ips,
            ports=port_results,
            http_checks=[],
            diagnosis="dns_failed",
            recommended_recipe="plesk-server-recovery",
            summary=f"Host {clean_host} does not resolve in DNS; inspect domain DNS / origin IP before SSH.",
            probed_at=probed_at,
        )

    target_ip = resolved_ips[0]
    port_results = [tcp_fn(target_ip, p, timeout) for p in ports]
    http_results = [http_fn(d, timeout) for d in clean_domains] if check_http else []

    by_port = {r.port: r for r in port_results}
    all_refused = bool(port_results) and all(r.status == "connection_refused" for r in port_results)
    all_timeout = bool(port_results) and all(r.status == "timeout" for r in port_results)
    ssh_probe = by_port.get(ssh_port)
    web_closed = any(p in by_port and not by_port[p].reachable for p in (80, 443, 8443))
    http_bad = any((not h.reachable) or (h.status_code is not None and h.status_code >= 500) for h in http_results)

    if all_refused:
        diagnosis: Literal[
            "unreachable_all_refused",
            "unreachable_timeout",
            "ssh_unreachable",
            "web_degraded",
            "reachable_healthy",
            "dns_failed",
            "offline_unprobed",
        ] = "unreachable_all_refused"
        recommended = "plesk-server-recovery"
        summary = (
            f"{clean_host} ({target_ip}) returns TCP Connection refused across all checked ports "
            f"{[r.port for r in port_results]}. Simultaneous TCP RST indicates Fail2Ban/host firewall "
            "REJECT blocking this IP, stopped daemons (sshd/nginx/apache2/sw-cp-server), or rescue mode; "
            "VPS KVM/VNC console recovery + Lockerless SSH onboarding are required before automated repair."
        )
    elif all_timeout:
        diagnosis = "unreachable_timeout"
        recommended = "plesk-server-recovery"
        summary = (
            f"{clean_host} ({target_ip}) times out on all checked ports {[r.port for r in port_results]}. "
            "Check VPS power state, upstream provider firewall, or packet drop rules via KVM console."
        )
    elif ssh_probe is not None and not ssh_probe.reachable:
        diagnosis = "ssh_unreachable"
        recommended = "plesk-server-recovery"
        summary = (
            f"{clean_host} ({target_ip}) refuses/blocks SSH port {ssh_port} ({ssh_probe.status}). "
            "Restore SSH reachability or alternate SSH port in Lockerless via VPS console first."
        )
    elif web_closed or http_bad:
        diagnosis = "web_degraded"
        recommended = "vhost-nginx-reconfigure"
        summary = (
            f"{clean_host} ({target_ip}) SSH is reachable, but web ports or HTTPS checks failed. "
            "Proceed through Cotutorial remote diagnostics, httpdmng/nginx-config validation, and reload."
        )
    else:
        diagnosis = "reachable_healthy"
        recommended = "vhost-fs-permissions"
        summary = (
            f"{clean_host} ({target_ip}) ports {[r.port for r in port_results if r.reachable]} and HTTPS checks are reachable. "
            "Use single-domain Plesk FS audit and ulimit verification via Cotutorial + Lockerless SSH."
        )

    return ServerReachabilityReport(
        host=clean_host,
        resolved_ips=resolved_ips,
        domains=clean_domains,
        domain_ips=domain_ips,
        ports=port_results,
        http_checks=http_results,
        diagnosis=diagnosis,
        recommended_recipe=recommended,
        summary=summary,
        probed_at=probed_at,
    )


def _offline_unprobed_report(host: str, domains: list[str], recipe_id: str) -> ServerReachabilityReport:
    return ServerReachabilityReport(
        host=host,
        resolved_ips=[],
        domains=domains,
        domain_ips={},
        ports=[],
        http_checks=[],
        diagnosis="offline_unprobed",
        recommended_recipe=recipe_id,
        summary=f"Offline bundle generated for {host}; Wave 0 will capture live external DNS/TCP/HTTPS probes before any remote step.",
        probed_at=datetime.now(timezone.utc).isoformat(),
    )


def _validate_core_commands_with_allowlist() -> list[list[str]]:
    """Verify helper command primitives stay inside CommandAllowlist."""
    al = CommandAllowlist()
    sample_commands = [
        ["/usr/sbin/plesk", "bin", "site", "--info", "example.com"],
        ["/usr/sbin/plesk", "repair", "fs", "-n", "-verbose", "example.com"],
        ["/usr/sbin/plesk", "repair", "fs", "-y", "example.com"],
        ["/opt/psa/admin/bin/httpdmng", "--reconfigure-domain", "example.com"],
        ["/opt/psa/admin/bin/nginx-config", "-t"],
        ["/usr/sbin/apache2ctl", "-t"],
        ["/usr/sbin/nginx", "-t"],
        ["/usr/bin/systemctl", "reload", "nginx"],
    ]
    return [al.validate(cmd, require_root=False) for cmd in sample_commands]


def render_recovery_helper_script(
    *,
    host: str,
    ssh_entry: str,
    domains: list[str],
    recipe_id: str,
    min_ulimit: int = 16384,
    ssh_port: int = 22,
) -> str:
    """Render a deterministic fail-closed bash helper bound to Lockerless OperationLease SSH."""
    clean_host = validate_host_or_domain(host)
    clean_ssh = validate_ssh_entry(ssh_entry)
    clean_domains = [validate_host_or_domain(d) for d in (domains or [clean_host])]
    domains_literal = " ".join(shlex.quote(d) for d in clean_domains)
    domains_csv = ",".join(clean_domains)

    if recipe_id == "vhost-fs-permissions":
        apply_remote_body = """
set -euo pipefail
for d in "$@"; do
  echo "=== repair fs: $d ==="
  root="$(/usr/sbin/plesk bin site --info "$d" 2>/dev/null | sed -n 's/^WWW-Root:[[:space:]]*//p' | head -n1)"
  if [ -z "$root" ]; then
    echo "UNRESOLVED_DOMAIN=$d" >&2
    exit 1
  fi
  echo "WWW-Root=$root"
  /usr/sbin/plesk repair fs -y "$d"
  /usr/sbin/plesk repair fs -n "$d"
done
echo "APPLY_REPAIR_OK"
""".strip()
    elif recipe_id == "nginx-ulimit-scale":
        apply_remote_body = """
set -euo pipefail
min_ulimit="$1"
limit_nofile="$(systemctl show nginx -p LimitNOFILE --value 2>/dev/null || echo 16384)"
case "$limit_nofile" in ''|*[!0-9]*) limit_nofile=16384 ;; esac
domains_count="$(/usr/sbin/plesk bin site -l 2>/dev/null | wc -l || echo 0)"
target="$min_ulimit"
if [ "$domains_count" -ge 100 ] && [ "$target" -lt 32768 ]; then
  target=32768
fi
if [ "$limit_nofile" -gt "$target" ]; then
  target="$limit_nofile"
fi
ulimit_file="/etc/nginx/ulimit.global_params"
if [ -f "$ulimit_file" ]; then
  cp -a "$ulimit_file" "${ulimit_file}.bak.$(date +%Y%m%d%H%M%S)"
fi
printf "worker_rlimit_nofile %s;\\n" "$target" > "$ulimit_file"
/opt/psa/admin/bin/nginx-config -t
/usr/sbin/nginx -t
/usr/bin/systemctl reload nginx
echo "worker_rlimit_nofile=$target"
echo "APPLY_REPAIR_OK"
""".strip()
    elif recipe_id == "vhost-nginx-reconfigure":
        apply_remote_body = """
set -euo pipefail
for d in "$@"; do
  echo "=== reconfigure domain: $d ==="
  root="$(/usr/sbin/plesk bin site --info "$d" 2>/dev/null | sed -n 's/^WWW-Root:[[:space:]]*//p' | head -n1)"
  if [ -z "$root" ]; then
    echo "UNRESOLVED_DOMAIN=$d" >&2
    exit 1
  fi
  vhost_dir="$(dirname "$root")"
  vhost_nginx="${vhost_dir}/conf/vhost_nginx.conf"
  if [ -f "$vhost_nginx" ]; then
    if grep -Eq '^[[:space:]]*location[[:space:]]+/[[:space:]]*\\{' "$vhost_nginx"; then
      echo "ERROR: Duplicate exact 'location / {' block in $vhost_nginx (use 'location ~ ^/ {' or inspect)." >&2
      exit 1
    fi
  fi
  /opt/psa/admin/bin/httpdmng --reconfigure-domain "$d"
done
/opt/psa/admin/bin/nginx-config -t
/usr/sbin/apache2ctl -t
/usr/bin/systemctl reload apache2
/usr/bin/systemctl reload nginx
broken="$(/usr/sbin/plesk db -Ne "SELECT COUNT(*) FROM Configurations WHERE status != 'ok'" 2>/dev/null || echo -1)"
echo "psa_configurations_broken=$broken"
if [ "$broken" != "0" ]; then
  echo "ERROR: psa.Configurations still reports broken entries ($broken)" >&2
  exit 1
fi
echo "APPLY_REPAIR_OK"
""".strip()
    else:
        # plesk-server-recovery
        apply_remote_body = """
set -euo pipefail
min_ulimit="$1"
shift
for svc in apache2 nginx sw-cp-server; do
  if ! /usr/bin/systemctl is-active --quiet "$svc"; then
    /usr/bin/systemctl restart "$svc"
  fi
done
broken_domains="$(/usr/sbin/plesk db -Ne "SELECT DISTINCT d.name FROM Configurations c JOIN domains d ON c.objectId = d.id WHERE c.status != 'ok'" 2>/dev/null || true)"
if [ -n "$broken_domains" ]; then
  for d in $broken_domains; do
    echo "=== httpdmng reconfigure broken domain: $d ==="
    /opt/psa/admin/bin/httpdmng --reconfigure-domain "$d"
  done
fi
for d in "$@"; do
  if /usr/sbin/plesk bin site --info "$d" >/dev/null 2>&1; then
    echo "=== single-domain fs verify/repair: $d ==="
    /usr/sbin/plesk repair fs -y "$d"
  fi
done
limit_nofile="$(systemctl show nginx -p LimitNOFILE --value 2>/dev/null || echo 16384)"
case "$limit_nofile" in ''|*[!0-9]*) limit_nofile=16384 ;; esac
current_worker="$(sed -n 's/^[[:space:]]*worker_rlimit_nofile[[:space:]]*\\([0-9][0-9]*\\);.*/\\1/p' /etc/nginx/ulimit.global_params 2>/dev/null | head -n1 || echo 0)"
case "$current_worker" in ''|*[!0-9]*) current_worker=0 ;; esac
target="$min_ulimit"
if [ "$limit_nofile" -gt "$target" ]; then
  target="$limit_nofile"
fi
if [ "$current_worker" -gt "$target" ]; then
  target="$current_worker"
fi
if [ "$current_worker" -lt "$target" ]; then
  if [ -f /etc/nginx/ulimit.global_params ]; then
    cp -a /etc/nginx/ulimit.global_params "/etc/nginx/ulimit.global_params.bak.$(date +%Y%m%d%H%M%S)"
  fi
  printf "worker_rlimit_nofile %s;\\n" "$target" > /etc/nginx/ulimit.global_params
fi
/opt/psa/admin/bin/nginx-config -t
/usr/sbin/apache2ctl -t
/usr/bin/systemctl reload apache2
/usr/bin/systemctl reload nginx
/usr/bin/systemctl reload sw-cp-server
echo "APPLY_REPAIR_OK"
""".strip()

    if recipe_id == "nginx-ulimit-scale":
        apply_exec_line = (
            "run_remote sh -c "
            + shlex.quote(apply_remote_body)
            + ' fixplesk-apply "$MIN_ULIMIT"'
        )
    elif recipe_id == "plesk-server-recovery":
        apply_exec_line = (
            "run_remote sh -c "
            + shlex.quote(apply_remote_body)
            + ' fixplesk-apply "$MIN_ULIMIT" "${DOMAINS[@]}"'
        )
    else:
        apply_exec_line = (
            "run_remote sh -c "
            + shlex.quote(apply_remote_body)
            + ' fixplesk-apply "${DOMAINS[@]}"'
        )

    probe_remote_body = """
set -euo pipefail
echo "=== host identity & uptime ==="
hostname -f || hostname
uptime
echo "=== systemd service status ==="
for svc in ssh sshd nginx apache2 sw-cp-server fail2ban mariadb mysql; do
  state="$(/usr/bin/systemctl is-active "$svc" 2>/dev/null || echo inactive)"
  echo "  $svc: $state"
done
echo "=== nginx ulimit & domain count ==="
/usr/bin/systemctl show nginx -p LimitNOFILE --value 2>/dev/null || true
cat /etc/nginx/ulimit.global_params 2>/dev/null || echo "(no /etc/nginx/ulimit.global_params)"
echo "domains_count=$(/usr/sbin/plesk bin site -l 2>/dev/null | wc -l || echo 0)"
echo "=== psa.Configurations non-ok ==="
/usr/sbin/plesk db -Ne "SELECT status, COUNT(*) FROM Configurations GROUP BY status" 2>/dev/null || true
echo "=== config syntax checks ==="
/opt/psa/admin/bin/nginx-config -t
/usr/sbin/apache2ctl -t
for d in "$@"; do
  echo "=== domain: $d ==="
  root="$(/usr/sbin/plesk bin site --info "$d" 2>/dev/null | sed -n 's/^WWW-Root:[[:space:]]*//p' | head -n1 || true)"
  if [ -z "$root" ]; then
    echo "WWW-Root=UNRESOLVED"
  else
    echo "WWW-Root=$root"
    set +e
    /usr/sbin/plesk repair fs -n -verbose "$d"
    echo "repair_fs_rc=$?"
    set -e
  fi
done
echo "PROBE_REMOTE_DIAG_OK"
""".strip()

    verify_remote_body = """
set -euo pipefail
for svc in nginx apache2 sw-cp-server; do
  /usr/bin/systemctl is-active --quiet "$svc" || { echo "SERVICE_DOWN=$svc" >&2; exit 1; }
done
/opt/psa/admin/bin/nginx-config -t
/usr/sbin/apache2ctl -t
broken="$(/usr/sbin/plesk db -Ne "SELECT COUNT(*) FROM Configurations WHERE status != 'ok'" 2>/dev/null || echo -1)"
echo "psa_configurations_broken=$broken"
if [ "$broken" != "0" ]; then
  echo "BROKEN_CONFIGS=$broken" >&2
  exit 1
fi
for d in "$@"; do
  if /usr/sbin/plesk bin site --info "$d" >/dev/null 2>&1; then
    /usr/sbin/plesk repair fs -n "$d"
  fi
done
echo "REMOTE_VERIFY_OK"
""".strip()

    lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        "",
        f"TARGET_HOST={shlex.quote(clean_host)}",
        f"SSH_ENTRY={shlex.quote(clean_ssh)}",
        f"RECIPE_ID={shlex.quote(recipe_id)}",
        f"SSH_PORT={int(ssh_port)}",
        f"MIN_ULIMIT={int(min_ulimit)}",
        f"DOMAINS=({domains_literal})",
        f"DOMAINS_CSV={shlex.quote(domains_csv)}",
        "",
        "require_lockerless_entry() {",
        '  if ! command -v lockerless >/dev/null 2>&1; then',
        '    echo "ERROR: lockerless CLI is not installed in PATH." >&2',
        "    return 1",
        "  fi",
        '  if ! lockerless ssh ls 2>/dev/null | grep -Fq "$SSH_ENTRY"; then',
        '    echo "ERROR: Lockerless SSH entry \'$SSH_ENTRY\' is not configured yet." >&2',
        '    echo "Run human recovery step first (lockerless ssh ls --table / register $SSH_ENTRY -> $TARGET_HOST)." >&2',
        "    return 1",
        "  fi",
        "}",
        "",
        "run_remote() {",
        "  require_lockerless_entry",
        '  lockerless ssh connect "$SSH_ENTRY" -- "$@"',
        "}",
        "",
        "probe_external() {",
        '  TARGET_HOST="$TARGET_HOST" SSH_PORT="$SSH_PORT" DOMAINS_CSV="$DOMAINS_CSV" python3 - <<\'PY\'',
        "import os, socket, ssl, urllib.error, urllib.request",
        'host = os.environ["TARGET_HOST"]',
        'ssh_port = int(os.environ.get("SSH_PORT", "22"))',
        'domains = [d for d in os.environ.get("DOMAINS_CSV", host).split(",") if d]',
        "try:",
        "    ips = sorted({i[4][0] for i in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)})",
        "except OSError as exc:",
        '    ips = []',
        '    print(f"dns_error host={host} err={exc}")',
        'print(f"host={host} resolved_ips={ips}")',
        "if ips:",
        "    ip = ips[0]",
        "    for port in (ssh_port, 80, 443, 8443):",
        "        try:",
        "            with socket.create_connection((ip, port), timeout=3.0):",
        '                print(f"port={port} status=open ip={ip}")',
        "        except ConnectionRefusedError as exc:",
        '            print(f"port={port} status=connection_refused ip={ip} errno={exc.errno}")',
        "        except TimeoutError:",
        '            print(f"port={port} status=timeout ip={ip}")',
        "        except OSError as exc:",
        '            print(f"port={port} status=error ip={ip} err={exc}")',
        "ctx = ssl.create_default_context()",
        "for domain in domains:",
        '    url = f"https://{domain}/"',
        "    try:",
        "        req = urllib.request.Request(url, method=\"HEAD\")",
        "        with urllib.request.urlopen(req, timeout=4.0, context=ctx) as resp:",
        '            print(f"https domain={domain} status={resp.status}")',
        "    except urllib.error.HTTPError as exc:",
        '        print(f"https domain={domain} status={exc.code}")',
        "    except Exception as exc:",
        '        print(f"https domain={domain} error={exc}")',
        'print("PROBE_EXTERNAL_RECORDED")',
        "PY",
        "}",
        "",
        "cmd=\"${1:-}\"",
        'case "$cmd" in',
        "  probe-external)",
        "    probe_external",
        "    ;;",
        "  probe-remote)",
        "    run_remote sh -c " + shlex.quote(probe_remote_body) + ' fixplesk-probe "${DOMAINS[@]}"',
        "    ;;",
        "  apply-repair)",
        f"    {apply_exec_line}",
        "    ;;",
        "  verify)",
        "    probe_external",
        "    run_remote sh -c " + shlex.quote(verify_remote_body) + ' fixplesk-verify "${DOMAINS[@]}"',
        '    echo "VERIFY_RECOVERY_OK"',
        "    ;;",
        "  *)",
        '    echo "Usage: $0 {probe-external|probe-remote|apply-repair|verify}" >&2',
        "    exit 2",
        "    ;;",
        "esac",
        "",
    ]
    return "\n".join(lines)


def _contract_mandate(
    *,
    tutorial_id: str,
    plan_sha256: str,
    recipe_id: str,
    recipe_sha256_pin: str,
    host: str,
    ssh_entry: str,
    domains: list[str],
) -> dict[str, Any]:
    return {
        "schema": "uritime.contract-mandate/v1",
        "tutorial_id": tutorial_id,
        "plan_sha256": plan_sha256,
        "recipe_id": recipe_id,
        "recipe_sha256_pin": recipe_sha256_pin,
        "host": host,
        "ssh_entry": ssh_entry,
        "domains": domains,
        "transport_policy": "lockerless_operation_lease_only",
        "forbid_direct_llm_ssh": True,
        "forbid_fail_open_repairs": True,
        "allowlist_enforced": True,
        "allowlisted_command_count": len(_validate_core_commands_with_allowlist()),
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }


def _plan_mode_bundle(
    *,
    plan: Plan,
    plan_path: Path | None,
    host: str,
    ssh_entry: str,
) -> dict[str, Any]:
    plan_digest = plan.digest
    plan_arg = shlex.quote(str(plan_path)) if plan_path else "<PLAN_PATH>"
    tutorial_id = safe_tutorial_id(host, f"plan-{plan_digest[:12]}")
    recipe = builtin_recipes().get("plesk-server-recovery")
    verify_recipe_pin(recipe)

    steps = [
        {
            "id": "step-1-dry-run-plan",
            "title": f"Dry-run Fixplesk Plan {plan_digest[:12]} for {plan.domain}",
            "actor": "machine",
            "kind": "read",
            "description": f"Validates Plan schema, findings ({len(plan.findings)}), and steps ({len(plan.steps)}) offline in dry-run mode.",
            "depends_on": [],
            "probe": {
                "type": "shell",
                "command": f"fixplesk apply --plan {plan_arg} --format json",
                "timeout": 60,
                "expect": {"exit": 0, "stdout_contains": plan_digest},
            },
            "bang_links": [],
            "bang_commands": [f"fixplesk apply --plan {plan_arg} --format json"],
            "boundary_code": None,
            "requires_grant": False,
            "status": "pending",
            "human_input": {},
            "actions": [],
            "triggers": [],
            "sensors": [],
        },
        {
            "id": "step-2-human-approve-plan",
            "title": f"Owner approves guarded execution of Fixplesk Plan {plan_digest[:12]}",
            "actor": "human",
            "kind": "manual",
            "description": "Review dry-run explanation and authorize execution via TellMesh grant / --execute SHA-256.",
            "depends_on": ["step-1-dry-run-plan"],
            "probe": None,
            "bang_links": ["https://tellmesh.com/login/permissions.html"],
            "bang_commands": [f"fixplesk plan-digest --plan {plan_arg}"],
            "boundary_code": "fixplesk_plan_execution_approval",
            "requires_grant": True,
            "status": "pending",
            "human_input": {},
            "actions": [],
            "triggers": [],
            "sensors": [],
        },
        {
            "id": "step-3-apply-plan",
            "title": f"Execute Fixplesk Plan {plan_digest[:12]} with hash pin",
            "actor": "machine",
            "kind": "write",
            "description": "Executes allowlisted plan steps bound to the exact Plan SHA-256 digest.",
            "depends_on": ["step-2-human-approve-plan"],
            "probe": None,
            "bang_links": [],
            "bang_commands": [f"fixplesk apply --plan {plan_arg} --execute {plan_digest} --approve"],
            "boundary_code": None,
            "requires_grant": True,
            "status": "pending",
            "human_input": {},
            "actions": [
                {
                    "uri": "shell://local/exec",
                    "payload": {
                        "command": f"fixplesk apply --plan {plan_arg} --execute {plan_digest} --approve",
                        "expect": {"exit": 0},
                    },
                }
            ],
            "triggers": [],
            "sensors": [],
        },
        {
            "id": "step-4-verify-plan-target",
            "title": f"Verify Plan {plan_digest[:12]} audit chain and target status",
            "actor": "machine",
            "kind": "read",
            "description": "Confirms local fixplesk audit integrity after guarded Plan execution.",
            "depends_on": ["step-3-apply-plan"],
            "probe": {
                "type": "shell",
                "command": "fixplesk audit verify",
                "timeout": 45,
                "expect": {"exit": 0, "stdout_contains": "\"valid\": true"},
            },
            "bang_links": [],
            "bang_commands": ["fixplesk audit verify"],
            "boundary_code": None,
            "requires_grant": False,
            "status": "pending",
            "human_input": {},
            "actions": [],
            "triggers": [],
            "sensors": [],
        },
    ]

    tutorial = {
        "schema": "cotutorial.tutorial/v1",
        "id": tutorial_id,
        "title": f"Execute Fixplesk Plan {plan_digest[:12]} ({plan.domain})",
        "summary": f"Guarded Cotutorial workflow for deterministic Fixplesk Plan {plan_digest} on {plan.domain}.",
        "generator": "fixplesk-cotutorial-bridge",
        "tags": ["fixplesk", "plan", "cotutorial", plan.domain],
        "steps": steps,
    }
    mandate = _contract_mandate(
        tutorial_id=tutorial_id,
        plan_sha256=plan_digest,
        recipe_id=recipe.recipe_id,
        recipe_sha256_pin=recipe.sha256_pin,
        host=host,
        ssh_entry=ssh_entry,
        domains=[plan.domain],
    )
    return {
        "tutorial": tutorial,
        "contract_mandate": mandate,
        "helper_script": None,
        "probe_report": None,
        "plan_sha256": plan_digest,
        "recipe_id": recipe.recipe_id,
        "recipe_sha256_pin": recipe.sha256_pin,
    }


def build_cotutorial_bundle(
    *,
    host: str,
    ssh_entry: str = "ssh-plesk",
    domains: list[str] | tuple[str, ...] = (),
    recipe_id: str = "auto",
    probe_report: ServerReachabilityReport | None = None,
    plan: Plan | None = None,
    plan_path: Path | None = None,
    helper_path: Path | None = None,
    min_ulimit: int = 16384,
    ssh_port: int = 22,
    console_url: str = "https://my.ionos.com/",
) -> dict[str, Any]:
    """Compile a Fixplesk Plan or pinned recipe + live probe into an executable Cotutorial bundle."""
    clean_host = validate_host_or_domain(host)
    clean_ssh = validate_ssh_entry(ssh_entry)
    clean_domains = [validate_host_or_domain(d) for d in (domains or [clean_host])]

    if plan is not None:
        return _plan_mode_bundle(plan=plan, plan_path=plan_path, host=clean_host, ssh_entry=clean_ssh)

    registry = builtin_recipes()
    if recipe_id == "auto":
        chosen_recipe_id = probe_report.recommended_recipe if probe_report is not None else "plesk-server-recovery"
    else:
        chosen_recipe_id = recipe_id

    recipe: RemediationRecipe = registry.get(chosen_recipe_id)
    verify_recipe_pin(recipe)

    effective_probe = probe_report or _offline_unprobed_report(clean_host, clean_domains, chosen_recipe_id)
    tutorial_id = safe_tutorial_id(clean_host, chosen_recipe_id)
    helper_cmd_target = shlex.quote(str(helper_path)) if helper_path else "./recovery-helper.sh"

    needs_reachability_boundary = (
        effective_probe.diagnosis in {"unreachable_all_refused", "unreachable_timeout", "ssh_unreachable", "dns_failed"}
        or chosen_recipe_id == "plesk-server-recovery"
    )

    steps: list[dict[str, Any]] = [
        {
            "id": "step-1-probe-external",
            "title": f"Probe DNS, TCP (SSH/{ssh_port}, 80, 443, 8443), and HTTPS for {clean_host}",
            "actor": "machine",
            "kind": "read",
            "description": (
                f"Read-only external reachability check for {clean_host} and domains {', '.join(clean_domains)} "
                "(zero SSH connections)."
            ),
            "depends_on": [],
            "probe": {
                "type": "shell",
                "command": f"bash {helper_cmd_target} probe-external",
                "timeout": 45,
                "expect": {"exit": 0, "stdout_contains": "PROBE_EXTERNAL_RECORDED"},
            },
            "bang_links": [],
            "bang_commands": [f"bash {helper_cmd_target} probe-external"],
            "boundary_code": None,
            "requires_grant": False,
            "status": "pending",
            "human_input": {},
            "actions": [],
            "triggers": [],
            "sensors": [],
        }
    ]

    remote_probe_dep = "step-1-probe-external"
    if needs_reachability_boundary:
        target_ip_hint = effective_probe.resolved_ips[0] if effective_probe.resolved_ips else clean_host
        alias = clean_ssh[4:] if clean_ssh.startswith("ssh-") and len(clean_ssh) > 4 else clean_ssh
        keygen_cmd = f"lockerless ssh keygen {alias} --host {target_ip_hint} --user root --import"
        steps.append(
            {
                "id": "step-2-human-restore-reachability",
                "title": f"Owner restores SSH/firewall reachability on {clean_host} ({target_ip_hint}) & registers Lockerless {clean_ssh}",
                "actor": "human",
                "kind": "manual",
                "description": (
                    f"{effective_probe.summary} "
                    "In the VPS KVM/VNC console inspect host internals with fixplesk rescue: "
                    "`pip install -U fixplesk && fixplesk rescue triage --format text` "
                    "(checks sshd, ssh.socket, iptables/nft/Fail2Ban REJECT, mounts ro, disk/inodes, network, vhosts) "
                    "and `fixplesk rescue unban` to list/unban Fail2Ban IPs interactively. "
                    "Once port 22 is open, ensure `"
                    f"{clean_ssh}` exists in `lockerless ssh ls --table` (e.g. `{keygen_cmd}`)."
                ),
                "depends_on": ["step-1-probe-external"],
                "probe": None,
                "bang_links": [console_url, f"https://{clean_host}:8443/"],
                "bang_commands": [
                    "lockerless ssh ls --table",
                    keygen_cmd,
                    f"bash {helper_cmd_target} probe-external",
                ],
                "boundary_code": "vps_network_or_firewall_recovery_required",
                "requires_grant": False,
                "status": "pending",
                "human_input": {},
                "actions": [],
                "triggers": [],
                "sensors": [],
            }
        )
        remote_probe_dep = "step-2-human-restore-reachability"

    steps.extend(
        [
            {
                "id": "step-3-probe-remote-plesk",
                "title": f"Inspect remote services, psa.Configurations, ulimit, and single-domain FS on {clean_ssh}",
                "actor": "machine",
                "kind": "read",
                "description": (
                    f"Runs read-only diagnostics exclusively via `lockerless ssh connect {clean_ssh}` "
                    "(systemd units, nginx-config -t, apache2ctl -t, LimitNOFILE, dynamic WWW-Root, and single-domain repair fs -n)."
                ),
                "depends_on": [remote_probe_dep],
                "probe": {
                    "type": "shell",
                    "command": f"bash {helper_cmd_target} probe-remote",
                    "timeout": 90,
                    "expect": {"exit": 0, "stdout_contains": "PROBE_REMOTE_DIAG_OK"},
                },
                "bang_links": [],
                "bang_commands": [f"bash {helper_cmd_target} probe-remote"],
                "boundary_code": None,
                "requires_grant": False,
                "status": "pending",
                "human_input": {},
                "actions": [],
                "triggers": [],
                "sensors": [],
            },
            {
                "id": "step-4-human-approve-repair",
                "title": f"Owner reviews diagnostics and approves pinned recipe '{chosen_recipe_id}'",
                "actor": "human",
                "kind": "manual",
                "description": (
                    f"Authorize fail-closed remediation for {clean_host} using pinned recipe `{chosen_recipe_id}` "
                    f"(SHA-256 `{recipe.sha256_pin[:16]}...`) via TellMesh / --yes."
                ),
                "depends_on": ["step-3-probe-remote-plesk"],
                "probe": None,
                "bang_links": ["https://tellmesh.com/login/permissions.html"],
                "bang_commands": [f"bash {helper_cmd_target} probe-remote"],
                "boundary_code": "plesk_root_mutation_approval",
                "requires_grant": True,
                "status": "pending",
                "human_input": {},
                "actions": [],
                "triggers": [],
                "sensors": [],
            },
            {
                "id": "step-5-apply-repair",
                "title": f"Apply fail-closed recipe '{chosen_recipe_id}' via Lockerless SSH",
                "actor": "machine",
                "kind": "write",
                "description": (
                    f"Executes allowlisted repair commands for recipe `{chosen_recipe_id}` via `lockerless ssh connect {clean_ssh}`, "
                    "without chmod 777, raw LLM SSH, or fail-open || true suppression."
                ),
                "depends_on": ["step-4-human-approve-repair"],
                "probe": None,
                "bang_links": [],
                "bang_commands": [f"bash {helper_cmd_target} apply-repair"],
                "boundary_code": None,
                "requires_grant": True,
                "status": "pending",
                "human_input": {},
                "actions": [
                    {
                        "uri": "shell://local/exec",
                        "payload": {
                            "command": f"bash {helper_cmd_target} apply-repair",
                            "expect": {"exit": 0},
                        },
                    }
                ],
                "triggers": [],
                "sensors": [],
            },
            {
                "id": "step-6-verify-recovery",
                "title": f"Verify external HTTPS, config tests, and psa.Configurations=0 on {clean_host}",
                "actor": "machine",
                "kind": "read",
                "description": "Re-probes public ports/HTTPS and confirms remote systemd services and zero broken psa.Configurations.",
                "depends_on": ["step-5-apply-repair"],
                "probe": {
                    "type": "shell",
                    "command": f"bash {helper_cmd_target} verify",
                    "timeout": 90,
                    "expect": {"exit": 0, "stdout_contains": "VERIFY_RECOVERY_OK"},
                },
                "bang_links": [],
                "bang_commands": [f"bash {helper_cmd_target} verify"],
                "boundary_code": None,
                "requires_grant": False,
                "status": "pending",
                "human_input": {},
                "actions": [],
                "triggers": [],
                "sensors": [],
            },
        ]
    )

    tutorial = {
        "schema": "cotutorial.tutorial/v1",
        "id": tutorial_id,
        "title": f"FixPlesk Cotutorial Recovery: {clean_host} ({chosen_recipe_id})",
        "summary": (
            f"Dynamic Cotutorial + Lockerless OperationLease runbook for {clean_host} "
            f"(recipe={chosen_recipe_id}, diagnosis={effective_probe.diagnosis})."
        ),
        "generator": "fixplesk-cotutorial-bridge",
        "tags": ["fixplesk", "cotutorial", "recovery", chosen_recipe_id, clean_ssh],
        "steps": steps,
    }
    plan_sha256 = hashlib.sha256(
        json.dumps(tutorial, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    helper_script = render_recovery_helper_script(
        host=clean_host,
        ssh_entry=clean_ssh,
        domains=clean_domains,
        recipe_id=chosen_recipe_id,
        min_ulimit=min_ulimit,
        ssh_port=ssh_port,
    )
    mandate = _contract_mandate(
        tutorial_id=tutorial_id,
        plan_sha256=plan_sha256,
        recipe_id=chosen_recipe_id,
        recipe_sha256_pin=recipe.sha256_pin,
        host=clean_host,
        ssh_entry=clean_ssh,
        domains=clean_domains,
    )
    return {
        "tutorial": tutorial,
        "contract_mandate": mandate,
        "helper_script": helper_script,
        "probe_report": effective_probe.model_dump(mode="json"),
        "plan_sha256": plan_sha256,
        "recipe_id": chosen_recipe_id,
        "recipe_sha256_pin": recipe.sha256_pin,
    }


def write_cotutorial_bundle(bundle: dict[str, Any], out_dir: Path) -> dict[str, Any]:
    """Write tutorial.json, contract-mandate.json, optional probe-report.json and executable helper script."""
    target_dir = out_dir.expanduser().resolve()
    target_dir.mkdir(parents=True, exist_ok=True)

    tutorial_path = target_dir / "tutorial.json"
    mandate_path = target_dir / "contract-mandate.json"
    atomic_write(tutorial_path, json.dumps(bundle["tutorial"], ensure_ascii=False, indent=2) + "\n", mode=0o644)
    atomic_write(mandate_path, json.dumps(bundle["contract_mandate"], ensure_ascii=False, indent=2) + "\n", mode=0o644)

    probe_path: Path | None = None
    if bundle.get("probe_report") is not None:
        probe_path = target_dir / "probe-report.json"
        atomic_write(probe_path, json.dumps(bundle["probe_report"], ensure_ascii=False, indent=2) + "\n", mode=0o644)

    helper_path: Path | None = None
    if bundle.get("helper_script") is not None:
        helper_path = target_dir / "recovery-helper.sh"
        atomic_write(helper_path, str(bundle["helper_script"]), mode=0o755)

    probe_diag = (bundle.get("probe_report") or {}).get("diagnosis", "plan_mode")
    return {
        "out_dir": str(target_dir),
        "tutorial_path": str(tutorial_path),
        "contract_mandate_path": str(mandate_path),
        "probe_report_path": str(probe_path) if probe_path else None,
        "helper_script_path": str(helper_path) if helper_path else None,
        "tutorial_id": bundle["tutorial"]["id"],
        "plan_sha256": bundle["plan_sha256"],
        "recipe_id": bundle["recipe_id"],
        "recipe_sha256_pin": bundle["recipe_sha256_pin"],
        "diagnosis": probe_diag,
        "cotutorial_run_command": f"cotutorial run {tutorial_path} --executor shell --allow-shell-probes --save-portal",
    }


def _ssh_alias_for_entry(ssh_entry: str) -> str:
    return ssh_entry[4:] if ssh_entry.startswith("ssh-") and len(ssh_entry) > 4 else ssh_entry


def inspect_lockerless_ssh_readiness(
    ssh_entry: str,
    host: str,
    resolved_ips: Sequence[str] = (),
    *,
    lockerless_ls_stdout: str | None = None,
    lockerless_available: bool | None = None,
) -> LockerlessReadiness:
    """Inspect whether `lockerless ssh ls` already knows `ssh_entry` or target host/IP (read-only)."""
    clean_ssh = validate_ssh_entry(ssh_entry)
    clean_host = validate_host_or_domain(host)
    alias = _ssh_alias_for_entry(clean_ssh)
    target_ip = resolved_ips[0] if resolved_ips else clean_host
    recommended = [
        "lockerless ssh ls --table",
        f"lockerless ssh keygen {alias} --host {target_ip} --user root --import",
    ]

    if lockerless_ls_stdout is not None:
        available = True if lockerless_available is None else bool(lockerless_available)
        stdout = lockerless_ls_stdout
    else:
        exe = shutil.which("lockerless")
        available = bool(exe) if lockerless_available is None else bool(lockerless_available)
        stdout = ""
        if available and exe:
            proc = subprocess.run(
                [exe, "ssh", "ls"],
                shell=False,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            if proc.returncode == 0:
                stdout = proc.stdout

    detected: list[str] = []
    entry_configured = False
    stripped = stdout.strip()
    if stripped.startswith("{"):
        try:
            payload = json.loads(stripped)
        except json.JSONDecodeError:
            payload = None
        if isinstance(payload, dict) and isinstance(payload.get("items"), list):
            for item in payload["items"]:
                if not isinstance(item, dict):
                    continue
                kind = str(item.get("kind") or "")
                item_id = str(item.get("id") or "").strip()
                vault_name = str(item.get("vault_name") or "").strip()
                aliases = [str(a).strip() for a in (item.get("aliases") or []) if str(a).strip()]
                host_val = str(item.get("host") or "").strip()
                user_val = str(item.get("user") or "").strip()
                target_disp = f"{user_val}@{host_val}" if user_val and host_val else (host_val or str(item.get("origin") or ""))
                if kind == "host" or clean_ssh in (vault_name, item_id, *aliases) or alias in (item_id, *aliases):
                    detected.append(f"{kind or 'host'} {item_id} {target_disp} {vault_name}".strip())
                if clean_ssh in (vault_name, item_id, *aliases) or (alias and alias in (item_id, *aliases)):
                    entry_configured = True
            stripped = ""

    for raw in stripped.splitlines():
        line = raw.strip()
        if not line or line.startswith(("TYP ", "SSH w ")):
            continue
        tokens = line.split()
        if tokens and tokens[0] in {"host", "key"}:
            detected.append(line)
        if clean_ssh in tokens or alias in tokens or any(tok == clean_ssh for tok in tokens):
            entry_configured = True

    if not available:
        summary = f"lockerless CLI nie jest dostępne w PATH; wymagana rejestracja wpisu '{clean_ssh}' ({target_ip})."
    elif entry_configured:
        summary = f"Wpis Lockerless SSH '{clean_ssh}' jest gotowy do połączenia z {target_ip}."
    else:
        summary = (
            f"Brak wpisu '{clean_ssh}' w `lockerless ssh ls`; "
            f"uruchom `{recommended[1]}` lub `lockerless import ssh {alias}`."
        )

    return LockerlessReadiness(
        ssh_entry=clean_ssh,
        host=clean_host,
        lockerless_available=available,
        entry_configured=entry_configured,
        detected_entries=detected[:25],
        recommended_commands=recommended if not entry_configured else ["lockerless ssh ls --table"],
        summary=summary,
    )


def run_cotutorial_doctor(
    host: str,
    ssh_entry: str = "ssh-plesk",
    domains: Sequence[str] = (),
    *,
    ssh_port: int = 22,
    extra_ports: tuple[int, ...] = (22, 2222, 2200, 80, 443, 8443, 8880),
    timeout: float = 3.0,
    check_http: bool = True,
    resolver: Callable[[str], list[str]] | None = None,
    tcp_checker: Callable[[str, int, float], PortProbeResult] | None = None,
    http_checker: Callable[[str, float], HttpProbeResult] | None = None,
    lockerless_ls_stdout: str | None = None,
    lockerless_available: bool | None = None,
) -> CotutorialDoctorReport:
    """Run external multi-port preflight and Lockerless SSH readiness checks before Cotutorial."""
    clean_host = validate_host_or_domain(host)
    clean_ssh = validate_ssh_entry(ssh_entry)
    clean_domains = [validate_host_or_domain(d) for d in (domains or [clean_host])]

    ports_tuple = tuple(dict.fromkeys([ssh_port, *extra_ports]))
    reachability = probe_server_reachability(
        clean_host,
        clean_domains,
        ports=ports_tuple,
        ssh_port=ssh_port,
        timeout=timeout,
        check_http=check_http,
        resolver=resolver,
        tcp_checker=tcp_checker,
        http_checker=http_checker,
    )
    lockerless = inspect_lockerless_ssh_readiness(
        clean_ssh,
        clean_host,
        reachability.resolved_ips,
        lockerless_ls_stdout=lockerless_ls_stdout,
        lockerless_available=lockerless_available,
    )

    by_port = {p.port: p for p in reachability.ports}
    ssh_open = bool(by_port.get(ssh_port) and by_port[ssh_port].reachable)
    alt_ssh_open = [p for p in (2222, 2200) if p != ssh_port and by_port.get(p) and by_port[p].reachable]

    blockers: list[str] = []
    if reachability.diagnosis == "dns_failed":
        blockers.append(f"DNS dla {clean_host} nie rozwiązuje się na żaden adres IP.")
    elif not ssh_open:
        if alt_ssh_open:
            blockers.append(
                f"Port SSH {ssh_port} jest zamknięty/odrzucany, ale wykryto otwarty alternatywny port SSH: {alt_ssh_open}."
            )
        else:
            blockers.append(
                f"Port SSH {ssh_port} ({clean_host} -> {reachability.resolved_ips[:1]}) zwraca "
                f"{by_port[ssh_port].status if ssh_port in by_port else 'unreachable'}."
            )
    if not lockerless.lockerless_available:
        blockers.append("Brak `lockerless` CLI w PATH.")
    elif not lockerless.entry_configured:
        blockers.append(f"Brak wpisu '{clean_ssh}' w `lockerless ssh ls`.")

    kvm_rescue_commands = [
        "pip install -U fixplesk && fixplesk rescue triage --format text",
        "fixplesk rescue unban",
        "fixplesk rescue triage --format json --output rescue-report.json",
    ]
    next_actions: list[str] = []
    if not ssh_open and not alt_ssh_open:
        next_actions.append("W konsoli KVM/VNC serwera uruchom: pip install -U fixplesk && fixplesk rescue triage --format text")
        next_actions.append("Odblokuj port 22 (Fail2Ban / firewall REJECT) i uruchom ssh/nginx/apache2/sw-cp-server.")
    elif alt_ssh_open and not ssh_open:
        next_actions.append(f"Użyj otwartego portu SSH {alt_ssh_open[0]} (`--ssh-port {alt_ssh_open[0]}`) przy rejestracji w Lockerless i generowaniu runbooka.")
    if not lockerless.entry_configured:
        target_ip = reachability.resolved_ips[0] if reachability.resolved_ips else clean_host
        alias = _ssh_alias_for_entry(clean_ssh)
        next_actions.append(f"Zarejestruj hosta: lockerless ssh keygen {alias} --host {target_ip} --user root --import")
    if not blockers:
        next_actions.append(
            f"Wszystko gotowe: uruchom `fixplesk cotutorial generate --host {clean_host} --ssh-entry {clean_ssh} --probe-live`"
        )

    ready = ssh_open and lockerless.lockerless_available and lockerless.entry_configured
    return CotutorialDoctorReport(
        host=clean_host,
        ssh_entry=clean_ssh,
        domains=clean_domains,
        reachability=reachability,
        lockerless=lockerless,
        ready_for_remote_cotutorial=ready,
        blockers=blockers,
        kvm_rescue_commands=kvm_rescue_commands,
        next_actions=next_actions,
        recommended_recipe=reachability.recommended_recipe,
    )


def select_recipe_from_rescue_report(report: RescueReport) -> str:
    """Select the safest pinned remediation recipe from inside-server RescueReport findings."""
    ids = [f.id for f in report.findings]
    if any(
        fid.startswith(("fw-", "ssh-", "net-", "plesk-unit-down", "sys-plesk-db"))
        or fid in {"plesk-panel-port-missing", "plesk-https-port-missing", "vhost-php-fpm-down"}
        for fid in ids
    ):
        return "plesk-server-recovery"
    if any(
        fid in {"vhost-duplicate-location-root", "vhost-psa-configurations-broken"}
        or fid.startswith("plesk-web-config-invalid")
        for fid in ids
    ):
        return "vhost-nginx-reconfigure"
    if any(fid == "vhost-nginx-ulimit-low" for fid in ids):
        return "nginx-ulimit-scale"
    if any(fid.startswith("vhost-fs-permissions-error") for fid in ids):
        return "vhost-fs-permissions"
    return "plesk-server-recovery"


def build_cotutorial_from_rescue_report(
    rescue_report: RescueReport,
    *,
    host: str,
    ssh_entry: str = "ssh-plesk",
    domains: Sequence[str] = (),
    probe_report: ServerReachabilityReport | None = None,
    helper_path: Path | None = None,
    min_ulimit: int = 16384,
    ssh_port: int = 22,
    console_url: str = "https://my.ionos.com/",
) -> dict[str, Any]:
    """Compile an inside-server RescueReport directly into a pinned Cotutorial + contract bundle."""
    chosen_recipe = select_recipe_from_rescue_report(rescue_report)
    bundle = build_cotutorial_bundle(
        host=host,
        ssh_entry=ssh_entry,
        domains=list(domains),
        recipe_id=chosen_recipe,
        probe_report=probe_report,
        helper_path=helper_path,
        min_ulimit=min_ulimit,
        ssh_port=ssh_port,
        console_url=console_url,
    )
    finding_ids = [f.id for f in rescue_report.findings]
    summary_suffix = (
        f" [from rescue {rescue_report.mode}: status={rescue_report.overall_status}, "
        f"findings={', '.join(finding_ids[:8]) or 'none'}]"
    )
    bundle["tutorial"]["summary"] = f"{bundle['tutorial']['summary']}{summary_suffix}"
    for step in bundle["tutorial"]["steps"]:
        if step["id"] == "step-3-probe-remote-plesk" and finding_ids:
            step["description"] = f"{step['description']} Rescue baseline findings: {', '.join(finding_ids[:10])}."
    bundle["contract_mandate"]["rescue_report_findings"] = finding_ids[:20]
    bundle["contract_mandate"]["rescue_overall_status"] = rescue_report.overall_status
    bundle["rescue_diagnosis"] = {
        "overall_status": rescue_report.overall_status,
        "finding_ids": finding_ids,
        "selected_recipe": chosen_recipe,
    }
    return bundle

