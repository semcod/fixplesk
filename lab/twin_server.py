"""Deterministic Plesk/WordPress behavioral twin. NOT Plesk, PHP, MySQL or a sandbox.

Only run on an isolated test network. All identities and credentials are synthetic.
No command is passed to a shell or to the host; argv is interpreted by a closed model.
"""
from __future__ import annotations

import argparse
import copy
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


def initial_state() -> dict:
    sites = {}
    for i, (name, owner) in enumerate((("alpha", "alice"), ("beta", "bob")), 1):
        domain = f"{name}.test"
        sites[domain] = {
            "domain": domain, "tenant_id": f"tenant-{name}", "subscription_id": f"sub-{name}",
            "instance_id": i, "document_root": f"/var/www/vhosts/{domain}/httpdocs", "unix_user": owner,
            "multisite": False, "maintenance": False, "php_version": "8.3.0", "php_handler": "fpm",
            "plugins": {"bad-plugin": {"name": "bad-plugin", "status": "active", "version": "1.0.0"},
                        "hello-dolly": {"name": "hello-dolly", "status": "inactive", "version": "1.7.2"}},
            "users": [{"id": i*10+j, "user_login": f"{owner}-{role}", "role": role,
                       "display_name": f"Synthetic {owner.title()} {role}",
                       "user_email": f"{owner}-{role}@{domain}"}
                      for j, role in enumerate(("administrator", "editor", "subscriber"), 1)],
            "db_password": f"LAB-ONLY-{owner}-password-DoNotUse", "ip": f"192.0.2.{i}",
            "socket_exists": True, "service_active": True, "force_http_failure": False,
        }
    return {"environment": "fixplesk-synthetic-only", "sites": sites, "calls": [],
            "mutations": [], "fault": None, "fault_used": False}


class Twin:
    def __init__(self):
        self.lock = threading.RLock()
        self.state = initial_state()

    def reset(self, fault: str | None = None) -> dict:
        with self.lock:
            self.state = initial_state()
            self.state["fault"] = fault
            if fault == "http_failure":
                self.state["sites"]["alpha.test"]["force_http_failure"] = True
            if fault == "multisite":
                self.state["sites"]["alpha.test"]["multisite"] = True
            if fault == "socket_missing":
                self.state["sites"]["alpha.test"]["socket_exists"] = False
            return copy.deepcopy(self.state)

    def command(self, argv: list[str], token: str) -> dict:
        with self.lock:
            domain = next((arg.split("/vhosts/")[1].split("/")[0] for arg in argv if "/vhosts/" in arg), None)
            if "-instance-id" in argv:
                identifier = int(argv[argv.index("-instance-id")+1])
                domain = next((key for key, site in self.state["sites"].items() if site["instance_id"] == identifier), None)
            domain = domain or next((arg for arg in argv if arg in self.state["sites"]), "alpha.test")
            site = self.state["sites"].get(domain)
            if site is None or token not in {"lab-admin", f"lab-{site['tenant_id']}"}:
                return {"returncode": 77, "stdout": "", "stderr": "tenant_denied"}
            self.state["calls"].append({"domain": domain, "argv": argv})
            def out(value: Any = "", code: int = 0, error: str = ""):
                return {"returncode": code, "stdout": json.dumps(value) if isinstance(value, (dict, list)) else str(value), "stderr": error}
            if "--info" in argv:
                reported = "beta.test" if self.state["fault"] == "identity_mismatch" else domain
                return out({"domain": reported, "url": f"https://{reported}", "id": site["instance_id"]})
            if "--list" in argv and "wp-toolkit" in argv:
                return out([{"id": s["instance_id"], "domain": s["domain"]} for s in self.state["sites"].values()])
            if "lab-http" in argv:
                healthy = (not site["maintenance"] and site["plugins"]["bad-plugin"]["status"] == "inactive"
                           and not site["force_http_failure"])
                # Simulate a concurrent deployment between postcondition and rollback.
                if self.state["fault"] == "version_drift":
                    site["plugins"]["bad-plugin"]["version"] = "2.0.0"
                    healthy = False
                return out("HTTP 200" if healthy else "HTTP 503", 0 if healthy else 1)
            if argv[0].endswith("test"):
                return out("", 0 if "-d" in argv or site["socket_exists"] else 1)
            if "is-active" in argv and "maintenance-mode" not in argv:
                return out("", 0 if site["service_active"] else 1)
            if "--wp-cli" in argv:
                args = argv[argv.index("--")+1:]
            elif any(x.endswith("/wp") for x in argv):
                wpidx = next(i for i, x in enumerate(argv) if x.endswith("/wp"))
                args = argv[wpidx+1:]
            else:
                return out("", 64, "unsupported_lab_command")
            args = [a for a in args if not a.startswith(("--path=", "--skip-", "--fields=", "--format="))]
            if args[:3] == ["config", "get", "MULTISITE"]:
                return out("true" if site["multisite"] else "false")
            if args[:3] in (["option", "get", "siteurl"], ["option", "get", "home"]):
                return out(f"https://{domain}")
            if args[:2] == ["core", "version"]:
                return out("6.8.3")
            if args[:2] == ["core", "is-installed"]:
                return out()
            if args[:2] == ["plugin", "list"]:
                return out(list(site["plugins"].values()))
            if args[:2] == ["plugin", "get"]:
                plugin = site["plugins"].get(args[2])
                return out(plugin) if plugin else out("", 1, "plugin_not_found")
            if args[:2] == ["user", "list"]:
                return out(site["users"])
            if args[:2] == ["theme", "list"]:
                return out([{"name": "twentytwentyfive", "status": "active", "version": "1.0"}])
            if args[:2] == ["maintenance-mode", "is-active"]:
                return out("", 0 if site["maintenance"] else 1)
            if args[:2] == ["maintenance-mode", "status"]:
                return out("active" if site["maintenance"] else "inactive")
            if args[:2] == ["config", "get"]:
                if args[2] == "table_prefix":
                    return out("wp_")
                return out("false")
            mutating = args[:2] in (["plugin", "activate"], ["plugin", "deactivate"],
                                   ["maintenance-mode", "activate"], ["maintenance-mode", "deactivate"])
            if mutating:
                fault = self.state["fault"]
                if fault == "write_failure_before" and not self.state["fault_used"]:
                    self.state["fault_used"] = True
                    return out("", 1, "injected_write_failure")
                if fault == "rollback_failure" and self.state["mutations"] and args[:2] == ["plugin", "activate"]:
                    return out("", 1, "injected_rollback_failure")
                if args[0] == "plugin":
                    if args[2] not in site["plugins"]:
                        return out("", 1, "plugin_not_found")
                    site["plugins"][args[2]]["status"] = "active" if args[1] == "activate" else "inactive"
                else:
                    site["maintenance"] = args[1] == "activate"
                self.state["mutations"].append({"domain": domain, "args": args})
                if fault == "disconnect_after_write" and not self.state["fault_used"]:
                    self.state["fault_used"] = True
                    return {"disconnect": True}
                if fault == "write_failure_after" and not self.state["fault_used"]:
                    self.state["fault_used"] = True
                    return out("", 1, "injected_failure_after_effect")
                if fault == "rollback_failure":
                    site["force_http_failure"] = True
                return out("Success: synthetic state changed")
            return out("", 64, "unsupported_lab_command")


def handler_for(twin: Twin):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass
        def send_json(self, data, status=200):
            raw = json.dumps(data).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        def do_GET(self):
            if self.path == "/health":
                self.send_json({"environment": "fixplesk-synthetic-only", "ready": True})
                return
            if self.headers.get("X-Lab-Token") != "lab-admin":
                self.send_json({"error": "forbidden"}, 403)
                return
            if self.path == "/state":
                with twin.lock:
                    self.send_json(copy.deepcopy(twin.state))
            elif self.path == "/api/v2/domains":
                self.send_json([{"id": s["instance_id"], "name": s["domain"]} for s in twin.state["sites"].values()])
            else:
                self.send_json({"error": "not_found"}, 404)
        def do_POST(self):
            token = self.headers.get("X-Lab-Token", "")
            if token not in {"lab-admin", "lab-tenant-alpha", "lab-tenant-beta"}:
                self.send_json({"error": "forbidden"}, 403)
                return
            size = int(self.headers.get("Content-Length", 0))
            if size > 100_000:
                self.send_json({"error": "too_large"}, 413)
                return
            try:
                body = json.loads(self.rfile.read(size))
                if self.path == "/reset" and token == "lab-admin":
                    self.send_json(twin.reset(body.get("fault")))
                elif self.path == "/command":
                    argv = body["argv"]
                    if not isinstance(argv, list) or not all(isinstance(a, str) for a in argv):
                        raise ValueError("argv")
                    result = twin.command(argv, token)
                    if result.get("disconnect"):
                        self.connection.shutdown(socket.SHUT_RDWR)
                        self.connection.close()
                        self.close_connection = True
                    else:
                        self.send_json(result)
                else:
                    self.send_json({"error": "not_found"}, 404)
            except (ValueError, KeyError, TypeError):
                self.send_json({"error": "invalid_test_request"}, 400)
    return Handler


def make_server(host="127.0.0.1", port=0):
    twin = Twin()
    server = ThreadingHTTPServer((host, port), handler_for(twin))
    return server, twin


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()
    server, _ = make_server(args.host, args.port)
    server.serve_forever()
