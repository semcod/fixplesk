from __future__ import annotations

import json
import os
import stat
import subprocess
from pathlib import Path

import pytest

from fixplesk.allowlist import CommandAllowlist
from fixplesk.cli import main
from fixplesk.cotutorial_bridge import (
    HttpProbeResult,
    PortProbeResult,
    build_cotutorial_bundle,
    build_cotutorial_from_rescue_report,
    inspect_lockerless_ssh_readiness,
    probe_server_reachability,
    run_cotutorial_doctor,
    safe_tutorial_id,
    select_recipe_from_rescue_report,
    validate_host_or_domain,
    validate_ssh_entry,
    write_cotutorial_bundle,
)
from fixplesk.errors import AuthorizationError, ConfigurationError
from fixplesk.models import Plan, Step
from fixplesk.recipes import builtin_recipes, verify_recipe_pin
from fixplesk.rescue.models import RescueFinding, RescueReport


def test_extended_command_allowlist_and_guards() -> None:
    al = CommandAllowlist()
    assert al.validate(["/usr/sbin/plesk", "repair", "fs", "-n", "-verbose", "cybermysz.pl"]) == [
        "/usr/sbin/plesk",
        "repair",
        "fs",
        "-n",
        "-verbose",
        "cybermysz.pl",
    ]
    assert al.validate(["/opt/psa/admin/bin/httpdmng", "--reconfigure-domain", "subactor.com"]) == [
        "/opt/psa/admin/bin/httpdmng",
        "--reconfigure-domain",
        "subactor.com",
    ]
    assert al.validate(["/opt/psa/admin/bin/nginx-config", "-t"]) == ["/opt/psa/admin/bin/nginx-config", "-t"]
    assert al.validate(["/usr/bin/systemctl", "reload", "nginx"]) == ["/usr/bin/systemctl", "reload", "nginx"]

    with pytest.raises(AuthorizationError):
        al.validate(["/usr/sbin/nginx", "-t"], shell=True)
    with pytest.raises(AuthorizationError):
        al.validate(["plesk", "repair", "fs", "subactor.com"])
    with pytest.raises(AuthorizationError):
        al.validate(["/usr/sbin/plesk", "repair", "fs", "subactor.com || true"])
    with pytest.raises(AuthorizationError):
        al.validate(["/usr/sbin/plesk", "--unknown-danger-flag"])


def test_builtin_pinned_recipes_and_tamper_detection() -> None:
    reg = builtin_recipes()
    ids = [r.recipe_id for r in reg.list_recipes()]
    assert set(ids) == {
        "nginx-ulimit-scale",
        "plesk-server-recovery",
        "vhost-fs-permissions",
        "vhost-nginx-reconfigure",
    }
    for recipe in reg.list_recipes():
        verify_recipe_pin(recipe)
        assert recipe.requires_llm is False
        assert len(recipe.sha256_pin) == 64

    tampered = reg.get("plesk-server-recovery").model_copy(update={"version": "9.9.9"})
    with pytest.raises(AuthorizationError) as exc_info:
        verify_recipe_pin(tampered)
    assert exc_info.value.error_code == "FIXPLESK-RECIPE-001"

    with pytest.raises(AuthorizationError) as llm_exc:
        reg.validate_llm_suggestion({"command": "ssh root@87.106.87.183 'chmod -R 777 /var/www/vhosts'"})
    assert llm_exc.value.error_code == "FIXPLESK-LLM-EXEC-001"


def test_probe_classifications_and_dynamic_bundle_generation(tmp_path: Path) -> None:
    refused_probe = probe_server_reachability(
        "subactor.com",
        ["subactor.com", "cybermysz.pl", "umami.ifuri.com"],
        resolver=lambda _name: ["87.106.87.183"],
        tcp_checker=lambda _ip, port, _timeout: PortProbeResult(
            port=port,
            reachable=False,
            status="connection_refused",
            latency_ms=2.0,
            detail="Connection refused (111)",
        ),
        http_checker=lambda domain, _timeout: HttpProbeResult(
            domain=domain,
            url=f"https://{domain}/",
            reachable=False,
            status_code=None,
            error="Connection refused",
        ),
    )
    assert refused_probe.diagnosis == "unreachable_all_refused"
    assert refused_probe.recommended_recipe == "plesk-server-recovery"

    bundle = build_cotutorial_bundle(
        host="subactor.com",
        ssh_entry="ssh-subactor",
        domains=["subactor.com", "cybermysz.pl", "umami.ifuri.com"],
        recipe_id="auto",
        probe_report=refused_probe,
        helper_path=tmp_path / "recovery-helper.sh",
    )
    tutorial = bundle["tutorial"]
    mandate = bundle["contract_mandate"]
    helper = bundle["helper_script"]

    assert tutorial["schema"] == "cotutorial.tutorial/v1"
    assert "sk-" not in tutorial["id"]
    step_ids = [s["id"] for s in tutorial["steps"]]
    assert step_ids == [
        "step-1-probe-external",
        "step-2-human-restore-reachability",
        "step-3-probe-remote-plesk",
        "step-4-human-approve-repair",
        "step-5-apply-repair",
        "step-6-verify-recovery",
    ]
    assert tutorial["steps"][1]["boundary_code"] == "vps_network_or_firewall_recovery_required"
    assert mandate["schema"] == "uritime.contract-mandate/v1"
    assert mandate["transport_policy"] == "lockerless_operation_lease_only"
    assert mandate["forbid_direct_llm_ssh"] is True
    assert mandate["forbid_fail_open_repairs"] is True
    assert mandate["allowlist_enforced"] is True

    # Verify generated bash helper syntax & security invariants
    assert "lockerless ssh connect" in helper
    assert "ssh root@" not in helper
    assert "StrictHostKeyChecking=no" not in helper
    assert "chmod 777" not in helper
    assert "chown root" not in helper
    assert "/var/www/vhosts/example.com/httpdocs" not in helper
    assert "plesk repair fs -n -verbose \"$d\"" in helper
    assert "repair fs -n \"$d\" || true" not in helper

    manifest = write_cotutorial_bundle(bundle, tmp_path / "out")
    helper_file = Path(manifest["helper_script_path"])
    assert helper_file.is_file()
    assert stat.S_IMODE(os.stat(helper_file).st_mode) & 0o111
    proc = subprocess.run(["bash", "-n", str(helper_file)], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr

    # Web degraded when SSH open but HTTPS fails -> vhost-nginx-reconfigure, no KVM reachability step
    web_degraded = probe_server_reachability(
        "prototypowanie.pl",
        ["prototypowanie.pl"],
        resolver=lambda _name: ["217.160.250.222"],
        tcp_checker=lambda _ip, port, _timeout: PortProbeResult(
            port=port,
            reachable=(port == 22),
            status="open" if port == 22 else "connection_refused",
            latency_ms=5.0,
        ),
        http_checker=lambda domain, _timeout: HttpProbeResult(
            domain=domain,
            url=f"https://{domain}/",
            reachable=False,
            status_code=502,
            error="HTTP 502",
        ),
    )
    assert web_degraded.diagnosis == "web_degraded"
    assert web_degraded.recommended_recipe == "vhost-nginx-reconfigure"
    web_bundle = build_cotutorial_bundle(
        host="prototypowanie.pl",
        ssh_entry="ssh-plesk",
        domains=["prototypowanie.pl"],
        recipe_id="auto",
        probe_report=web_degraded,
    )
    assert "step-2-human-restore-reachability" not in [s["id"] for s in web_bundle["tutorial"]["steps"]]

    # Healthy reachability -> vhost-fs-permissions
    healthy = probe_server_reachability(
        "healthy.example.com",
        ["healthy.example.com"],
        resolver=lambda _name: ["198.51.100.10"],
        tcp_checker=lambda _ip, port, _timeout: PortProbeResult(
            port=port, reachable=True, status="open", latency_ms=2.0
        ),
        http_checker=lambda domain, _timeout: HttpProbeResult(
            domain=domain, url=f"https://{domain}/", reachable=True, status_code=200
        ),
    )
    assert healthy.diagnosis == "reachable_healthy"
    assert healthy.recommended_recipe == "vhost-fs-permissions"

    # DNS failure -> plesk-server-recovery
    dns_fail = probe_server_reachability(
        "missing.invalid",
        ["missing.invalid"],
        resolver=lambda _name: [],
    )
    assert dns_fail.diagnosis == "dns_failed"
    assert dns_fail.recommended_recipe == "plesk-server-recovery"


def test_plan_mode_bundle_and_input_validation(tmp_path: Path) -> None:
    plan = Plan(
        domain="subactor.com",
        tenant_id="tenant-1",
        steps=[Step(call_tool="plesk.status", args={"domain": "subactor.com"})],
    )
    plan_file = tmp_path / "plan.json"
    plan_file.write_text(plan.model_dump_json(indent=2), encoding="utf-8")

    bundle = build_cotutorial_bundle(
        host="subactor.com",
        ssh_entry="ssh-subactor",
        plan=plan,
        plan_path=plan_file,
    )
    assert bundle["plan_sha256"] == plan.digest
    assert bundle["tutorial"]["steps"][2]["actions"][0]["payload"]["command"].endswith(f"--execute {plan.digest} --approve")

    assert "sk-" not in safe_tutorial_id("plesk-host", "plesk-server-recovery")

    with pytest.raises(ConfigurationError):
        validate_host_or_domain("subactor.com; rm -rf /")
    with pytest.raises(ConfigurationError):
        validate_ssh_entry("bad ssh entry")


def test_cli_cotutorial_recipes_and_generate(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["cotutorial", "recipes"]) == 0
    out_recipes = json.loads(capsys.readouterr().out)
    assert len(out_recipes) == 4

    out_dir = tmp_path / "subactor-bundle"
    rc = main(
        [
            "cotutorial",
            "generate",
            "--host",
            "subactor.com",
            "--ssh-entry",
            "ssh-subactor",
            "--domain",
            "subactor.com",
            "--domain",
            "cybermysz.pl",
            "--out-dir",
            str(out_dir),
        ]
    )
    assert rc == 0
    manifest = json.loads(capsys.readouterr().out)
    assert Path(manifest["tutorial_path"]).is_file()
    assert Path(manifest["contract_mandate_path"]).is_file()
    assert Path(manifest["probe_report_path"]).is_file()
    helper_path = Path(manifest["helper_script_path"])
    assert helper_path.is_file()
    assert stat.S_IMODE(os.stat(helper_path).st_mode) & 0o111

    tutorial_json = json.loads(Path(manifest["tutorial_path"]).read_text(encoding="utf-8"))
    assert "sk-" not in tutorial_json["id"]

    # Every built-in recipe helper passes bash -n
    for recipe_id in ("plesk-server-recovery", "vhost-fs-permissions", "nginx-ulimit-scale", "vhost-nginx-reconfigure"):
        rdir = tmp_path / f"rec-{recipe_id}"
        assert (
            main(
                [
                    "cotutorial",
                    "generate",
                    "--host",
                    "subactor.com",
                    "--ssh-entry",
                    "ssh-subactor",
                    "--domain",
                    "subactor.com",
                    "--recipe",
                    recipe_id,
                    "--out-dir",
                    str(rdir),
                ]
            )
            == 0
        )
        capsys.readouterr()
        chk = subprocess.run(["bash", "-n", str(rdir / "recovery-helper.sh")], capture_output=True, text=True, check=False)
        assert chk.returncode == 0, f"{recipe_id}: {chk.stderr}"


def test_cotutorial_doctor_and_from_rescue_integration(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    ls_without_subactor = "\n".join([
        "TYP   NAZWA   CEL / ORIGIN   WPIS VAULT   KLUCZ   TRYB   STATUS",
        "host  plesk   root@217.160.250.222 ssh-plesk ed25519 0600 warn(1)",
    ])
    lr_missing = inspect_lockerless_ssh_readiness(
        "ssh-subactor", "subactor.com", ["87.106.87.183"], lockerless_ls_stdout=ls_without_subactor
    )
    assert lr_missing.entry_configured is False
    assert "lockerless ssh keygen subactor --host 87.106.87.183 --user root --import" in lr_missing.recommended_commands

    doc_blocked = run_cotutorial_doctor(
        "subactor.com",
        ssh_entry="ssh-subactor",
        domains=["subactor.com", "cybermysz.pl"],
        resolver=lambda _n: ["87.106.87.183"],
        tcp_checker=lambda _ip, port, _t: PortProbeResult(
            port=port,
            reachable=(port == 2222),
            status="open" if port == 2222 else "connection_refused",
            latency_ms=3.0,
        ),
        http_checker=lambda d, _t: HttpProbeResult(domain=d, url=f"https://{d}/", reachable=False, error="Connection refused"),
        lockerless_ls_stdout=ls_without_subactor,
    )
    assert doc_blocked.ready_for_remote_cotutorial is False
    assert any("2222" in b for b in doc_blocked.blockers)
    assert any("ssh-subactor" in b for b in doc_blocked.blockers)
    assert any("fixplesk rescue triage" in cmd for cmd in doc_blocked.kvm_rescue_commands)

    ls_with_plesk = ls_without_subactor
    doc_ready = run_cotutorial_doctor(
        "prototypowanie.pl",
        ssh_entry="ssh-plesk",
        domains=["prototypowanie.pl"],
        resolver=lambda _n: ["217.160.250.222"],
        tcp_checker=lambda _ip, port, _t: PortProbeResult(port=port, reachable=True, status="open", latency_ms=2.0),
        http_checker=lambda d, _t: HttpProbeResult(domain=d, url=f"https://{d}/", reachable=True, status_code=200),
        lockerless_ls_stdout=ls_with_plesk,
    )
    assert doc_ready.ready_for_remote_cotutorial is True
    assert doc_ready.blockers == []

    # Step 2 guidance now includes fixplesk rescue + exact keygen command
    bundle_refused = build_cotutorial_bundle(
        host="subactor.com",
        ssh_entry="ssh-subactor",
        domains=["subactor.com"],
        probe_report=doc_blocked.reachability,
    )
    step2 = bundle_refused["tutorial"]["steps"][1]
    assert "fixplesk rescue triage" in step2["description"]
    assert "lockerless ssh keygen subactor --host 87.106.87.183 --user root --import" in step2["bang_commands"]

    # RescueReport -> pinned recipe selection & CLI --from-rescue compilation
    rescue_ulimit = RescueReport(
        mode="live",
        root_path="/",
        overall_status="degraded",
        findings=[
            RescueFinding(
                id="vhost-nginx-ulimit-low",
                area="vhosts",
                severity="error",
                title="Low nginx ulimit",
                detail="100 domains",
            )
        ],
    )
    assert select_recipe_from_rescue_report(rescue_ulimit) == "nginx-ulimit-scale"

    rescue_nginx = RescueReport(
        mode="live",
        root_path="/",
        overall_status="critical",
        findings=[
            RescueFinding(
                id="vhost-duplicate-location-root",
                area="vhosts",
                severity="critical",
                title="Duplicate location /",
                detail="vhost_nginx.conf",
            )
        ],
    )
    assert select_recipe_from_rescue_report(rescue_nginx) == "vhost-nginx-reconfigure"
    rescue_bundle = build_cotutorial_from_rescue_report(rescue_nginx, host="subactor.com", ssh_entry="ssh-subactor")
    assert rescue_bundle["recipe_id"] == "vhost-nginx-reconfigure"
    assert rescue_bundle["contract_mandate"]["rescue_report_findings"] == ["vhost-duplicate-location-root"]

    rescue_file = tmp_path / "rescue-report.json"
    rescue_file.write_text(rescue_ulimit.model_dump_json(indent=2), encoding="utf-8")
    out_dir = tmp_path / "from-rescue-out"
    rc = main(
        [
            "cotutorial",
            "generate",
            "--host",
            "subactor.com",
            "--ssh-entry",
            "ssh-subactor",
            "--domain",
            "subactor.com",
            "--from-rescue",
            str(rescue_file),
            "--out-dir",
            str(out_dir),
        ]
    )
    assert rc == 0
    manifest = json.loads(capsys.readouterr().out)
    assert manifest["recipe_id"] == "nginx-ulimit-scale"
    assert (out_dir / "tutorial.json").is_file()


def test_lockerless_json_ssh_ls_recognizes_subactor_entry() -> None:
    json_payload = json.dumps({
        "ok": True,
        "items": [
            {
                "kind": "host",
                "id": "subactor",
                "aliases": ["subactor"],
                "vault_name": "ssh-subactor",
                "origin": "https://87.106.87.183",
                "host": "87.106.87.183",
                "user": "root",
            }
        ],
    })
    res = inspect_lockerless_ssh_readiness("ssh-subactor", "subactor.com", ["87.106.87.183"], lockerless_ls_stdout=json_payload)
    assert res.entry_configured is True
    assert any("ssh-subactor" in line for line in res.detected_entries)


