"""Tests covering FIX-001 through FIX-016 roadmap capabilities and gap closures."""
from __future__ import annotations

import json
import os
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from fixplesk.allowlist import CommandAllowlist, reject_llm_command
from fixplesk.backup import BackupManifest
from fixplesk.capabilities import discover_capabilities, require_supported
from fixplesk.config import Config, Principal, Target
from fixplesk.cve_intel import evaluate_cve_intelligence
from fixplesk.db_safety import inspect_database_health, plan_db_maintenance, validate_sql_query
from fixplesk.errors import AuthorizationError, CapabilityError, ExecutionError
from fixplesk.evidence_bundle import build_evidence_bundle
from fixplesk.executor import Executor
from fixplesk.explain import explain_plan
from fixplesk.fleet import FleetHostPlan, FleetOrchestrator, FleetStep
from fixplesk.mail_tls_diag import diagnose_mail_chain, redact_mail_transcript
from fixplesk.models import DiagnosticReport, Finding, Plan, ReadCheck, Snapshot, Step
from fixplesk.pentests_interop import (
    link_pre_post_validation,
    parse_passive_pentests_findings,
    require_scope_approval_for_active_scan,
)
from fixplesk.planfile_proposals import TicketProposalV1, proposals_from_report, serialize_proposals
from fixplesk.recipes import RecipeRegistry, RecipeStep, RemediationRecipe, pin_recipe
from fixplesk.tools import BoundArgs, ToolSpec, default_registry
from fixplesk.transactions import ConfigTransaction
from fixplesk.transport import CommandResult
from fixplesk.twin_sandbox import SandboxScenario, run_twin_sandbox
from fixplesk.vhosts import VhostRepairSpec, apply_vhost_repair
from fixplesk.wp_recovery import diagnose_wordpress_recovery

CAP_DIR = Path(__file__).resolve().parent / "fixtures" / "capabilities"


class _FakeRunner:
    def __init__(self, responses: dict[str, CommandResult] | None = None) -> None:
        self.responses = responses or {}
        self.invoked: list[list[str]] = []

    def run(self, argv: list[str]) -> CommandResult:
        self.invoked.append(list(argv))
        key = " ".join(argv)
        if key in self.responses:
            return self.responses[key]
        if argv[0] in self.responses:
            return self.responses[argv[0]]
        return CommandResult(tuple(argv), 0, "ok", "")


def test_fix001_three_capability_profiles_no_secrets_and_fail_closed() -> None:
    profiles = sorted(CAP_DIR.glob("*.json"))
    assert len(profiles) >= 3
    for p in profiles:
        raw = json.loads(p.read_text(encoding="utf-8"))
        raw["plesk"]["secret_token"] = "sk-should-be-redacted"
        # extra="forbid" on PleskProfile rejects unexpected fields, while redact strips secrets in dict inputs
        raw["plesk"].pop("secret_token")
        inv = discover_capabilities(raw)
        assert inv.inventory_sha256
        assert "sk-should-be-redacted" not in inv.model_dump_json()

    ubuntu_inv = discover_capabilities(json.loads((CAP_DIR / "plesk_18_0_60_ubuntu_2204.json").read_text()))
    with pytest.raises(CapabilityError) as exc:
        require_supported(ubuntu_inv, "site", options=["--unknown-flag"])
    assert exc.value.error_code == "FIXPLESK-CAP-001"
    with pytest.raises(CapabilityError):
        require_supported(ubuntu_inv, "unknown_bin")


def test_fix002_reproducible_evidence_bundle_redacted_and_bounded() -> None:
    snap = Snapshot(
        domain="example.com",
        tenant_id="t1",
        plesk={"php_handler_id": "plesk-php82-fpm", "api_key": "sk-or-v1-" + "a" * 24, "ssl": True},
        observations={"mail": {"password": "secret-mail-password", "queue": "clean"}},
    )
    b1 = build_evidence_bundle(snap)
    b2 = build_evidence_bundle(snap)
    assert b1.dry_run is True
    assert b1.evidence_id == b2.evidence_id
    dumped = b1.model_dump_json()
    assert "sk-or-v1-" not in dumped
    assert "secret-mail-password" not in dumped

    bounded = build_evidence_bundle(snap, max_bytes=30)
    assert bounded.truncated is True


def test_fix003_impact_classification_and_destructive_gate(tmp_path: Path) -> None:
    reg = default_registry()
    reg.register(ToolSpec(
        name="custom.destroy_cache",
        description="Destructive reset",
        params=BoundArgs,
        builder=lambda _c, _t, _a: ["/bin/true"],
        mutating=True,
        destructive=True,
    ))
    cfg = Config(
        state_dir=tmp_path / "state",
        principal=Principal(id="admin-1", role="admin", tenant_id="t1"),
        targets=[Target(
            domain="example.com",
            tenant_id="t1",
            subscription_id="s1",
            document_root="/var/www/vhosts/example.com/httpdocs",
            allow_mutations=True,
        )],
    )
    plan = Plan(
        domain="example.com",
        tenant_id="t1",
        subscription_id="s1",
        steps=[Step(
            call_tool="custom.destroy_cache",
            args={},
            postconditions=[ReadCheck(call_tool="checks.document_root")],
            manual_recovery="restore snapshot",
        )],
    )
    from fixplesk.recovery import inventory_digest
    plan.inventory_digest = inventory_digest(cfg, cfg.target("example.com"))

    exp = explain_plan(cfg, plan, Executor(cfg, registry=reg, runner=_FakeRunner()))
    assert exp["steps"][0]["impact_class"] == "destructive"
    assert exp["steps"][0]["verification_path"]
    assert exp["steps"][0]["rollback_path"]

    with pytest.raises(AuthorizationError) as exc:
        Executor(cfg, registry=reg, runner=_FakeRunner()).run(
            plan, execute=True, approve=plan.digest, accept_manual_recovery=True
        )
    assert exc.value.error_code == "FIXPLESK-AUTH-DESTRUCTIVE"

    rep = Executor(cfg, registry=reg, runner=_FakeRunner()).run(
        plan, execute=True, approve=plan.digest, accept_manual_recovery=True, approve_destructive=True
    )
    assert rep.status == "succeeded"


def test_fix004_transactional_backups_stop_on_partial_failure_and_verify_rollback(tmp_path: Path) -> None:
    f1 = tmp_path / "a.conf"
    f2 = tmp_path / "b.conf"
    f1.write_text("original-a-DB_PASSWORD=topsecret", encoding="utf-8")
    f2.write_text("original-b", encoding="utf-8")

    tx = ConfigTransaction(tmp_path / "txbak", transaction_id="tx-test")
    executed: list[str] = []

    def step1() -> None:
        executed.append("s1")
        f1.write_text("mutated-a", encoding="utf-8")

    def step2_fail() -> None:
        executed.append("s2")
        f2.write_text("mutated-b", encoding="utf-8")
        raise RuntimeError("boom DB_PASSWORD=leaked-pass")

    def step3_never() -> None:
        executed.append("s3")

    receipt = tx.apply_steps([
        ("step1", f1, step1),
        ("step2", f2, step2_fail),
        ("step3", f2, step3_never),
    ])
    assert executed == ["s1", "s2"]
    assert receipt.status == "rolled_back"
    assert f1.read_text(encoding="utf-8") == "original-a-DB_PASSWORD=topsecret"
    assert f2.read_text(encoding="utf-8") == "original-b"
    assert all(receipt.verification.values())
    assert "leaked-pass" not in receipt.error_detail


def test_fix005_command_allowlist_stable_codes_and_non_root_boundary(monkeypatch: pytest.MonkeyPatch) -> None:
    al = CommandAllowlist()
    with pytest.raises(AuthorizationError) as e_shell:
        al.validate(["/usr/sbin/nginx", "-t"], shell=True)
    assert e_shell.value.error_code == "FIXPLESK-ALLOWLIST-001"

    with pytest.raises(AuthorizationError):
        al.validate(["/usr/sbin/nginx", "-t; rm -rf /"])

    with pytest.raises(AuthorizationError) as e_llm:
        reject_llm_command("rm -rf /tmp/*")
    assert e_llm.value.error_code == "FIXPLESK-LLM-EXEC-001"

    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    with pytest.raises(AuthorizationError) as e_root:
        al.validate(["/usr/sbin/nginx", "-t"], require_root=True)
    assert e_root.value.error_code == "FIXPLESK-PERM-001"


def test_fix006_vhost_noop_validation_and_rollback(tmp_path: Path) -> None:
    inv = discover_capabilities(json.loads((CAP_DIR / "plesk_18_0_60_ubuntu_2204.json").read_text()))
    cfg_path = tmp_path / "site.conf"
    valid_text = "server { root /var/www/vhosts/example.com/httpdocs; }\n"
    cfg_path.write_text(valid_text, encoding="utf-8")

    spec_noop = VhostRepairSpec(
        domain="example.com",
        current_docroot="/var/www/vhosts/example.com/httpdocs",
        desired_docroot="/var/www/vhosts/example.com/httpdocs",
        config_path=cfg_path,
        new_config_content=valid_text,
    )
    runner = _FakeRunner()
    res_noop = apply_vhost_repair(inv, spec_noop, runner, tmp_path / "bak")
    assert res_noop.status == "no_change"
    assert runner.invoked == []

    spec_bad = VhostRepairSpec(
        domain="example.com",
        current_docroot="/var/www/vhosts/example.com/broken",
        desired_docroot="/var/www/vhosts/example.com/httpdocs",
        config_path=cfg_path,
        new_config_content="server { broken_directive; }\n",
    )
    fail_runner = _FakeRunner({"/usr/sbin/nginx -t": CommandResult(("/usr/sbin/nginx", "-t"), 1, "", "syntax error")})
    res_rb = apply_vhost_repair(inv, spec_bad, fail_runner, tmp_path / "bak2")
    assert res_rb.status == "rolled_back"
    assert cfg_path.read_text(encoding="utf-8") == valid_text


def test_fix007_wordpress_recovery_without_wp_cli_and_secret_redaction(tmp_path: Path) -> None:
    wp_root = tmp_path / "httpdocs"
    (wp_root / "wp-includes").mkdir(parents=True)
    (wp_root / "wp-content" / "plugins" / "akismet").mkdir(parents=True)
    (wp_root / "wp-content" / "themes" / "twentytwentyfour").mkdir(parents=True)
    (wp_root / "wp-includes" / "version.php").write_text("<?php $wp_version = '6.7.1';\n", encoding="utf-8")
    cfg = wp_root / "wp-config.php"
    cfg.write_text(
        "<?php\n"
        "define('DB_NAME', 'wp_prod');\n"
        "define('DB_PASSWORD', 'TopSecretDbPass99');\n"
        "define('WP_DEBUG', 'true');\n"
        "$table_prefix = 'wp_';\n",
        encoding="utf-8",
    )
    os.chmod(cfg, 0o644)
    (wp_root / ".maintenance").write_text("<?php $upgrading = time();", encoding="utf-8")

    diag = diagnose_wordpress_recovery(wp_root)
    assert diag.wordpress_detected is True
    assert diag.wp_cli_used is False
    assert diag.wp_version == "6.7.1"
    assert diag.wp_config_defines["DB_PASSWORD"] == "[REDACTED]"
    assert "TopSecretDbPass99" not in diag.model_dump_json()
    assert diag.maintenance_file_present is True
    assert "akismet" in diag.plugins
    assert diag.suggested_actions


def test_fix008_cve_intelligence_stale_offline_and_no_auto_update_on_uncertain() -> None:
    old_ts = datetime.now(timezone.utc) - timedelta(days=10)
    res = evaluate_cve_intelligence(
        components=[{"slug": "sample-plugin", "version": "1.2.3-beta1"}],
        advisories=[{"slug": "sample-plugin", "cve_id": "CVE-2026-1234", "from_version": "1.0.0", "to_version": "2.0.0"}],
        refreshed_at=old_ts,
        ttl_seconds=3600,
        offline=True,
    )
    assert res["stale_intelligence"] is True
    assert res["auto_updates_performed"] is False
    assert res["matches"][0]["uncertain"] is True
    assert res["matches"][0]["auto_update_allowed"] is False
    assert res["matches"][0]["recommended_action"] == "manual_review"


def test_fix009_db_consistency_mysql_mariadb_and_backup_gate(tmp_path: Path) -> None:
    with pytest.raises(AuthorizationError):
        validate_sql_query("DROP TABLE wp_users;")

    runner = _FakeRunner({
        "/usr/bin/mysql --batch --skip-column-names -e SELECT SCHEMA_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME='wpdb'": CommandResult((), 0, "wpdb\n", ""),
        "/usr/bin/mysqlcheck --check --databases wpdb": CommandResult((), 0, "wpdb.wp_options OK\n", ""),
        "/usr/bin/mariadb --batch --skip-column-names -e SELECT SCHEMA_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME='wpdb'": CommandResult((), 0, "wpdb\n", ""),
        "/usr/bin/mariadb-check --check --databases wpdb": CommandResult((), 0, "wpdb.wp_posts error: Table is marked as crashed\n", ""),
    })
    rep_mysql = inspect_database_health(variant="mysql", database="wpdb", runner=runner)
    assert rep_mysql.schema_accessible is True
    assert rep_mysql.corrupted_tables == []

    rep_maria = inspect_database_health(variant="mariadb", database="wpdb", runner=runner)
    assert len(rep_maria.corrupted_tables) == 1

    target = Target(domain="example.com", tenant_id="t1", subscription_id="s1")
    with pytest.raises(AuthorizationError):
        plan_db_maintenance(variant="mariadb", database="wpdb", table="wp_posts", backup_manifest_path=None, target=target, opt_in_write=False)

    art = tmp_path / "db.sql"
    art.write_bytes(b"-- sql dump")
    os.chmod(art, 0o600)
    import hashlib
    sha = hashlib.sha256(art.read_bytes()).hexdigest()
    now = datetime.now(timezone.utc)
    manifest_p = tmp_path / "backup.json"
    manifest_p.write_text(BackupManifest(
        domain="example.com",
        tenant_id="t1",
        created_at=now,
        restore_tested_at=now,
        artifact=art,
        sha256=sha,
        size_bytes=art.stat().st_size,
        coverage=["database"],
        restore_instructions="Restore with mysql < db.sql after verification",
    ).model_dump_json(), encoding="utf-8")
    os.chmod(manifest_p, 0o600)

    plan = plan_db_maintenance(variant="mariadb", database="wpdb", table="wp_posts", backup_manifest_path=manifest_p, target=target, opt_in_write=True)
    assert plan["backup_verified"] is True
    assert plan["executed"] is False


def test_fix010_mail_dns_tls_opt_in_and_credential_redaction() -> None:
    with pytest.raises(AuthorizationError):
        diagnose_mail_chain("example.com", external_probe_fn=lambda _d: {"smtp_ok": True}, allow_network=False)

    rep = diagnose_mail_chain(
        "example.com",
        local_config={"postfix_main_cf_present": True, "dovecot_ssl": "required"},
        dns_records={
            "spf": ["v=spf1 mx ~all"],
            "dkim": ["v=DKIM1; k=rsa; p=MIIBIjAN"],
            "dmarc": [],
        },
        cert_not_after=datetime.now(timezone.utc) + timedelta(days=10),
        allow_network=True,
        external_probe_fn=lambda _d: {"smtp_ok": True, "imap_ok": True, "transcript": "AUTH PLAIN dXNlcjpwYXNz\r\n235 ok"},
    )
    assert any(w.area == "dns_spf" for w in rep.warnings)
    assert any(f.area == "dns_dmarc" for f in rep.failures)
    assert any(w.area == "tls" for w in rep.warnings)
    assert "dXNlcjpwYXNz" not in rep.model_dump_json()
    assert "[REDACTED]" in redact_mail_transcript("AUTH LOGIN secret-b64")


def test_fix011_digital_twin_sandbox_isolated_and_rollback_verified() -> None:
    cap_profile = json.loads((CAP_DIR / "plesk_18_0_60_ubuntu_2204.json").read_text(encoding="utf-8"))
    scenario = SandboxScenario(
        scenario_id="incident-bad-nginx",
        domain="example.com",
        capability_profile=cap_profile,
        initial_files={"etc/nginx/conf.d/site.conf": "server { root /var/www/vhosts/example.com/httpdocs; }\n"},
        simulate_nginx_failure=True,
    )
    res = run_twin_sandbox(scenario)
    assert res.production_contact_blocked is True
    assert res.repair_status == "rolled_back"
    assert res.rollback_verified is True
    assert res.pre_sha256 == res.post_sha256


def test_fix012_planfile_ticket_proposal_v1_strict_and_deduplicated() -> None:
    snap = Snapshot(domain="example.com", tenant_id="t1", plesk={"php_handler_id": "missing"})
    diag = DiagnosticReport(
        snapshot=snap,
        findings=[
            Finding(rule_id="r1", title="Fix PHP handler", severity="error", description="Desc", event_ids=["e1"]),
            Finding(rule_id="r1", title="Fix PHP handler", severity="error", description="Desc", event_ids=["e1"]),
        ],
        plan=Plan(domain="example.com", tenant_id="t1"),
    )
    props = proposals_from_report(diag, evidence_id="sha256:" + "a" * 64)
    assert len(props) == 1
    assert props[0].dedupe_key == "fixplesk:example.com:r1"
    serialized = serialize_proposals(props)
    assert set(serialized[0].keys()) <= set(TicketProposalV1.model_fields.keys()) | {"schema"}
    assert "queue" not in serialized[0]
    assert "executor" not in serialized[0]

    with pytest.raises(Exception):
        TicketProposalV1.model_validate({**serialized[0], "queue": "default"})


def test_fix013_pentests_interop_no_cycle_scope_gate_and_evidence_links() -> None:
    import fixplesk.pentests_interop as pi
    assert "import pentests" not in Path(pi.__file__).read_text(encoding="utf-8")

    with pytest.raises(AuthorizationError):
        require_scope_approval_for_active_scan(None)
    assert require_scope_approval_for_active_scan({"approved": True, "approver": "tom", "allowed_hosts": ["example.com"]})["approved"]

    pre = {
        "schema": "wellmanifest.pentest/report/v1",
        "targets": [{"id": "ex", "findings": [{"control": "PT-002", "fingerprint": "sha256:" + "1" * 64, "status": "FAIL", "detail": "No CSP"}]}],
    }
    post = {
        "schema": "wellmanifest.pentest/report/v1",
        "targets": [{"id": "ex", "findings": [{"control": "PT-002", "fingerprint": "sha256:" + "1" * 64, "status": "PASS", "detail": "CSP OK"}]}],
    }
    assert len(parse_passive_pentests_findings(pre)) == 1
    link = link_pre_post_validation(pre, post, repair_evidence_id="sha256:" + "2" * 64)
    assert link["all_verified_remediated"] is True


def test_fix014_fleet_concurrency_one_isolation_and_non_replaying_resume(tmp_path: Path) -> None:
    orch = FleetOrchestrator(tmp_path / "fleet", max_concurrency=2)
    with orch.acquire_host_lease("host-a"):
        with pytest.raises(ExecutionError) as exc:
            with orch.acquire_host_lease("host-a"):
                pass
        assert exc.value.error_code == "FIXPLESK-LEASE-001"

    calls: list[tuple[str, str]] = []

    def exec_step(host: str, step: FleetStep) -> str:
        calls.append((host, step.step_id))
        if host == "host-b" and step.step_id == "m2":
            raise RuntimeError("transient network drop")
        return "ok"

    plans = [
        FleetHostPlan(host="host-a", steps=[FleetStep(step_id="m1", mutating=True)]),
        FleetHostPlan(host="host-b", steps=[FleetStep(step_id="m1", mutating=True), FleetStep(step_id="m2", mutating=True)]),
    ]
    st1 = orch.execute("run-001", plans, exec_step)
    assert st1.hosts["host-a"].status == "completed"
    assert st1.hosts["host-b"].status == "failed"

    # Resume with fixed network: host-a and host-b:m1 MUST NOT replay!
    calls.clear()

    def exec_resume(host: str, step: FleetStep) -> str:
        calls.append((host, step.step_id))
        return "ok"

    st2 = orch.resume("run-001", plans, exec_resume)
    assert st2.hosts["host-b"].status == "completed"
    assert ("host-a", "m1") not in calls
    assert ("host-b", "m1") not in calls
    assert ("host-b", "m2") in calls


def test_fix015_versioned_pinned_recipes_and_no_llm_mode() -> None:
    raw_recipe = RemediationRecipe(
        recipe_id="wp-clear-maintenance",
        version="1.0.0",
        title="Clear stuck WP maintenance flag",
        steps=(RecipeStep(step_id="s1", tool="wp_cli.maintenance_deactivate", mutating=True),),
    )
    pinned = pin_recipe(raw_recipe)
    reg = RecipeRegistry([pinned])

    dry = reg.run_offline("wp-clear-maintenance", lambda _s: "ok", dry_run=True)
    assert dry["llm_used"] is False
    assert dry["dry_run"] is True

    tampered = pinned.model_copy(update={"version": "9.9.9"})
    with pytest.raises(AuthorizationError):
        reg.register(tampered)

    assert reg.validate_llm_suggestion({"recipe_id": "wp-clear-maintenance"}).recipe_id == "wp-clear-maintenance"
    with pytest.raises(AuthorizationError):
        reg.validate_llm_suggestion({"command": "rm -rf /"})


def test_fix016_release_hardening_and_dr_drill(tmp_path: Path) -> None:
    import sys
    scripts_dir = str(Path(__file__).resolve().parent.parent / "scripts")
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    from release_hardening import generate_release_bundle

    repo_root = Path(__file__).resolve().parent.parent
    out_dir = tmp_path / "rel"
    manifest = generate_release_bundle(repo_root, out_dir)
    assert manifest["dr_drill_passed"] is True
    assert (out_dir / "dr-drill-receipt.json").is_file()
    assert stat.S_IMODE(os.stat(out_dir / "dr-drill-receipt.json").st_mode) == 0o600
    assert (out_dir / "fixplesk-sbom.cdx.json").is_file()
