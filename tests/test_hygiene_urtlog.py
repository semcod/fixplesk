"""Tests for fixplesk.hygiene (post-install & SSH storage hygiene + URTLog bridge)."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from fixplesk.errors import AuthorizationError
from fixplesk.hygiene import (
    URTLOG_ACCESS_AUDIT_SCHEMA,
    URTLOG_RECORD_SCHEMA,
    UrtLogBridge,
    analyze_storage,
    execute_hygiene,
)
from fixplesk.hygiene.analyzer import make_ssh_runner_from_target
from fixplesk.hygiene.executor import _assert_safe_dump_spec, _assert_safe_target_path
from fixplesk.transport import CommandResult


class FakeRunner:
    def __init__(self, responses: dict[str, CommandResult] | None = None):
        self.responses = responses or {}
        self.calls: list[tuple[str, ...]] = []
        self.df_calls = 0

    def run(self, argv: list[str]) -> CommandResult:
        self.calls.append(tuple(argv))
        joined = " ".join(argv)
        if argv[:2] == ["/bin/df", "-B1"]:
            self.df_calls += 1
            if self.df_calls == 1:
                out = (
                    "Filesystem     1B-blocks         Used    Available Use% Mounted on\n"
                    "/dev/vda1  165356240896 162049116078  3307124818  98% /\n"
                )
            else:
                out = (
                    "Filesystem     1B-blocks         Used    Available Use% Mounted on\n"
                    "/dev/vda1  165356240896  33285996544 132070244352  20% /\n"
                )
            return CommandResult(tuple(argv), 0, out, "")
        for key, res in self.responses.items():
            if key in joined:
                return CommandResult(tuple(argv), res.returncode, res.stdout, res.stderr)
        return CommandResult(tuple(argv), 0, "", "")


def _make_full_plesk_runner() -> FakeRunner:
    return FakeRunner({
        "plesk db": CommandResult((), 0, "/var/www/vhosts/telemonit.pl/telemonit-app-v0230/public\n", ""),
        "readlink -f": CommandResult((), 0, "/var/www/vhosts/telemonit.pl/telemonit-app/storage\n", ""),
        "*-app-v*": CommandResult(
            (),
            0,
            "\n".join([
                "7340032\t/var/www/vhosts/telemonit.pl/.telemonit-v21.abc123",
                "36700160\t/var/www/vhosts/telemonit.pl/telemonit-app-v0180",
                "36700160\t/var/www/vhosts/telemonit.pl/telemonit-app-v0210",
                "36700160\t/var/www/vhosts/telemonit.pl/telemonit-app-v0220",
                "36700160\t/var/www/vhosts/telemonit.pl/telemonit-app-v0230",
            ]) + "\n",
            "",
        ),
        "*-pre-v*.sqlite": CommandResult(
            (),
            0,
            "\n".join([
                "2500000\t/var/www/vhosts/telemonit.pl/telemonit-app/storage/private/telemonit-pre-v0230-20261123.sqlite",
                "2500000\t/var/www/vhosts/telemonit.pl/telemonit-app/storage/private/telemonit-pre-v0220-20261123.sqlite",
                "2400000\t/var/www/vhosts/telemonit.pl/telemonit-app/storage/private/telemonit-pre-v0210-20261123.sqlite",
                "2400000\t/var/www/vhosts/telemonit.pl/telemonit-app/storage/private/telemonit-pre-v0180-20261122.sqlite",
            ]) + "\n",
            "",
        ),
        "journalctl --disk-usage": CommandResult(
            (), 0, "Archived and active journals take up 649.8M in the file system.\n", ""
        ),
        "du -sb /var/cache/apt/archives": CommandResult(
            (), 0, "629145600\t/var/cache/apt/archives\n", ""
        ),
        "-name '*.tar'": CommandResult(
            (), 0, "60129542144\t/var/www/vhosts/telemon.it/data/backup_2405072254.tar\n", ""
        ),
        "backup_info_*.xml": CommandResult(
            (), 0, "/var/lib/psa/dumps/backup_info_2610171206.xml\n", ""
        ),
        "du -sb /var/lib/psa/dumps": CommandResult(
            (), 0, "67645734912\t/var/lib/psa/dumps\n", ""
        ),
    })


def test_analyze_detects_releases_nested_archive_and_sole_dump(tmp_path: Path) -> None:
    ndjson = tmp_path / "hygiene.ndjson"
    bridge = UrtLogBridge(ndjson_path=ndjson, actor="ops@test")
    runner = _make_full_plesk_runner()

    report = analyze_storage(
        runner,
        domain="telemonit.pl",
        keep_releases=1,
        keep_backups=3,
        host_label="prototypowanie.pl",
        transport="ssh",
        bridge=bridge,
    )

    assert report.disk.used_percent == 98
    assert report.active_www_root == "/var/www/vhosts/telemonit.pl/telemonit-app-v0230/public"
    assert "/var/www/vhosts/telemonit.pl/telemonit-app-v0230" in report.protected_paths
    assert "/var/www/vhosts/telemonit.pl/telemonit-app-v0220" in report.protected_paths
    assert "/var/www/vhosts/telemonit.pl/telemonit-app/storage" in report.protected_paths

    by_cat = {a.category: a for a in report.actions}
    assert set(by_cat) == {
        "staging_cleanup",
        "old_release_cleanup",
        "old_db_backup_cleanup",
        "journal_vacuum",
        "apt_clean",
        "nested_archive_cleanup",
        "plesk_dump_delete",
    }
    assert by_cat["old_release_cleanup"].target_paths == [
        "/var/www/vhosts/telemonit.pl/telemonit-app-v0210",
        "/var/www/vhosts/telemonit.pl/telemonit-app-v0180",
    ]
    assert by_cat["nested_archive_cleanup"].risk == "high"
    assert by_cat["nested_archive_cleanup"].safe_auto is False
    assert by_cat["plesk_dump_delete"].sole_backup is True
    assert by_cat["plesk_dump_delete"].safe_auto is False

    lines = [json.loads(line) for line in ndjson.read_text(encoding="utf-8").splitlines()]
    assert lines[0]["schema"] == URTLOG_RECORD_SCHEMA
    assert lines[0]["urt"].startswith("t/")
    assert lines[0]["uri"] == "ops://fixplesk.local/hygiene/analyze"
    assert lines[1]["schema"] == URTLOG_ACCESS_AUDIT_SCHEMA
    assert lines[1]["outcome"] == "allow"


def test_execute_dry_run_and_risk_gates(tmp_path: Path) -> None:
    ndjson = tmp_path / "exec.ndjson"
    bridge = UrtLogBridge(ndjson_path=ndjson)
    runner = _make_full_plesk_runner()
    report = analyze_storage(runner, domain="telemonit.pl", host_label="prototypowanie.pl", transport="ssh")

    # 1. Dry-run executes zero mutations
    calls_before = len(runner.calls)
    dry = execute_hygiene(runner, report, apply=False, bridge=bridge)
    assert dry.dry_run is True
    assert len(runner.calls) == calls_before
    statuses = {r.category: r.status for r in dry.results}
    assert statuses["staging_cleanup"] == "planned"
    assert statuses["nested_archive_cleanup"] == "skipped"
    assert statuses["plesk_dump_delete"] == "skipped"

    # 2. Apply without --approve-high-risk runs ONLY low-risk actions
    applied = execute_hygiene(runner, report, apply=True, bridge=bridge)
    assert applied.dry_run is False
    statuses_apply = {r.category: r.status for r in applied.results}
    assert statuses_apply["staging_cleanup"] == "completed"
    assert statuses_apply["old_release_cleanup"] == "completed"
    assert statuses_apply["journal_vacuum"] == "completed"
    assert statuses_apply["apt_clean"] == "completed"
    assert statuses_apply["nested_archive_cleanup"] == "skipped"
    assert statuses_apply["plesk_dump_delete"] == "skipped"

    # 3. High-risk sole backup requires BOTH --approve-high-risk AND --allow-sole-backup
    dump_id = next(a.action_id for a in report.actions if a.category == "plesk_dump_delete")
    denied = execute_hygiene(runner, report, apply=True, action_ids=[dump_id], approve_high_risk=True)
    assert denied.results[0].status == "skipped"

    allowed = execute_hygiene(
        runner,
        report,
        apply=True,
        action_ids=[dump_id],
        approve_high_risk=True,
        allow_sole_backup=True,
        bridge=bridge,
    )
    assert allowed.results[0].status == "completed"
    assert any("/usr/local/psa/admin/bin/pmm-ras" in c for c in runner.calls)


def test_path_and_dump_security_guards() -> None:
    protected = {
        "/var/www/vhosts/telemonit.pl/telemonit-app-v0230",
        "/var/www/vhosts/telemonit.pl/telemonit-app/storage",
    }
    with pytest.raises(AuthorizationError):
        _assert_safe_target_path("/var/www/vhosts/telemonit.pl/telemonit-app-v0230", protected)
    with pytest.raises(AuthorizationError):
        _assert_safe_target_path("/var/www/vhosts/telemonit.pl/telemonit-app", protected)
    with pytest.raises(AuthorizationError):
        _assert_safe_target_path("/etc/passwd", protected)
    with pytest.raises(AuthorizationError):
        _assert_safe_target_path("/var/www/vhosts/telemonit.pl/../etc/passwd", protected)
    with pytest.raises(AuthorizationError):
        _assert_safe_dump_spec("backup_info_123.xml; rm -rf /")
    _assert_safe_dump_spec("backup_info_2610171206.xml")


def test_ssh_runner_builder_enforces_strict_options() -> None:
    runner, host = make_ssh_runner_from_target("root@prototypowanie.pl", port=2222)
    assert host == "prototypowanie.pl"
    wrapped = runner.wrap(["/bin/df", "-B1", "/"])
    assert "BatchMode=yes" in wrapped
    assert "StrictHostKeyChecking=yes" in wrapped
    assert "2222" in wrapped


def test_urtlog_store_interop(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import types

    appended_events: list[dict[str, object]] = []
    appended_audits: list[dict[str, object]] = []
    opened_paths: list[Path] = []

    class _FakeStore:
        def __init__(self, path: Path) -> None:
            opened_paths.append(path)
            path.mkdir(parents=True, exist_ok=True)

        def append(self, record: dict[str, object]) -> None:
            appended_events.append(record)

        def record_audit(self, entry: dict[str, object]) -> None:
            appended_audits.append(entry)

    class _FakeOperationUri:
        @staticmethod
        def parse(uri: str) -> str:
            return uri

    fake_pkg = types.ModuleType("urtlog")
    fake_store_mod = types.ModuleType("urtlog.store")
    fake_store_mod.UrtLogStore = _FakeStore  # type: ignore[attr-defined]
    fake_dsl_mod = types.ModuleType("urtlog.dsl")
    fake_dsl_mod.DataRef = lambda **kw: kw  # type: ignore[attr-defined]
    fake_dsl_mod.OperationUri = _FakeOperationUri  # type: ignore[attr-defined]
    fake_dsl_mod.UrtEventRecord = lambda **kw: kw  # type: ignore[attr-defined]
    fake_dsl_mod.UrtTime = lambda **kw: kw  # type: ignore[attr-defined]
    fake_sec_mod = types.ModuleType("urtlog.security")
    fake_sec_mod.AccessAuditEntry = lambda **kw: kw  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "urtlog", fake_pkg)
    monkeypatch.setitem(sys.modules, "urtlog.store", fake_store_mod)
    monkeypatch.setitem(sys.modules, "urtlog.dsl", fake_dsl_mod)
    monkeypatch.setitem(sys.modules, "urtlog.security", fake_sec_mod)

    state_dir = tmp_path / "urtlog-state"
    bridge = UrtLogBridge(sqlite_path=state_dir, actor="ops@fixplesk")
    runner = _make_full_plesk_runner()
    analyze_storage(runner, domain="telemonit.pl", host_label="prototypowanie.pl", transport="ssh", bridge=bridge)
    assert opened_paths == [state_dir]
    assert len(bridge.records) == 1
    assert len(bridge.audit_records) == 1
    assert len(appended_events) == 1
    assert len(appended_audits) == 1
    assert appended_events[0]["actor"] == "ops@fixplesk"
    assert appended_audits[0]["decision"] == "ALLOW"
