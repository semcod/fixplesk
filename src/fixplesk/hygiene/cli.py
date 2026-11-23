"""CLI subcommands for `fixplesk hygiene` (local Plesk or SSH + URTLog)."""
from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any, Callable

from ..config import load_config
from ..errors import ConfigurationError
from ..transport import LocalRunner, Runner, make_runner
from .analyzer import HygieneReport, _human, analyze_storage, make_ssh_runner_from_target
from .executor import HygieneExecutionReport, execute_hygiene
from .urtlog_bridge import UrtLogBridge


def register(commands: Any) -> None:
    root = commands.add_parser(
        "hygiene",
        help="Analiza i bezpieczne sprzątanie dysku/wydań na Plesku (lokalnie lub przez SSH) z logowaniem URTLog",
    )
    sub = root.add_subparsers(dest="hygiene_action", required=True)

    def add_common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--ssh", help="Cel SSH w formacie user@host (np. root@prototypowanie.pl)")
        p.add_argument("--ssh-port", type=int, default=22)
        p.add_argument("--ssh-key", type=Path)
        p.add_argument("--domain", help="Domena aplikacji w /var/www/vhosts/<domena> do analizy wydań i kopii SQLite")
        p.add_argument("--vhosts-root", default="/var/www/vhosts")
        p.add_argument("--keep-releases", type=int, default=1)
        p.add_argument("--keep-backups", type=int, default=3)
        p.add_argument("--min-archive-mb", type=int, default=200)
        p.add_argument("--journal-max-mb", type=int, default=150)
        p.add_argument("--urtlog-out", type=Path, help="Plik NDJSON dla rekordów uritime.urtlog.record/v2")
        p.add_argument("--urtlog-db", type=Path, help="Baza SQLite UrtLogStore (wymaga pakietu urtlog)")
        p.add_argument("--format", choices=["json", "markdown"], default="json")
        p.add_argument("--output", type=Path)

    p_analyze = sub.add_parser("analyze", help="Analiza odczytowa dysku, wydań, dużych archiwów i kopii Pleska")
    add_common(p_analyze)

    p_plan = sub.add_parser("plan", help="Podgląd planu sprzątania (zawsze dry-run)")
    add_common(p_plan)
    p_plan.add_argument("--report", type=Path, help="Zapisany wcześniej raport JSON z hygiene analyze")
    p_plan.add_argument("--action-id", action="append", dest="action_ids")

    p_apply = sub.add_parser("apply", help="Wykonaj bezpieczne sprzątanie (domyślnie dry-run; mutacja wymaga --apply)")
    add_common(p_apply)
    p_apply.add_argument("--report", type=Path, help="Zapisany wcześniej raport JSON z hygiene analyze")
    p_apply.add_argument("--apply", action="store_true", help="Faktycznie wykonaj wybrane bezpieczne akcje")
    p_apply.add_argument("--action-id", action="append", dest="action_ids")
    p_apply.add_argument("--approve-high-risk", action="store_true", help="Zatwierdź jawnie wskazane akcje wysokiego ryzyka")
    p_apply.add_argument("--allow-sole-backup", action="store_true", help="Pozwól usunąć jedyną lokalną kopię Pleska")
    p_apply.add_argument("--health-url", help="Adres HTTPS sprawdzany po wykonaniu porządków (np. https://telemonit.pl/health)")


def _resolve_runner(args: argparse.Namespace) -> tuple[Runner, str, str]:
    if getattr(args, "ssh", None):
        runner, host = make_ssh_runner_from_target(
            args.ssh,
            port=args.ssh_port,
            identity_file=args.ssh_key,
        )
        return runner, host, "ssh"
    if getattr(args, "config", None):
        cfg = load_config(args.config)
        runner = make_runner(cfg)
        if cfg.ssh is not None:
            return runner, cfg.ssh.host, "ssh"
        return runner, "local", "local"
    return LocalRunner(), "local", "local"


def _render_markdown_report(report: HygieneReport) -> str:
    lines = [
        f"# Raport higieny dysku — {report.host} ({report.transport})",
        f"- Dysk `{report.disk.mount}`: **{report.disk.used_percent}%** zajęte, wolne **{_human(report.disk.avail_bytes)}**",
        f"- Do bezpiecznego zwolnienia: **{_human(report.safe_reclaimable_bytes)}** (łącznie z wysokim ryzykiem: **{_human(report.total_reclaimable_bytes)}**)",
        "",
        "## Rozpoznania",
    ]
    if not report.findings:
        lines.append("- Brak istotnych problemów dyskowych.")
    for f in report.findings:
        lines.append(f"- **[{f.severity.upper()}] {f.title}** — {f.detail}")
    lines.append("")
    lines.append("## Proponowane akcje")
    if not report.actions:
        lines.append("- Brak akcji do wykonania.")
    for a in report.actions:
        flag = "auto-safe" if a.safe_auto else f"risk={a.risk}, wymaga zatwierdzenia"
        lines.append(f"- `{a.action_id}` ({flag}, ~{_human(a.reclaim_bytes)}): {a.description}")
    return "\n".join(lines) + "\n"


def _render_markdown_exec(rep: HygieneExecutionReport) -> str:
    mode = "DRY-RUN" if rep.dry_run else "APPLY"
    lines = [
        f"# Wykonanie higieny ({mode}) — {rep.host}",
        f"- Dysk przed: **{rep.disk_before.used_percent}%** (wolne {_human(rep.disk_before.avail_bytes)})",
        f"- Dysk po: **{rep.disk_after.used_percent}%** (wolne {_human(rep.disk_after.avail_bytes)}), zwolniono **{_human(rep.reclaimed_bytes)}**",
    ]
    if rep.health_url:
        lines.append(f"- Health check `{rep.health_url}`: HTTP **{rep.health_status_code}**")
    if rep.urtlog_run_id:
        lines.append(f"- URTLog `run_id`: `{rep.urtlog_run_id}`")
    lines.append("")
    for r in rep.results:
        lines.append(f"- `{r.action_id}` [{r.status}]: {r.detail}")
    return "\n".join(lines) + "\n"


def run(args: argparse.Namespace, emit: Callable[[Any, Path | None], None]) -> int:
    runner, host, transport = _resolve_runner(args)
    bridge = (
        UrtLogBridge(ndjson_path=args.urtlog_out, sqlite_path=args.urtlog_db)
        if (args.urtlog_out or args.urtlog_db)
        else None
    )

    if args.hygiene_action == "analyze":
        report = analyze_storage(
            runner,
            domain=args.domain,
            vhosts_root=args.vhosts_root,
            keep_releases=args.keep_releases,
            keep_backups=args.keep_backups,
            min_archive_mb=args.min_archive_mb,
            journal_max_mb=args.journal_max_mb,
            host_label=host,
            transport=transport,  # type: ignore[arg-type]
            bridge=bridge,
        )
        out: Any = _render_markdown_report(report) if args.format == "markdown" else report.model_dump(mode="json")
        emit(out, args.output)
        return 0

    if getattr(args, "report", None):
        if args.report.stat().st_size > 12_000_000:
            raise ConfigurationError("Plik raportu przekracza limit 12 MB")
        report = HygieneReport.model_validate_json(args.report.read_bytes())
    else:
        report = analyze_storage(
            runner,
            domain=args.domain,
            vhosts_root=args.vhosts_root,
            keep_releases=args.keep_releases,
            keep_backups=args.keep_backups,
            min_archive_mb=args.min_archive_mb,
            journal_max_mb=args.journal_max_mb,
            host_label=host,
            transport=transport,  # type: ignore[arg-type]
            bridge=bridge,
        )

    do_apply = args.hygiene_action == "apply" and bool(getattr(args, "apply", False))
    exec_report = execute_hygiene(
        runner,
        report,
        apply=do_apply,
        action_ids=getattr(args, "action_ids", None),
        approve_high_risk=bool(getattr(args, "approve_high_risk", False)),
        allow_sole_backup=bool(getattr(args, "allow_sole_backup", False)),
        health_url=getattr(args, "health_url", None),
        bridge=bridge,
    )
    out = _render_markdown_exec(exec_report) if args.format == "markdown" else exec_report.model_dump(mode="json")
    emit(out, args.output)
    return 0 if all(r.status != "failed" for r in exec_report.results) else 1
