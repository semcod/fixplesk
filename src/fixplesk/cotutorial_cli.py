"""CLI subcommand integrating Cotutorial runbook generation into fixplesk."""
from __future__ import annotations

import argparse
import shutil
import subprocess
from pathlib import Path
from typing import Any, Callable

from .cotutorial_bridge import (
    build_cotutorial_bundle,
    build_cotutorial_from_rescue_report,
    probe_server_reachability,
    run_cotutorial_doctor,
    write_cotutorial_bundle,
)
from .errors import ConfigurationError
from .models import Plan
from .recipes import builtin_recipes
from .rescue.models import RescueReport


def register(commands: argparse._SubParsersAction) -> None:
    p = commands.add_parser(
        "cotutorial",
        help="Generuje wykonywalne runbooki Cotutorial + kontrakty dla naprawy serwerów Plesk (bez surowego SSH LLM)",
    )
    sub = p.add_subparsers(dest="cotutorial_action", required=True)

    recipes_cmd = sub.add_parser("recipes", help="Lista przypiętych deterministycznych receptur SHA-256")
    recipes_cmd.add_argument("--output", type=Path)

    probe_cmd = sub.add_parser("probe", help="Zewnętrzny odczyt DNS/TCP/HTTPS serwera docelowego (bez SSH)")
    probe_cmd.add_argument("--host", required=True)
    probe_cmd.add_argument("--domain", action="append", default=[])
    probe_cmd.add_argument("--ssh-port", type=int, default=22)
    probe_cmd.add_argument("--timeout", type=float, default=3.0)
    probe_cmd.add_argument("--no-http", action="store_true")
    probe_cmd.add_argument("--output", type=Path)

    doctor_cmd = sub.add_parser("doctor", help="Preflight gotowości zewnętrznej (porty SSH/Plesk) i Lockerless SSH")
    doctor_cmd.add_argument("--host", required=True)
    doctor_cmd.add_argument("--ssh-entry", default="ssh-plesk", help="Nazwa wpisu w Lockerless SSH")
    doctor_cmd.add_argument("--domain", action="append", default=[])
    doctor_cmd.add_argument("--ssh-port", type=int, default=22)
    doctor_cmd.add_argument("--timeout", type=float, default=3.0)
    doctor_cmd.add_argument("--no-http", action="store_true")
    doctor_cmd.add_argument("--output", type=Path)

    gen_cmd = sub.add_parser("generate", help="Zbuduj paczkę Cotutorial (tutorial.json + helper + contract-mandate)")
    gen_cmd.add_argument("--host", help="Docelowy host/IP lub domena (opcjonalne przy --plan)")
    gen_cmd.add_argument("--ssh-entry", default="ssh-plesk", help="Nazwa wpisu w Lockerless SSH")
    gen_cmd.add_argument("--domain", action="append", default=[], help="Domena vhost do audytu/naprawy (można powtarzać)")
    gen_cmd.add_argument(
        "--recipe",
        default="auto",
        help="ID receptury z `fixplesk cotutorial recipes` lub `auto`",
    )
    gen_cmd.add_argument("--plan", type=Path, help="Istniejący plik Plan JSON wygenerowany przez fixplesk")
    gen_cmd.add_argument("--from-rescue", type=Path, help="Plik RescueReport JSON z `fixplesk rescue triage --format json`")
    gen_cmd.add_argument("--probe-live", action="store_true", help="Wykonaj zewnętrzny odczyt DNS/TCP/HTTPS przed kompilacją")
    gen_cmd.add_argument("--ssh-port", type=int, default=22)
    gen_cmd.add_argument("--timeout", type=float, default=3.0)
    gen_cmd.add_argument("--min-ulimit", type=int, default=16384)
    gen_cmd.add_argument("--console-url", default="https://my.ionos.com/")
    gen_cmd.add_argument("--out-dir", type=Path, help="Katalog zapisu tutorial.json, contract-mandate.json i recovery-helper.sh")
    gen_cmd.add_argument("--run", action="store_true", help="Uruchom wygenerowany runbook przez `cotutorial run` (bez --yes)")
    gen_cmd.add_argument("--output", type=Path)


def _read_plan(path: Path) -> Plan:
    if path.stat().st_size > 12_000_000:
        raise ConfigurationError("Plik Plan JSON przekracza limit 12 MB")
    return Plan.model_validate_json(path.read_bytes())


def _read_rescue_report(path: Path) -> RescueReport:
    if path.stat().st_size > 12_000_000:
        raise ConfigurationError("Plik RescueReport JSON przekracza limit 12 MB")
    return RescueReport.model_validate_json(path.read_bytes())


def run(args: argparse.Namespace, emit: Callable[[Any, Path | None], None]) -> int:
    action = args.cotutorial_action
    if action == "recipes":
        payload = [
            {
                "recipe_id": r.recipe_id,
                "version": r.version,
                "title": r.title,
                "impact_class": r.impact_class,
                "requires_llm": r.requires_llm,
                "sha256_pin": r.sha256_pin,
                "steps": [s.step_id for s in r.steps],
            }
            for r in builtin_recipes().list_recipes()
        ]
        emit(payload, args.output)
        return 0

    if action == "probe":
        report = probe_server_reachability(
            args.host,
            args.domain,
            ports=(args.ssh_port, 80, 443, 8443) if args.ssh_port not in (80, 443, 8443) else (22, 80, 443, 8443),
            ssh_port=args.ssh_port,
            timeout=args.timeout,
            check_http=not args.no_http,
        )
        emit(report.model_dump(mode="json"), args.output)
        return 0 if report.diagnosis == "reachable_healthy" else 3

    if action == "doctor":
        report = run_cotutorial_doctor(
            args.host,
            ssh_entry=args.ssh_entry,
            domains=args.domain,
            ssh_port=args.ssh_port,
            timeout=args.timeout,
            check_http=not args.no_http,
        )
        emit(report.model_dump(mode="json"), args.output)
        return 0 if report.ready_for_remote_cotutorial else 3

    if action == "generate":
        if args.run and args.out_dir is None:
            raise ConfigurationError("--run wymaga podania --out-dir", error_code="FIXPLESK-COTUTORIAL-CLI-001")
        if args.plan is not None and args.from_rescue is not None:
            raise ConfigurationError("Opcje --plan i --from-rescue wykluczają się wzajemnie", error_code="FIXPLESK-COTUTORIAL-CLI-004")

        plan_obj = _read_plan(args.plan) if args.plan else None
        rescue_obj = _read_rescue_report(args.from_rescue) if args.from_rescue else None
        host = args.host or (plan_obj.domain if plan_obj is not None else None)
        if not host:
            raise ConfigurationError("Podaj --host albo --plan", error_code="FIXPLESK-COTUTORIAL-CLI-002")

        ports = (args.ssh_port, 80, 443, 8443) if args.ssh_port not in (80, 443, 8443) else (22, 80, 443, 8443)
        probe_report = (
            probe_server_reachability(
                host,
                args.domain,
                ports=ports,
                ssh_port=args.ssh_port,
                timeout=args.timeout,
                check_http=True,
            )
            if args.probe_live and plan_obj is None
            else None
        )
        helper_path = (args.out_dir.expanduser().resolve() / "recovery-helper.sh") if args.out_dir else None

        if rescue_obj is not None:
            bundle = build_cotutorial_from_rescue_report(
                rescue_obj,
                host=host,
                ssh_entry=args.ssh_entry,
                domains=args.domain,
                probe_report=probe_report,
                helper_path=helper_path,
                min_ulimit=args.min_ulimit,
                ssh_port=args.ssh_port,
                console_url=args.console_url,
            )
        else:
            bundle = build_cotutorial_bundle(
                host=host,
                ssh_entry=args.ssh_entry,
                domains=args.domain,
                recipe_id=args.recipe,
                probe_report=probe_report,
                plan=plan_obj,
                plan_path=args.plan,
                helper_path=helper_path,
                min_ulimit=args.min_ulimit,
                ssh_port=args.ssh_port,
                console_url=args.console_url,
            )

        if args.out_dir is not None:
            manifest = write_cotutorial_bundle(bundle, args.out_dir)
            emit(manifest, args.output)
            if args.run:
                exe = shutil.which("cotutorial")
                if not exe:
                    raise ConfigurationError("Brak binarki `cotutorial` w PATH", error_code="FIXPLESK-COTUTORIAL-CLI-003")
                proc = subprocess.run(
                    [exe, "run", manifest["tutorial_path"], "--executor", "shell", "--allow-shell-probes"],
                    shell=False,
                    check=False,
                )
                return int(proc.returncode)
        else:
            emit(bundle, args.output)
        return 0

    raise ConfigurationError(f"Nieznana akcja cotutorial: {action}")
