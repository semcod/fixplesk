"""Explicit guard commands: no background downloads or implicit model execution."""
from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
import zipfile
from pathlib import Path

from fixplesk.config import load_config

from .common import digest, read_bytes, read_json, write_json
from .feeds import SOURCES, FeedCache, enrich_priorities, match_wordpress
from .filesystem import ScanLimits, compare, scan
from .observe import ObservationPolicy, observe
from .permissions import PermissionPlan, checked_target, dry_run, execute, make_plan, reconcile
from .runtime import ScriptSpec, Session


def register(commands) -> None:
    root = commands.add_parser('guard', help='Wersja 0.5: pliki, bazy dowodów, wycieki, jawne skrypty i kontrola zmian')
    groups = root.add_subparsers(dest='guard_group', required=True)
    feeds = groups.add_parser('feeds').add_subparsers(dest='guard_action', required=True)
    for action in ('list', 'sync', 'import', 'status'):
        p = feeds.add_parser(action)
        p.add_argument('--output', type=Path)
        if action == 'list':
            continue
        p.add_argument('--source', required=True, choices=sorted(SOURCES))
        p.add_argument('--cache', type=Path, default=Path.home() / '.cache/fixplesk/feeds')
        p.add_argument('--version')
        p.add_argument('--locale')
        if action == 'sync':
            p.add_argument('--allow-network', action='store_true')
        if action == 'import':
            p.add_argument('--input', required=True, type=Path)
            p.add_argument('--obtained-at', required=True, help='Rzeczywista data pozyskania, ISO8601 ze strefą')
    p = groups.add_parser('wp-match', help='Dopasuj zapisane komponenty do Wordfence; niczego nie aktualizuje')
    p.add_argument('--inventory', type=Path, required=True)
    p.add_argument('--cache', type=Path, default=Path.home() / '.cache/fixplesk/feeds')
    p.add_argument('--output', type=Path)
    f = groups.add_parser('files').add_subparsers(dest='guard_action', required=True)
    p = f.add_parser('scan')
    s = p.add_mutually_exclusive_group(required=True)
    s.add_argument('--domain')
    s.add_argument('--all', action='store_true', help='Tylko jawne widoczne cele inventory; nie całe /var/www')
    p.add_argument('--limits', type=Path)
    p.add_argument('--indicators', type=Path)
    p.add_argument('--checksum-version')
    p.add_argument('--checksum-locale')
    p.add_argument('--cache', type=Path, default=Path.home() / '.cache/fixplesk/feeds')
    p.add_argument('--output', type=Path)
    p = f.add_parser('compare')
    p.add_argument('--before', type=Path, required=True)
    p.add_argument('--after', type=Path, required=True)
    p.add_argument('--output', type=Path)
    breach = groups.add_parser('breach').add_subparsers(dest='guard_action', required=True)
    p = breach.add_parser('email', help='HIBP k-anon: ukryty prompt e-mail, bez jawnego adresu w argv')
    p.add_argument('--account-ref', required=True)
    p.add_argument('--response', type=Path, help='Opcjonalny lokalny JSON odpowiedzi range do kontroli offline')
    p.add_argument('--consent', action='store_true')
    p.add_argument('--allow-network', action='store_true')
    p.add_argument('--output', type=Path)
    p = breach.add_parser('password', help='Ukryty prompt; nigdy argument, log ani dane LLM')
    modes = p.add_mutually_exclusive_group(required=True)
    modes.add_argument('--online', action='store_true')
    modes.add_argument('--offline-hashes', type=Path)
    p.add_argument('--corpus-date')
    p.add_argument('--assert-current', action='store_true', help='Deklaracja użytkownika, nie uwierzytelnienie hasła')
    p.add_argument('--consent', action='store_true')
    p.add_argument('--allow-network', action='store_true')
    p.add_argument('--output', type=Path)
    p = groups.add_parser('wp-data', help='Odczytowy audyt jawnego eksportu wybranych pól WP')
    p.add_argument('--input', type=Path, required=True)
    p.add_argument('--output', type=Path)
    session = groups.add_parser('session').add_subparsers(dest='guard_action', required=True)
    for action in ('create', 'list', 'stage', 'run', 'capture', 'export'):
        p = session.add_parser(action)
        p.add_argument('--domain', required=True)
        p.add_argument('--output', type=Path, required=action == 'export')
        if action != 'create':
            p.add_argument('--session', type=Path, required=True)
        if action == 'stage':
            p.add_argument('--spec', type=Path, required=True)
        if action == 'run':
            p.add_argument('--script', required=True)
            p.add_argument('--approve', required=True)
            p.add_argument('--execute', action='store_true')
        if action == 'capture':
            p.add_argument('--policy', type=Path, required=True)
            p.add_argument('--allow-network', action='store_true')
    perms = groups.add_parser('permissions').add_subparsers(dest='guard_action', required=True)
    p = perms.add_parser('plan')
    p.add_argument('--domain', required=True)
    p.add_argument('--path', required=True, help='Ścieżka względna w document_root')
    p.add_argument('--mode', required=True, help='Węższe prawa, np. 0640')
    p.add_argument('--policy', type=Path, required=True)
    p.add_argument('--why', required=True)
    p.add_argument('--allow-restore-previous-mode', action='store_true')
    p.add_argument('--output', type=Path, required=True)
    p = perms.add_parser('run')
    p.add_argument('--plan', required=True, type=Path)
    p.add_argument('--approve', default='')
    p.add_argument('--execute', action='store_true')
    p.add_argument('--allow-network', action='store_true')
    p.add_argument('--output', type=Path)
    p = perms.add_parser('reconcile')
    p.add_argument('--digest', required=True)
    p.add_argument('--acknowledge', action='store_true')
    p.add_argument('--allow-network', action='store_true')
    p.add_argument('--output', type=Path)
    p = groups.add_parser('schema')
    p.add_argument('--kind', choices=['script', 'policy', 'permission-plan', 'wp-data', 'hash-indicator', 'scan-limits'], required=True)
    p.add_argument('--output', type=Path)


def _hidden(prompt: str) -> str:
    if not sys.stdin.isatty():
        raise ValueError('Wymagany lokalny TTY. Nie podawaj hasła/adresu w argv, potoku ani pliku')
    return getpass.getpass(prompt)


def _safe_output(path: Path | None, targets: list) -> None:
    if path is None:
        return
    # Reports/scripts contain local identities; do not publish them inside a web root.
    candidate = path.absolute()
    for target in targets:
        if target.document_root:
            try:
                candidate.relative_to(target.document_root.absolute())
            except ValueError:
                continue
            raise ValueError('Raport/plan/archiwum nie może być zapisywany pod document_root')


def run(args: argparse.Namespace, emit) -> int:
    def emit(value, output=None):
        if output is not None:
            write_json(output, value)
        else:
            print(json.dumps(value, ensure_ascii=True, indent=2, allow_nan=False))
    group, action = args.guard_group, getattr(args, 'guard_action', None)
    out = getattr(args, 'output', None)
    if group == 'schema':
        from .indicators import HashIndicator
        from .wpdata import WPDataExport
        models = {'script': ScriptSpec, 'policy': ObservationPolicy, 'permission-plan': PermissionPlan,
                  'wp-data': WPDataExport, 'hash-indicator': HashIndicator, 'scan-limits': ScanLimits}
        emit(models[args.kind].model_json_schema(), out)
    elif group == 'feeds':
        if action == 'list':
            emit(SOURCES, out)
        else:
            cache = FeedCache(args.cache)
            params = {'version': args.version, 'locale': args.locale}
            if action == 'sync':
                value = cache.sync(args.source, allow_network=args.allow_network, **params)
            elif action == 'import':
                value = cache.save(args.source, read_bytes(args.input, SOURCES[args.source]['max_bytes']),
                                   obtained_at=args.obtained_at, **params)
            else:
                _, value = cache.load(args.source, **params)
            emit(value, out)
    elif group == 'wp-match':
        records, metadata = FeedCache(args.cache).load('wordfence')
        report = match_wordpress(read_json(args.inventory), records, metadata)
        emit(enrich_priorities(report, FeedCache(args.cache)), out)
    elif group == 'wp-data':
        from .wpdata import WPDataExport, inspect_wp_data
        emit(inspect_wp_data(WPDataExport.model_validate(read_json(args.input))), out)
    elif group == 'breach':
        from .breaches import (
            check_email_online,
            check_password_file,
            check_password_online,
            email_range_result,
        )
        if not args.consent:
            raise ValueError('Wymagana zgoda właściciela lub uprawnionego administratora (--consent)')
        if action == 'email':
            value = _hidden('Adres własnego/powierzonego konta (ukryty): ')
            try:
                if args.response:
                    result = email_range_result(value, read_json(args.response), account_ref=args.account_ref)
                    result['source'] = 'unattested_local_range_response'
                else:
                    result = check_email_online(value, os.environ.get('HIBP_API_KEY', ''), account_ref=args.account_ref,
                                                consent=True, allow_network=args.allow_network)
            finally:
                del value
        else:
            value = _hidden('Hasło do sprawdzenia (nie jest zapisywane): ')
            try:
                if args.online:
                    result = check_password_online(value, consent=True, allow_network=args.allow_network)
                else:
                    if not args.corpus_date:
                        raise ValueError('Korpus offline wymaga --corpus-date')
                    result = check_password_file(value, args.offline_hashes, corpus_date=args.corpus_date)
                result['current_password_declared_by_user'] = args.assert_current
            finally:
                del value  # CPython cannot guarantee secure zeroisation of immutable str.
        emit(result, out)
    elif group == 'files' and action == 'compare':
        emit(compare(read_json(args.before, 96_000_000), read_json(args.after, 96_000_000)), out)
    elif group == 'permissions' and action == 'run' and not args.execute:
        emit(dry_run(PermissionPlan.model_validate(read_json(args.plan))), out)
    else:
        config = load_config(args.config)
        _safe_output(out, config.visible_targets())
        if group == 'files':
            targets = config.visible_targets() if args.all else [config.target(args.domain)]
            if args.all and args.checksum_version:
                raise ValueError('Nie przypisuj jednej wersji sum wszystkim domenom; wybierz pojedynczy cel')
            limits = ScanLimits.model_validate(read_json(args.limits)) if args.limits else ScanLimits()
            checksums, context = None, None
            if args.checksum_version:
                checksums, meta = FeedCache(args.cache).load('wp-checksums', version=args.checksum_version, locale=args.checksum_locale)
                context = {'version': args.checksum_version, 'locale': args.checksum_locale,
                           'source_sha256': meta['sha256'], 'inventory_version_verified': False,
                           'feed_fresh': meta['fresh_for_policy'], 'notice': 'Wersję wybrał operator; porównaj z lokalnym inventory WP.'}
            reports = []
            indicators = None
            if args.indicators:
                from .indicators import load_indicators
                indicators = load_indicators(args.indicators)
            for target in targets:
                checked_target(config, target.domain)
                report = scan(target.document_root, domain=target.domain, tenant=target.tenant_id,
                              limits=limits, checksums=checksums, checksum_context=context)
                if indicators:
                    from .indicators import apply_indicators
                    report = apply_indicators(report, indicators)
                reports.append(report)
            emit({'kind': 'scoped_multi_site_audit', 'reports': reports,
                  'notice': 'Wyłącznie widoczne skonfigurowane document_root; nie odkryto wszystkich domen serwera.'} if args.all else reports[0], out)
        elif group == 'session':
            target = checked_target(config, args.domain)
            session = Session.create(config, target) if action == 'create' else Session(args.session, config, target)
            if action == 'create':
                emit({'session': str(session.path), 'manifest': session.manifest}, out)
            elif action == 'list':
                emit(read_json(session.path / 'session.json'), out)
            elif action == 'stage':
                emit(session.stage(ScriptSpec.model_validate(read_json(args.spec))), out)
            elif action == 'run':
                emit(session.run(args.script, approved_digest=args.approve, execute=args.execute), out)
            elif action == 'capture':
                policy = ObservationPolicy.model_validate(read_json(args.policy))
                value = observe(config, target, policy, allow_network=args.allow_network)
                name = digest(value) + '.json'
                write_json(session.path / 'observations' / name, value)
                write_json(session.archive / 'observations' / name, value)
                session.event('observation', {'file': name, 'checks_passed': value['checks_passed']})
                emit(value, out)
            elif action == 'export':
                # Create exclusively and read no symlinks. Export contains local sensitive metadata.
                if out.absolute().is_relative_to(session.path):
                    raise ValueError('Archiwum musi być poza katalogiem sesji')
                from .common import open_dir
                export_parent = open_dir(out.absolute().parent)
                try:
                    output_fd = os.open(out.name, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=export_parent)
                finally:
                    os.close(export_parent)
                with os.fdopen(output_fd, 'wb') as stream, zipfile.ZipFile(stream, 'w', zipfile.ZIP_DEFLATED) as archive:
                    for path in sorted(session.path.rglob('*')):
                        if path.is_symlink():
                            raise ValueError('Dowiązanie w sesji; odmowa eksportu')
                        if path.is_file() and path.name != '.lock':
                            archive.writestr(str(path.relative_to(session.path)), read_bytes(path, 96_000_000))
                session.event('session_exported', {'export_created': True})
                emit({'export': str(out), 'private_local_metadata': True}, None)
        elif group == 'permissions':
            if action == 'plan':
                value = make_plan(config, args.domain, args.path, args.mode,
                                  ObservationPolicy.model_validate(read_json(args.policy)), args.why,
                                  allow_restore_previous_mode=args.allow_restore_previous_mode)
                emit(value.model_dump(mode='json'), out)
            elif action == 'run':
                value = execute(config, PermissionPlan.model_validate(read_json(args.plan)), approved_digest=args.approve,
                                execute_changes=True, allow_network=args.allow_network)
                emit(value, out)
                if value['status'] not in ('succeeded_within_observed_scope', 'rolled_back'):
                    return 4
            elif action == 'reconcile':
                emit(reconcile(config, args.digest, acknowledge=args.acknowledge, allow_network=args.allow_network), out)
        else:
            raise ValueError('Nieznana komenda guard')
    return 0
