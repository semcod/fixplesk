"""Regenerate a fresh SYNTHETIC, non-executed plan and its privacy/dry-run outputs."""
from __future__ import annotations

import json
import tomllib
from pathlib import Path

from fixplesk.config import Config
from fixplesk.diagnostics import diagnose
from fixplesk.explain import explain_plan, render_explanation
from fixplesk.models import Finding, Plan, ReadCheck, Snapshot, Step
from fixplesk.privacy import private_payload
from fixplesk.recovery import inventory_digest
from fixplesk.security import atomic_write

ROOT = Path(__file__).resolve().parents[1]

def main():
    destination = ROOT / 'examples/safe-run'
    destination.mkdir(parents=True, exist_ok=True)
    config_path = destination/'config.toml'
    atomic_write(config_path, '''# SYNTHETIC: only explain; no server is contacted by this script.
methods = ["wp_toolkit"]
[principal]
id = "lab-operator"
role = "admin"
tenant_id = "lab-admin"
[[targets]]
domain = "alpha.test"
tenant_id = "tenant-alpha"
subscription_id = "sub-alpha"
document_root = "/var/www/vhosts/alpha.test/httpdocs"
unix_user = "alice"
wp_backend = "wp_toolkit"
instance_id = 1
allow_mutations = true
probe_url = "https://alpha.test/"
[llm]
backend = "openrouter"
privacy_mode = "strict"
require_zdr = true
''')
    # This is our fixed synthetic fixture, never an operator-supplied config.
    # Production CLI still requires secure ownership/modes for every parent.
    config = Config.model_validate(tomllib.loads(config_path.read_text()))
    step = Step(call_tool='wp_cli.plugin_deactivate', args={'plugin':'bad-plugin'},
                rationale='SCENARIUSZ SYNTETYCZNY: kontrolowana wtyczka bad-plugin wywołuje HTTP 503. Izoluję tylko ją, zamiast wyłączać wszystkie wtyczki albo restartować współdzielony serwer. To hipoteza wymagająca osobnej walidacji na realnej instalacji.',
                preconditions=[ReadCheck(call_tool='wp_cli.plugin_info', args={'plugin':'bad-plugin'}, json_contains={'name':'bad-plugin','version':'1.0.0','status':'active'})],
                postconditions=[ReadCheck(call_tool='checks.http_status', args={'expected':200})])
    finding = Finding(rule_id='synthetic_controlled_plugin_outage', title='Kontrolowana awaria fixture',
                      severity='error', description='Wyłącznie scenariusz laboratoryjny; nie diagnoza prawdziwej domeny.',
                      event_ids=['SYNTHETIC_HTTP_503'], steps=[step])
    plan = Plan(domain='alpha.test', tenant_id='tenant-alpha', subscription_id='sub-alpha', origin='manual',
                inventory_digest=inventory_digest(config, config.targets[0]), failure_policy='rollback_verified',
                steps=[step], findings=[finding], warnings=['SYNTHETIC. This file was not executed. Regenerate after expiry.'])
    atomic_write(destination/'plan.json', plan.model_dump_json(indent=2))
    explanation = explain_plan(config, plan)
    assert explanation['static_valid'] and not explanation['server_checks_performed']
    atomic_write(destination/'dry-run.md', render_explanation(explanation,'markdown'))
    atomic_write(destination/'dry-run.json', json.dumps(explanation,ensure_ascii=False,indent=2))
    snapshot = Snapshot(domain='alpha.test',tenant_id='tenant-alpha',subscription_id='sub-alpha',
                        plesk={'php_version':'8.3.9','php_handler':'fpm','document_root':'/var/www/vhosts/alpha.test/httpdocs'},
                        wordpress={'core_version':'6.6.1','debug_mode':True,'plugins':[{'name':'bad-plugin','version':'1.0.0','status':'active'}],
                            'users':[{'user_login':'alice-private','email':'alice@alpha.test','display_name':'Synthetic Person','password':'LAB_ONLY_PERSON_PASSWORD'}]},
                        logs={'apache':['PHP Fatal error in /var/www/vhosts/alpha.test/httpdocs/wp-content/plugins/bad-plugin/main.php; client 192.0.2.15 alice@alpha.test']})
    atomic_write(destination/'snapshot-synthetic.json', snapshot.model_dump_json(indent=2))
    report = diagnose(snapshot)
    payload,boundary = private_payload(report.snapshot,report.findings,[],config.llm)
    preview={'payload':payload,'privacy':boundary.report(config.llm.privacy_mode),'sent':False}
    assert 'alpha.test' not in json.dumps(preview) and 'alice' not in json.dumps(preview)
    atomic_write(destination/'llm-preview.json',json.dumps(preview,ensure_ascii=False,indent=2))
    print(json.dumps({'example_dir':str(destination),'plan_digest':plan.digest,'executed':False,'sent_to_llm':False}))

if __name__=='__main__':
    main()
