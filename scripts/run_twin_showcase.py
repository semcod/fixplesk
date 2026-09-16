"""Execute four isolated synthetic recovery scenarios and save real reports.

No Docker, Plesk, WP binary, SSH or external LLM connection is used.
"""
from __future__ import annotations

import hashlib
import json
import tempfile
import threading
from pathlib import Path

from fixplesk.config import Config, Principal, SSHConfig, Target
from fixplesk.executor import Executor
from fixplesk.models import Plan, ReadCheck, Step, utcnow
from fixplesk.recovery import inventory_digest
from fixplesk.tools import BoundArgs, ToolSpec, default_registry
from lab.client import TwinRunner, request
from lab.twin_server import make_server


def main():
    root = Path(__file__).resolve().parents[1]
    server, _ = make_server()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f'http://127.0.0.1:{server.server_port}'
    outcomes = []
    try:
        with tempfile.TemporaryDirectory(prefix='fixplesk-showcase-') as tmp:
            folder = Path(tmp)
            for index,(fault,expected) in enumerate(((None,'succeeded'),('http_failure','compensated'),
                                                    ('disconnect_after_write','needs_recovery'),('version_drift','rollback_failed'))):
                request(url,'/reset',{'fault':fault})
                before = request(url,'/state')
                config = Config(principal=Principal(id='lab-operator',role='admin',tenant_id='ops'),
                    ssh=SSHConfig(host='synthetic.invalid',user='alice'), state_dir=folder/f'state-{index}',
                    targets=[Target(domain='alpha.test',tenant_id='tenant-alpha',subscription_id='sub-alpha',
                            document_root=Path('/var/www/vhosts/alpha.test/httpdocs'),unix_user='alice',allow_mutations=True)])
                registry = default_registry()
                registry.register(ToolSpec('lab.http_healthy','Synthetic HTTP health probe',BoundArgs,
                    lambda c,t,a:['/usr/local/bin/lab-http','lab-http',t.domain]))
                artifact = folder/f'backup-{index}.json'
                artifact.write_text(json.dumps(before));artifact.chmod(0o600)
                manifest = folder/f'manifest-{index}.json'
                manifest.write_text(json.dumps({'schema_version':1,'domain':'alpha.test','tenant_id':'tenant-alpha',
                    'created_at':utcnow().isoformat(),'restore_tested_at':utcnow().isoformat(),'artifact':str(artifact),
                    'sha256':hashlib.sha256(artifact.read_bytes()).hexdigest(),'size_bytes':artifact.stat().st_size,
                    'coverage':['lab-state'],'restore_instructions':'SYNTHETIC FIXTURE ONLY. Restore model from this JSON; no production restore is implied.'}))
                manifest.chmod(0o600)
                plan = Plan(domain='alpha.test',tenant_id='tenant-alpha',subscription_id='sub-alpha',origin='manual',
                    inventory_digest=inventory_digest(config,config.targets[0]),failure_policy='rollback_verified',
                    steps=[Step(call_tool='wp_cli.plugin_deactivate',args={'plugin':'bad-plugin'},
                    rationale='SYNTHETIC: isolate the fixture plugin and check its HTTP health.',
                    postconditions=[ReadCheck(call_tool='lab.http_healthy')])])
                report = Executor(config,registry,TwinRunner(url)).run(plan,execute=True,approve=plan.digest,backup_ref=str(manifest))
                after = request(url,'/state')
                assert report.status == expected,(fault,report.status,report.stop_reason)
                assert before['sites']['beta.test']==after['sites']['beta.test']
                outcomes.append({'fault':fault,'expected':expected,'assertion_passed':True,
                    'before_plugin':before['sites']['alpha.test']['plugins']['bad-plugin'],
                    'after_plugin':after['sites']['alpha.test']['plugins']['bad-plugin'],
                    'other_tenant_unchanged':True,'mutation_count':len(after['mutations']),
                    'execution_report':report.model_dump(mode='json')})
    finally:
        server.shutdown();server.server_close();thread.join(timeout=5)
    output = root/'docs/validation/twin-execution-examples.json'
    output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text(json.dumps({'executed_at':utcnow().isoformat(),'environment':'local_synthetic_HTTP_not_Docker',
        'real_Plesk_or_WordPress':False,'LLM_called':False,'scenarios':outcomes},ensure_ascii=False,indent=2)+'\n')
    print(json.dumps({'assertions_passed':len(outcomes),'statuses':[x['expected'] for x in outcomes],'output':str(output)}))

if __name__=='__main__':
    main()
