#!/usr/bin/env python3
"""Generate a local, synthetic assurance demo. Never contacts a server or provider."""
from __future__ import annotations
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from fixplesk.config import Config, Principal, Target
from fixplesk.assurance.common import now, private_directory, read_bytes, write_json
from fixplesk.assurance.filesystem import ScanLimits, scan, compare
from fixplesk.assurance.indicators import load_indicators, apply_indicators
from fixplesk.assurance.feeds import FeedCache, match_wordpress, enrich_priorities
from fixplesk.assurance.runtime import Session, ScriptSpec
from fixplesk.assurance.observe import HTTPCheck, ObservationPolicy
from fixplesk.assurance.permissions import make_plan, dry_run, execute
from fixplesk.assurance.wpdata import WPDataExport, inspect_wp_data
from fixplesk.assurance.breaches import password_range_result, email_range_result


def observation(ok=True):
    return {'kind':'observations', 'domain':'demo.test', 'tenant':'demo-tenant', 'observed_at':now(),
            'http':[{'path':'/', 'passed':ok, 'status_code':200 if ok else 503,
                     'content_sha256':'synthetic-stable-content', 'body_truncated':False}],
            'services':[], 'checks_passed':ok, 'coverage':{'services':[], 'http_paths':['/']},
            'synthetic':True}


class SyntheticObserver:
    def __init__(self, outcomes): self.outcomes=iter(outcomes)
    def __call__(self, *args, **kwargs):
        value=next(self.outcomes)
        if value == 'timeout': raise TimeoutError('synthetic timeout')
        return observation(value)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir', type=Path, required=True)
    args=parser.parse_args()
    output=args.output_dir.absolute()
    if output.exists():
        parser.error('Choose a NEW output directory; demo never overwrites an existing tree')
    private_directory(output)
    root=private_directory(output/'synthetic-site')
    (root/'wp-content/uploads').mkdir(parents=True)
    (root/'wp-admin').mkdir()
    (root/'index.php').write_text('<?php /* inert synthetic fixture, not a real WordPress */\n')
    (root/'index.php').chmod(0o666)
    (root/'wp-load.php').write_text('')
    (root/'backup.sql').write_text('-- Empty synthetic backup; no customer data\n')
    (root/'wp-content/uploads/inert.txt').write_text('<?php /* eval(base64_decode(FAKE)) : inert comment, never executed */\n')
    (root/'wp-content/uploads/link').symlink_to('/nonexistent-fixplesk-demo')
    config=Config(principal=Principal(id='demo-operator',role='admin',tenant_id='demo-admin'),
                  state_dir=output/'state', targets=[Target(domain='demo.test',tenant_id='demo-tenant',
                  subscription_id='demo-sub',document_root=root,allowed_roots=[root],allow_mutations=True)])
    target=config.targets[0]
    initial=scan(root,domain=target.domain,tenant=target.tenant_id)
    fixture_sha=hashlib.sha256((root/'wp-content/uploads/inert.txt').read_bytes()).hexdigest()
    csv=output/'indicators.csv'
    csv.write_text('sha256,verdict,source_ref,observed_at\n'+fixture_sha+',suspicious,SYNTHETIC-FIXTURE,'+now()+'\n')
    csv.chmod(0o600)
    initial=apply_indicators(initial,load_indicators(csv))
    write_json(output/'files-before.json',initial)
    spec=ScriptSpec(origin='llm',operation='file.sha256',path='index.php',purpose='Synthetic proposal: read full checksum only')
    write_json(output/'script-spec.json',spec.model_dump())
    session=Session.create(config,target)  # Actual private /tmp workspace, mirrored to state.
    staged=session.stage(spec)
    write_json(output/'staged-script.json',staged)
    execution=session.run(staged['id'],approved_digest=staged['sha256'],execute=True)
    write_json(output/'script-execution.json',execution)
    policy=ObservationPolicy(http_checks=[HTTPCheck(path='/',required_text='DEMO')],services=[])
    write_json(output/'checks.json',policy.model_dump())
    plan=make_plan(config,'demo.test','index.php','0640',policy,'Synthetic fixture only: remove group/other write access')
    write_json(output/'permission-plan.json',plan.model_dump(mode='json'))
    write_json(output/'permission-dry-run.json',dry_run(plan))
    result=execute(config,plan,approved_digest=plan.digest,execute_changes=True,allow_network=True,
                   observer=SyntheticObserver([True,True]))
    write_json(output/'permission-result.json',result)
    after=scan(root,domain=target.domain,tenant=target.tenant_id)
    write_json(output/'files-after.json',after)
    write_json(output/'files-diff.json',compare(initial,after))

    # Separate fixture files and Store for each scenario; never release a quarantined real scope.
    scenarios=[]
    for name,seq,rollback in [('post-failure-with-consent',[True,False,True],True),
                              ('post-failure-no-consent',[True,False],False),
                              ('unknown-after-change',[True,'timeout'],True)]:
        folder=private_directory(output/name)
        (folder/'file.txt').write_text('synthetic fixture')
        (folder/'file.txt').chmod(0o666)
        cfg=config.model_copy(deep=True); cfg.state_dir=output/(name+'-state')
        cfg.targets[0].document_root=folder; cfg.targets[0].allowed_roots=[folder]
        proposed=make_plan(cfg,'demo.test','file.txt','0640',policy,'Synthetic rollback and uncertainty test',
                           allow_restore_previous_mode=rollback)
        outcome=execute(cfg,proposed,approved_digest=proposed.digest,execute_changes=True,allow_network=True,
                        observer=SyntheticObserver(seq))
        scenarios.append({'scenario':name,'result':outcome,'final_mode':oct((folder/'file.txt').stat().st_mode&0o777)})
    write_json(output/'failure-scenarios.json',scenarios)

    # Synthetic source data only. No actual CVE or real breached account is asserted.
    cache=FeedCache(output/'fixture-feed-cache')
    timestamp=now(); cve='CVE-2099-9999999'
    cache.save('cisa-kev',json.dumps({'dateReleased':timestamp,'count':1,'vulnerabilities':[{'cveID':cve}]}).encode())
    epss=f'#model_version:SYNTHETIC,score_date:{timestamp[:10]}\ncve,epss,percentile\n{cve},0.1,0.2\n'
    cache.save('epss',gzip.compress(epss.encode()))
    feed={'DEMO-NOT-A-REAL-VULNERABILITY':{'id':'DEMO-NOT-A-REAL-VULNERABILITY','title':'Synthetic example',
          'software':[{'type':'plugin','slug':'demo-plugin','affected_versions':{'demo':{
          'from_version':'*','from_inclusive':True,'to_version':'1.2.3','to_inclusive':True}},'patched_versions':['1.2.4']}],
          'cve':cve,'references':[],'copyrights':{'notice':'Synthetic fixture; not Wordfence data'}}}
    cache.save('wordfence',json.dumps(feed).encode())
    components=[{'id':'demo-component','domain':'demo.test','type':'plugin','slug':'demo-plugin','version':'1.2.3',
                 'observed_at':timestamp,'identity_verified':True}]
    write_json(output/'components.json',components)
    records,meta=cache.load('wordfence')
    findings=enrich_priorities(match_wordpress(components,records,meta),cache)
    findings['synthetic']=True
    write_json(output/'vulnerability-fixture-result.json',findings)
    export=WPDataExport(domain='demo.test',tenant='demo-tenant',observed_at=timestamp,
                        rows=[{'id':'option-demo','area':'option','field':'default_role','value':'administrator'}],
                        users=[{'account_ref':'DEMO-ADMIN','roles':['administrator'],'approved':False}])
    write_json(output/'wp-export.json',export.model_dump(mode='json'))
    write_json(output/'wp-data-findings.json',inspect_wp_data(export))
    password='SYNTHETIC-NOT-A-REAL-PASSWORD'
    sha=hashlib.sha1(password.encode(),usedforsecurity=False).hexdigest().upper()
    pw_result=password_range_result(password,(sha[5:]+':7\r\n'))
    email='synthetic@example.test'
    sha_email=hashlib.sha1(email.encode(),usedforsecurity=False).hexdigest().upper()
    email_result=email_range_result(email,[{'hashSuffix':sha_email[6:],'websites':['SyntheticDemoNotARealBreach']}],account_ref='DEMO-ACCOUNT')
    write_json(output/'breach-fixture-results.json',{'synthetic':True,'password':pw_result,'email':email_result})
    archive=output/'reviewable-session.zip'
    with zipfile.ZipFile(archive,'x',zipfile.ZIP_DEFLATED) as z:
        for file in sorted(session.archive.rglob('*')):
            if file.is_file() and not file.is_symlink(): z.writestr(str(file.relative_to(session.archive)),read_bytes(file))
    archive.chmod(0o600)
    # Archive remains in output + persistent mirror. Ephemeral /tmp workspace is no longer needed.
    shutil.rmtree(session.path)
    summary={'synthetic':True,'actual_actions':['local file scan','generated read-only Python','restrictive fchmod','selected rollback'],
             'mocked':['HTTP/service baseline and postconditions','all vulnerability and breach data'],
             'no_live_server_or_provider_calls':True,'script_status':execution['status'],'permission_status':result['status'],
             'file_findings':initial['finding_count'],'scan_coverage':initial['coverage'],
             'failure_statuses':[{'scenario':s['scenario'],'status':s['result']['status']} for s in scenarios],
             'session_archive':str(archive),'time':now()}
    write_json(output/'summary.json',summary)
    print(json.dumps(summary,indent=2,ensure_ascii=True))


if __name__=='__main__': main()
