import json
import os
from pathlib import Path

import pytest
from pydantic import ValidationError

from fixplesk.cli import main
from fixplesk.config import init_config
from fixplesk.assurance.common import now, write_json
from fixplesk.assurance.wpdata import WPDataExport, inspect_wp_data
from fixplesk.assurance.feeds import FeedCache, enrich_priorities


@pytest.mark.parametrize('kind',['script','policy','permission-plan','wp-data','hash-indicator','scan-limits'])
def test_schema_cli(kind, tmp_path):
    output=tmp_path/(kind+'.json')
    assert main(['guard','schema','--kind',kind,'--output',str(output)])==0
    assert json.loads(output.read_text())['type']=='object'
    assert output.stat().st_mode & 0o777 == 0o600


def test_breach_cli_never_accepts_piped_password(monkeypatch, capsys):
    monkeypatch.setattr('sys.stdin.isatty',lambda: False)
    assert main(['guard','breach','password','--online','--consent','--allow-network'])==2
    assert 'TTY' in capsys.readouterr().err


def test_files_cli_config_scope(tmp_path):
    root=tmp_path/'site';root.mkdir();(root/'index.php').write_text('fixture')
    config=tmp_path/'config.toml'
    init_config(config,domain='example.com',tenant='a',root=str(root))
    out=tmp_path/'report.json'
    assert main(['--config',str(config),'guard','files','scan','--domain','example.com','--output',str(out)])==0
    assert json.loads(out.read_text())['domain']=='example.com'
    assert main(['--config',str(config),'guard','files','scan','--domain','other.com','--output',str(out)])==2
    assert main(['--config',str(config),'guard','files','scan','--domain','example.com','--output',str(root/'report.json')])==2
    assert not (root/'report.json').exists()


def test_output_ancestor_symlink_refused_before_write(tmp_path):
    root=tmp_path/'public';root.mkdir()
    link=tmp_path/'alias';link.symlink_to(root, target_is_directory=True)
    with pytest.raises(OSError): write_json(link/'leak.json',{'private':'data'})
    assert not (root/'leak.json').exists()


def test_final_output_symlink_refused(tmp_path):
    target=tmp_path/'target';target.write_text('original')
    link=tmp_path/'link';link.symlink_to(target)
    with pytest.raises(ValueError): write_json(link,{'private':'data'})
    assert target.read_text()=='original'


def test_wp_data_no_payload_export(tmp_path):
    bundle=WPDataExport.model_validate({'domain':'example.com','tenant':'a','observed_at':now(),
        'rows':[{'id':'r1','area':'option','field':'home','value':'https://unexpected.invalid/'},
                {'id':'r2','area':'option','field':'default_role','value':'administrator'},
                {'id':'r3','area':'post','field':'post_content','value':'<script>synthetic-body</script>'}],
        'users':[{'account_ref':'user-1','roles':['administrator'],'approved':False}]})
    report=inspect_wp_data(bundle)
    assert len(report['findings'])==4
    assert 'synthetic-body' not in json.dumps(report)
    assert not report['password_hashes_read']
    bundle_data=bundle.model_dump(mode='json');bundle_data['user_pass']='hash'
    with pytest.raises(ValidationError): WPDataExport.model_validate(bundle_data)


def test_wp_data_cli(tmp_path):
    source=tmp_path/'wp.json';out=tmp_path/'out.json'
    write_json(source,{'domain':'example.com','tenant':'a','observed_at':now(),'rows':[]})
    assert main(['guard','wp-data','--input',str(source),'--output',str(out)])==0
    assert json.loads(out.read_text())['kind']=='wp_data_audit'


def test_missing_priorities_is_unknown(tmp_path):
    report={'results':[{'cve':'CVE-2099-9999999'}]}
    enriched=enrich_priorities(report,FeedCache(tmp_path/'cache'))
    assert enriched['results'][0]['kev']=='unknown_stale_or_absent'
    assert enriched['results'][0]['epss'] is None


def test_feed_import_cli_keeps_true_date(tmp_path):
    source=tmp_path/'kev.json'
    write_json(source,{'dateReleased':'2025-01-01T00:00:00Z','count':1,'vulnerabilities':[{'cveID':'CVE-2099-9999999'}]})
    result=tmp_path/'result.json'
    args=['guard','feeds','import','--source','cisa-kev','--cache',str(tmp_path/'cache'),
          '--input',str(source),'--obtained-at',now(),'--output',str(result)]
    assert main(args)==0
    assert main(['guard','feeds','status','--source','cisa-kev','--cache',str(tmp_path/'cache'),'--output',str(result)])==0
    loaded=json.loads(result.read_text())
    assert loaded['retrieval_fresh'] and not loaded['source_timestamp_fresh'] and not loaded['fresh_for_policy']


def test_session_cli_no_state_escape(tmp_path, monkeypatch):
    root=tmp_path/'site';root.mkdir();(root/'file').write_text('test')
    config=tmp_path/'config.toml';init_config(config,domain='example.com',tenant='a',root=str(root))
    # Make the trusted generated state_dir local to this test.
    text=config.read_text().replace('methods = ["files"]','methods = ["files"]\nstate_dir = '+json.dumps(str(tmp_path/'state')))
    config.write_text(text);config.chmod(0o600)
    info=tmp_path/'session.json'
    prefix=['--config',str(config),'guard','session']
    assert main(prefix+['create','--domain','example.com','--output',str(info)])==0
    folder=Path(json.loads(info.read_text())['session'])
    spec=tmp_path/'spec.json';write_json(spec,{'operation':'file.stat','path':'file','purpose':'Test only','origin':'llm'})
    staged=tmp_path/'staged.json'
    assert main(prefix+['stage','--domain','example.com','--session',str(folder),'--spec',str(spec),'--output',str(staged)])==0
    record=json.loads(staged.read_text())
    assert main(prefix+['run','--domain','example.com','--session',str(folder),'--script',record['id'],
                        '--approve',record['sha256'],'--execute','--output',str(tmp_path/'run.json')])==0
    assert main(prefix+['export','--domain','example.com','--session',str(folder),'--output',str(tmp_path/'session.zip')])==0
    assert (tmp_path/'state'/'guard-sessions'/folder.name/record['script']).exists()
    import shutil;shutil.rmtree(folder)
