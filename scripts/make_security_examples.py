"""Write clearly synthetic, fresh secops examples; never collect live evidence."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from fixplesk.secops.demo import demo_bundle
from fixplesk.secops.engine import advisory_plan, analyze, render, safe_summary
from fixplesk.secops.importers import ImportContext
from fixplesk.secops.models import SecurityBundle

ROOT = Path(__file__).resolve().parents[1]

def write(path: Path, data: object) -> None:
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')

def main() -> None:
    out = ROOT / 'examples/security'
    out.mkdir(parents=True, exist_ok=True)
    bundle = demo_bundle()
    report = analyze(bundle)
    write(out/'synthetic-bundle.json', bundle.model_dump(mode='json'))
    write(out/'report.json', report)
    (out/'report.md').write_text(render(report), encoding='utf-8')
    write(out/'safe-summary.json', safe_summary(report))
    selected = [x['id'] for x in report['findings'] if x['runbook_id'] == 'MAIL-ACCOUNT']
    write(out/'selected-mail-plan.json', advisory_plan(report, selected))
    write(out/'bundle.schema.json', SecurityBundle.model_json_schema())
    write(out/'import-context.schema.json', ImportContext.model_json_schema())
    # This is not an authentic Grype scan. It only demonstrates the JSON projection.
    scan = {'descriptor': {'name': 'grype', 'version': '0.0.0-demo'}, 'matches': [{
        'artifact': {'id': 'demo-artifact', 'name': 'demo-package', 'version': '1.0.0', 'type': 'deb'},
        'vulnerability': {'id': 'DEMO-NOT-A-CVE', 'severity': 'High',
            'namespace': 'synthetic-only', 'fix': {'state': 'fixed', 'versions': ['1.0.1']}}
    }]}
    write(out/'synthetic-grype.json', scan)
    write(out/'synthetic-import-context.json', ImportContext(case_ref='synthetic-case', host_ref='host-demo',
          tenant_ref='tenant-demo', asset_ref='site-demo', asset_kind='website',
          scanned_at=datetime.now(timezone.utc)).model_dump(mode='json'))
    queue = {'queue_name':'deferred','queue_id':'DEMO001','arrival_time':int(datetime.now(timezone.utc).timestamp()),
             'message_size':123,'sender':'sender@example.invalid',
             'recipients':[{'address':'recipient@example.invalid'}]}
    (out/'synthetic-queue.ndjson').write_text(json.dumps(queue)+'\n', encoding='utf-8')

if __name__ == '__main__':
    main()
