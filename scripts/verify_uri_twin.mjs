// Compare our serialized observation with the actual upstream pure builder.
import {pathToFileURL} from 'node:url';
import {execFileSync} from 'node:child_process';
import assert from 'node:assert/strict';
const root = process.env.URI_TWIN_PATH;
if (!root) throw new Error('URI_TWIN_PATH is required');
const {siteDocrootFact} = await import(pathToFileURL(`${root}/src/index.mjs`));
const observedAt = '2026-09-15T12:00:00+00:00';
const expected = siteDocrootFact({instanceId: 'lab-panel', domain: 'alpha.test',
  docroot: '/var/www/vhosts/alpha.test/httpdocs', wwwRoot: null, source: 'fixplesk.snapshot', observedAt});
const python = `import json; from fixplesk.twin import build_fact; print(json.dumps(build_fact('plesk://host/site/query/docroot', 'lab-panel', {'domain':'alpha.test','docroot':'/var/www/vhosts/alpha.test/httpdocs','www_root':None,'source':'fixplesk.snapshot'}, observed_at='${observedAt}')))`;
const actual = JSON.parse(execFileSync('python', ['-c', python], {encoding:'utf8'}));
assert.deepEqual(actual, expected);
console.log(JSON.stringify({passed: true, contract: 'subactor.twin-fact/v1', authority_change:'none'}, null, 2));
