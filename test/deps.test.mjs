import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  checkDependencies,
  extractDependencies,
  loadAdvisories,
  parseUnifiedDiff,
  queryOsv,
  scan,
} from '../dist/index.js';
import { addedFileDiff, findingFor, tempDir } from './helpers.mjs';

const PACKAGE_JSON = addedFileDiff('package.json', [
  '{',
  '  "name": "demo",',
  '  "dependencies": {',
  '    "lodash": "^4.17.20",',
  '    "express": "4.18.1",',
  '    "react": "18.2.0"',
  '  }',
  '}',
]);

test('extracts npm dependencies from added package.json lines', () => {
  const files = parseUnifiedDiff(PACKAGE_JSON);
  const deps = extractDependencies(files);
  const byName = new Map(deps.map((dep) => [dep.name, dep]));

  assert.equal(byName.get('lodash').version, '4.17.20');
  assert.equal(byName.get('lodash').ecosystem, 'npm');
  assert.equal(byName.get('lodash').line, 4);
  assert.equal(byName.get('express').version, '4.18.1');
  assert.equal(byName.get('react').version, '18.2.0');
});

test('extracts python requirements', () => {
  const files = parseUnifiedDiff(addedFileDiff('requirements.txt', ['pyyaml==5.3.1', 'requests==2.31.0']));
  const deps = extractDependencies(files);
  assert.equal(deps.length, 2);
  assert.equal(deps[0].ecosystem, 'pypi');
});

test('extracts dependencies from minified package.json lines', () => {
  const files = parseUnifiedDiff(
    addedFileDiff('package.json', ['{"name":"x","dependencies":{"lodash":"4.17.20"}}'])
  );
  const deps = extractDependencies(files);
  assert.deepEqual(
    deps.map((dep) => `${dep.name}@${dep.version}`),
    ['lodash@4.17.20']
  );
});

test('matches advisories against the offline snapshot', () => {
  const deps = extractDependencies(parseUnifiedDiff(PACKAGE_JSON));
  const findings = checkDependencies(deps, loadAdvisories());
  const ids = findings.map((finding) => `${finding.dependency.name}@${finding.advisory.id}`);

  assert.ok(ids.some((id) => id.startsWith('lodash@')));
  assert.ok(ids.some((id) => id.startsWith('express@')));
  assert.ok(!ids.some((id) => id.startsWith('react@')));
});

test('scan reports vulnerable dependencies without network access', async () => {
  const result = await scan({ cwd: tempDir(), diffText: PACKAGE_JSON });
  const finding = findingFor(result, 'dependency/known-vulnerable');
  assert.ok(finding);
  assert.equal(finding.file, 'package.json');
  assert.ok(finding.fix.includes('4.17.21'));
});

test('online OSV lookup maps ecosystems and severity', async () => {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url, body: JSON.parse(init.body) });
    return new Response(
      JSON.stringify({
        results: [
          {
            vulns: [
              {
                id: 'OSV-2024-1',
                summary: 'Something bad',
                database_specific: { severity: 'HIGH' },
                affected: [{ ranges: [{ events: [{ fixed: '4.17.21' }] }] }],
              },
            ],
          },
          {
            vulns: [
              {
                id: 'PYSEC-2024-2',
                summary: 'Unsafe load',
                database_specific: { severity: 'CRITICAL' },
              },
            ],
          },
        ],
      }),
      { status: 200, headers: { 'content-type': 'application/json' } }
    );
  };

  const deps = [
    { name: 'lodash', version: '4.17.20', ecosystem: 'npm', file: 'package.json', line: 4 },
    { name: 'pyyaml', version: '5.3.1', ecosystem: 'pypi', file: 'requirements.txt', line: 1 },
  ];
  const findings = await queryOsv(deps, { fetchImpl });

  assert.equal(calls[0].url, 'https://api.osv.dev/v1/querybatch');
  assert.equal(calls[0].body.queries[0].package.ecosystem, 'npm');
  assert.equal(calls[0].body.queries[1].package.ecosystem, 'PyPI');
  assert.equal(findings.length, 2);
  assert.equal(findings[0].advisory.severity, 'high');
  assert.equal(findings[0].advisory.fixedIn, '4.17.21');
});

test('extracts several dependencies from one minified line', () => {
  const files = parseUnifiedDiff(
    addedFileDiff('package.json', ['{"dependencies":{"lodash":"4.17.20","express":"4.18.1"}}'])
  );
  const names = extractDependencies(files).map((dep) => dep.name);
  assert.ok(names.includes('lodash'));
  assert.ok(names.includes('express'));
});
