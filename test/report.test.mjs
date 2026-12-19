import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  formatGitHubAnnotations,
  formatMarkdown,
  formatSarif,
  formatTerminal,
} from '../dist/index.js';
import { scanLines } from './helpers.mjs';

const LEAKY = [
  "const key = 'AKIAIOSFODNN7EXAMPLE';",
  'eval(input);',
  'console.log("debug");',
];

async function leakyResult() {
  return scanLines(LEAKY);
}

test('markdown report is PR-ready and hides secret material', async () => {
  const result = await leakyResult();
  const markdown = formatMarkdown(result, { version: '0.1.0' });

  assert.ok(markdown.includes('## 🛡️ LocalDiff Guard'));
  assert.ok(markdown.includes('Risk score'));
  assert.ok(markdown.includes('`src/app.ts:1`'));
  assert.ok(markdown.includes('Suggested fix'));
  assert.ok(markdown.includes('<details>'));
  assert.ok(!markdown.includes('AKIAIOSFODNN7EXAMPLE'));
});

test('markdown report says so when nothing was found', async () => {
  const result = await scanLines(['const a = 1;']);
  const markdown = formatMarkdown(result);
  assert.ok(markdown.includes('No findings'));
});

test('sarif output follows 2.1.0 and maps levels', async () => {
  const result = await leakyResult();
  const sarif = JSON.parse(formatSarif(result, { version: '0.1.0' }));

  assert.equal(sarif.version, '2.1.0');
  const run = sarif.runs[0];
  assert.equal(run.tool.driver.name, 'localdiff-guard');
  assert.equal(run.results.length, result.findings.length);

  const secret = run.results.find((entry) => entry.ruleId === 'secret/aws-access-key-id');
  assert.equal(secret.level, 'error');
  assert.equal(secret.locations[0].physicalLocation.region.startLine, 1);

  const info = run.results.find((entry) => entry.ruleId === 'style/console-log');
  assert.equal(info.level, 'note');
});

test('github annotations escape workflow command payloads', async () => {
  const result = await leakyResult();
  const annotations = formatGitHubAnnotations(result).split('\n');

  assert.equal(annotations.length, result.findings.length);
  assert.ok(annotations[0].startsWith('::error file=src/app.ts,line=1,title='));
  assert.ok(annotations.some((line) => line.includes('::notice file=src/app.ts')));
  assert.ok(!annotations.join('\n').includes('AKIAIOSFODNN7EXAMPLE'));
});

test('terminal output renders colours only when asked', async () => {
  const result = await leakyResult();
  const plain = formatTerminal(result, { color: false });
  const colored = formatTerminal(result, { color: true });

  assert.ok(!plain.includes('\u001b['));
  assert.ok(colored.includes('\u001b['));
  assert.ok(plain.includes('risk score'));
  assert.ok(plain.includes('CRITICAL'));
});
