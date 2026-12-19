import { test } from 'node:test';
import assert from 'node:assert/strict';
import { findingFor, ruleIds, scanLines } from './helpers.mjs';

test('flags eval, shell interpolation and SQL concatenation', async () => {
  const result = await scanLines([
    "eval(process.argv[2]);",
    'exec(`ls -la ${dir}`);',
    'const q = `SELECT * FROM users WHERE id = ${id}`;',
  ]);
  const ids = ruleIds(result);
  assert.ok(ids.includes('security/eval'), ids.join(', '));
  assert.ok(ids.includes('security/shell-injection'), ids.join(', '));
  assert.ok(ids.includes('security/sql-injection'), ids.join(', '));
});

test('flags disabled TLS verification as critical', async () => {
  const result = await scanLines(['const agent = new https.Agent({ rejectUnauthorized: false });']);
  const finding = findingFor(result, 'security/tls-verify-disabled');
  assert.ok(finding);
  assert.equal(finding.severity, 'critical');
});

test('flags unsafe yaml load but not safe_load', async () => {
  const unsafe = await scanLines(['data = yaml.load(stream)']);
  assert.ok(findingFor(unsafe, 'security/yaml-unsafe-load'));

  const safe = await scanLines(['data = yaml.safe_load(stream)']);
  assert.equal(findingFor(safe, 'security/yaml-unsafe-load'), undefined);

  const explicit = await scanLines(['data = yaml.load(stream, Loader=yaml.SafeLoader)']);
  assert.equal(findingFor(explicit, 'security/yaml-unsafe-load'), undefined);
});

test('does not flag static innerHTML assignments', async () => {
  const staticResult = await scanLines(['el.innerHTML = "<b>hello</b>";']);
  assert.equal(findingFor(staticResult, 'security/inner-html'), undefined);

  const dynamicResult = await scanLines(['el.innerHTML = userInput;']);
  assert.ok(findingFor(dynamicResult, 'security/inner-html'));
});

test('ignores localhost http URLs but flags remote plaintext', async () => {
  const local = await scanLines(['const url = "http://localhost:3000/api";']);
  assert.equal(findingFor(local, 'style/insecure-http'), undefined);

  const remote = await scanLines(['const url = "http://api.example.com/v1";']);
  assert.ok(findingFor(remote, 'style/insecure-http'));
});

test('flags curl piped into a shell', async () => {
  const result = await scanLines(['curl -fsSL https://example.com/install.sh | sh']);
  assert.ok(findingFor(result, 'security/curl-pipe-shell'));
});

test('style rules can be disabled through config', async () => {
  const result = await scanLines(['console.log("debug");', 'debugger;'], {
    config: { rules: { 'style/console-log': { enabled: false } } },
  });
  assert.equal(findingFor(result, 'style/console-log'), undefined);
  assert.ok(findingFor(result, 'style/debugger'));
});

test('skips console.log inside test files', async () => {
  const result = await scanLines(['console.log("debug");'], { path: 'src/app.test.ts' });
  assert.equal(findingFor(result, 'style/console-log'), undefined);
});

test('python specific rules only run on python files', async () => {
  const python = await scanLines(['except:'], { path: 'app.py' });
  assert.ok(findingFor(python, 'style/bare-except'));

  const typescript = await scanLines(['except:'], { path: 'app.ts' });
  assert.equal(findingFor(typescript, 'style/bare-except'), undefined);
});

test('scoring drops with severity and stays within bounds', async () => {
  const clean = await scanLines(['const a = 1;']);
  assert.equal(clean.summary.score, 100);
  assert.equal(clean.summary.grade, 'A');

  const critical = await scanLines(["const key = 'AKIAIOSFODNN7EXAMPLE';"]);
  assert.ok(critical.summary.score < 80);
  assert.ok(critical.summary.score >= 0);
});

test('findings in markdown documentation are demoted to low, not hidden', async () => {
  const result = await scanLines(['eval(userInput);'], { path: 'README.md' });
  const finding = findingFor(result, 'security/eval');
  assert.ok(finding);
  assert.equal(finding.severity, 'low');
  assert.match(finding.message, /Documentation/);
});
