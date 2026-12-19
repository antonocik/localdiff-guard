import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scan } from '../dist/index.js';
import { FAKE_STRIPE_KEY, addedFileDiff, findingFor, ruleIds, scanLines, tempDir } from './helpers.mjs';

const AWS_KEY = 'AKIAIOSFODNN7EXAMPLE';

test('flags an AWS access key and never echoes the raw value', async () => {
  const result = await scanLines([`export const key = '${AWS_KEY}';`]);
  const finding = findingFor(result, 'secret/aws-access-key-id');

  assert.ok(finding, `expected aws rule, got ${ruleIds(result).join(', ')}`);
  assert.equal(finding.severity, 'critical');
  assert.equal(finding.line, 1);
  assert.ok(finding.snippet.includes('AKIA'), 'snippet keeps a recognisable prefix');
  assert.ok(!JSON.stringify(result).includes(AWS_KEY), 'raw secret must not appear anywhere in the result');
});

test('flags a Stripe live key and a GitHub token', async () => {
  const result = await scanLines([
    `const stripe = '${FAKE_STRIPE_KEY}';`,
    "const gh = 'ghp_0123456789abcdefghijklmnopqrstuvwxyz';",
  ]);
  assert.ok(findingFor(result, 'secret/stripe-key'));
  assert.ok(findingFor(result, 'secret/github-token'));
});

test('flags private key blocks as critical', async () => {
  const result = await scanLines(['-----BEGIN RSA PRIVATE KEY-----']);
  const finding = findingFor(result, 'secret/private-key-block');
  assert.ok(finding);
  assert.equal(finding.severity, 'critical');
});

test('flags a database URL and redacts the password', async () => {
  const result = await scanLines(['DATABASE_URL=postgres://admin:hunter2hunter2@db.internal:5432/app']);
  const finding = findingFor(result, 'secret/database-url');
  assert.ok(finding);
  assert.ok(!JSON.stringify(result).includes('hunter2hunter2'));
});

test('ignores placeholders and environment lookups', async () => {
  const result = await scanLines([
    "const apiKey = 'your-api-key-here';",
    'const token = process.env.GITHUB_TOKEN;',
    'const secret = os.environ["APP_SECRET"];',
    "const apiKey2 = '${API_KEY}';",
  ]);
  assert.deepEqual(
    result.findings.filter((finding) => finding.category === 'secret'),
    []
  );
});

test('uses entropy for unlabelled high-entropy assignments', async () => {
  const result = await scanLines(['const apiKey = "aB3xK9mQ2pL7vR4tZ8wY1nC6";']);
  const finding = findingFor(result, 'secret/high-entropy-string');
  assert.ok(finding, `got ${ruleIds(result).join(', ')}`);
  assert.ok(['high', 'medium'].includes(finding.severity));
});

test('does not treat a readable word list as a secret', async () => {
  const result = await scanLines(['const token = "not-a-real-token-value";']);
  assert.equal(findingFor(result, 'secret/high-entropy-string'), undefined);
});

test('flags committed .env files but not .env.example', async () => {
  const cwd = tempDir();
  const envResult = await scan({
    cwd,
    diffText: addedFileDiff('.env', ['API_KEY=abc']),
  });
  assert.ok(findingFor(envResult, 'file/env-file-committed'));

  const exampleResult = await scan({
    cwd,
    diffText: addedFileDiff('.env.example', ['API_KEY=replace-me']),
  });
  assert.equal(findingFor(exampleResult, 'file/env-file-committed'), undefined);
});

test('flags auth tokens in .npmrc', async () => {
  const result = await scan({
    cwd: tempDir(),
    diffText: addedFileDiff('.npmrc', ['//registry.npmjs.org/:_authToken=npm_0123456789abcdefghijklmnopqrstuvwxyz']),
  });
  assert.ok(findingFor(result, 'file/npmrc-auth-token'));
});

test('allowlist entries suppress matching findings only', async () => {
  const lines = [`export const key = '${AWS_KEY}';`, `const stripe = '${FAKE_STRIPE_KEY}';`];
  const result = await scanLines(lines, {
    config: {
      allowlist: [{ rule: 'secret/aws-access-key-id', path: 'src/app.ts', reason: 'fixture' }],
    },
  });
  assert.equal(findingFor(result, 'secret/aws-access-key-id'), undefined);
  assert.ok(findingFor(result, 'secret/stripe-key'));
});

test('secret findings in docs and fixtures are demoted, never dropped', async () => {
  const line = [`const key = '${AWS_KEY}';`];

  const docs = findingFor(await scanLines(line, { path: 'docs/guide.md' }), 'secret/aws-access-key-id');
  assert.ok(docs);
  assert.equal(docs.severity, 'low');
  assert.match(docs.message, /Documentation example/);

  const fixture = findingFor(
    await scanLines(line, { path: 'test/fixtures/keys.ts' }),
    'secret/aws-access-key-id'
  );
  assert.equal(fixture.severity, 'low');

  const source = findingFor(await scanLines(line, { path: 'src/app.ts' }), 'secret/aws-access-key-id');
  assert.equal(source.severity, 'critical');
});
