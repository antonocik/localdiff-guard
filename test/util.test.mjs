import { test } from 'node:test';
import assert from 'node:assert/strict';
import { FAKE_STRIPE_KEY } from './helpers.mjs';
import {
  compareVersions,
  matchGlob,
  redactSecret,
  satisfiesRange,
  shannonEntropy,
  truncate,
} from '../dist/util.js';

test('glob matching handles **, *, ? and braces', () => {
  assert.ok(matchGlob('src/app.ts', 'src/**'));
  assert.ok(matchGlob('src/deep/nested/app.ts', 'src/**'));
  assert.ok(matchGlob('node_modules/pkg/index.js', '**/node_modules/**'));
  assert.ok(matchGlob('test/fixtures/a.json', 'test/fixtures/*.json'));
  assert.ok(!matchGlob('test/fixtures/a.json', 'test/fixtures/*.ts'));
  assert.ok(matchGlob('a.ts', '*.{ts,tsx}'));
  assert.ok(matchGlob('src/a.ts', 'src/?.ts'));
  assert.ok(!matchGlob('src/ab.ts', 'src/?.ts'));
});

test('entropy separates random strings from words', () => {
  assert.ok(shannonEntropy('aB3xK9mQ2pL7vR4t') > 3.8);
  assert.ok(shannonEntropy('aaaaaaaaaaaaaaaa') < 1);
  assert.equal(shannonEntropy(''), 0);
});

test('redaction keeps a hint of the value and hides the rest', () => {
  const secret = FAKE_STRIPE_KEY;
  const redacted = redactSecret(secret);
  assert.ok(redacted.startsWith('sk_l'));
  assert.ok(redacted.endsWith('mnop'));
  assert.ok(!redacted.includes('51H8xQ2KZ'));
  assert.equal(redactSecret('short'), '******');
});

test('version comparison and ranges', () => {
  assert.equal(compareVersions('1.2.3', '1.2.10'), -1);
  assert.equal(compareVersions('v2.0.0', '2.0.0'), 0);

  assert.ok(satisfiesRange('4.17.20', '<4.17.21'));
  assert.ok(!satisfiesRange('4.17.21', '<4.17.21'));
  assert.ok(satisfiesRange('1.5.0', '^1.2.3'));
  assert.ok(!satisfiesRange('2.0.0', '^1.2.3'));
  assert.ok(satisfiesRange('1.2.9', '~1.2.3'));
  assert.ok(!satisfiesRange('1.3.0', '~1.2.3'));
  assert.ok(satisfiesRange('3.0.0', '<1.0.0 || >=2.0.0'));
});

test('truncate keeps short strings intact', () => {
  assert.equal(truncate('abc', 10), 'abc');
  assert.equal(truncate('abcdef', 4).length, 4);
});
