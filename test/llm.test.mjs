import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseFindings, reviewDiff } from '../dist/index.js';
import { parseUnifiedDiff } from '../dist/index.js';
import { addedFileDiff } from './helpers.mjs';

const FILES = parseUnifiedDiff(addedFileDiff('src/app.ts', ['const a = 1;']));

function ollamaResponse(payload) {
  return new Response(JSON.stringify({ response: JSON.stringify(payload) }), {
    status: 200,
    headers: { 'content-type': 'application/json' },
  });
}

test('parses and validates model findings', () => {
  const findings = parseFindings(
    JSON.stringify({
      findings: [
        { file: 'src/app.ts', line: 1, severity: 'high', title: 'Race condition', message: 'two writes', fix: 'lock it' },
        { file: 'src/other.ts', line: 2, severity: 'high', title: 'Unknown file', message: 'should be dropped' },
        { file: 'src/app.ts', severity: 'nonsense', title: 'Bad severity', message: 'falls back to medium' },
      ],
    }),
    new Set(['src/app.ts'])
  );

  assert.equal(findings.length, 2);
  assert.equal(findings[0].ruleId, 'llm/review');
  assert.equal(findings[0].category, 'review');
  assert.equal(findings[0].severity, 'high');
  assert.equal(findings[1].severity, 'medium');
});

test('accepts fenced JSON and bare arrays', () => {
  const fenced = parseFindings(
    '```json\n[{"file":"src/app.ts","line":1,"title":"t","message":"m"}]\n```',
    new Set(['src/app.ts'])
  );
  assert.equal(fenced.length, 1);
});

test('refuses non-loopback endpoints unless explicitly allowed', async () => {
  const result = await reviewDiff('diff', FILES, {
    endpoint: 'https://api.example.com',
    model: 'x',
    allowRemote: false,
    timeoutMs: 1000,
  });
  assert.deepEqual(result.findings, []);
  assert.match(result.warning, /Refusing/);
});

test('sends the diff to a local endpoint and returns findings', async () => {
  let requestBody;
  const fetchImpl = async (url, init) => {
    requestBody = JSON.parse(init.body);
    assert.equal(url, 'http://127.0.0.1:11434/api/generate');
    return ollamaResponse({
      findings: [
        { file: 'src/app.ts', line: 1, severity: 'medium', title: 'Review me', message: 'context' },
      ],
    });
  };

  const result = await reviewDiff('diff body', FILES, {
    endpoint: 'http://127.0.0.1:11434',
    model: 'qwen2.5-coder:7b',
    allowRemote: false,
    timeoutMs: 5000,
    fetchImpl,
  });

  assert.equal(result.warning, undefined);
  assert.equal(result.findings.length, 1);
  assert.equal(requestBody.model, 'qwen2.5-coder:7b');
  assert.ok(requestBody.prompt.includes('diff body'));
});

test('reports a warning instead of throwing when the model is unreachable', async () => {
  const result = await reviewDiff('diff', FILES, {
    endpoint: 'http://127.0.0.1:11434',
    model: 'x',
    allowRemote: false,
    timeoutMs: 1000,
    fetchImpl: async () => {
      throw new Error('connect ECONNREFUSED');
    },
  });
  assert.deepEqual(result.findings, []);
  assert.match(result.warning, /ECONNREFUSED/);
});
