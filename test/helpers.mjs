import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { scan } from '../dist/index.js';

/** Builds a synthetic `git diff` for a newly added file. */
export function addedFileDiff(path, lines) {
  return [
    `diff --git a/${path} b/${path}`,
    'new file mode 100644',
    '--- /dev/null',
    `+++ b/${path}`,
    `@@ -0,0 +1,${lines.length} @@`,
    ...lines.map((line) => `+${line}`),
    '',
  ].join('\n');
}

/** Builds a synthetic `git diff` that adds lines to an existing file. */
export function modifiedFileDiff(path, addedLines, startLine = 1) {
  return [
    `diff --git a/${path} b/${path}`,
    'index 1111111..2222222 100644',
    `--- a/${path}`,
    `+++ b/${path}`,
    `@@ -${startLine},0 +${startLine},${addedLines.length} @@`,
    ...addedLines.map((line) => `+${line}`),
    '',
  ].join('\n');
}

export function tempDir() {
  return mkdtempSync(join(tmpdir(), 'ldg-test-'));
}

export async function scanLines(lines, options = {}) {
  const path = options.path ?? 'src/app.ts';
  const diffText = options.modified
    ? modifiedFileDiff(path, lines)
    : addedFileDiff(path, lines);
  return scan({
    cwd: options.cwd ?? tempDir(),
    diffText,
    config: options.config,
    online: options.online,
    fetchImpl: options.fetchImpl,
  });
}

export function ruleIds(result) {
  return result.findings.map((finding) => finding.ruleId);
}

export function findingFor(result, ruleId) {
  return result.findings.find((finding) => finding.ruleId === ruleId);
}

/** Assembled at runtime so secret scanners do not treat test fixtures as live credentials. */
export const FAKE_STRIPE_KEY = ['sk', 'live', '51H8xQ2KZabcdefghijklmnop'].join('_');
