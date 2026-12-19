import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const BIN = join(ROOT, 'bin', 'localdiff-guard.js');

function runCli(args, cwd) {
  try {
    const stdout = execFileSync(process.execPath, [BIN, ...args], {
      cwd,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return { code: 0, stdout, stderr: '' };
  } catch (error) {
    return {
      code: error.status ?? 1,
      stdout: error.stdout?.toString() ?? '',
      stderr: error.stderr?.toString() ?? '',
    };
  }
}

function git(args, cwd) {
  return execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
}

function initRepo(files = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'ldg-cli-'));
  git(['init', '-q'], dir);
  git(['config', 'user.email', 'test@example.com'], dir);
  git(['config', 'user.name', 'test'], dir);
  for (const [path, content] of Object.entries(files)) {
    writeFileSync(join(dir, path), content);
  }
  git(['add', '.'], dir);
  return dir;
}

test('exit code 1 and JSON findings for a staged secret', () => {
  const dir = initRepo({ 'app.ts': "export const key = 'AKIAIOSFODNN7EXAMPLE';\n" });
  const { code, stdout } = runCli(['--staged', '--format', 'json'], dir);

  assert.equal(code, 1);
  const parsed = JSON.parse(stdout);
  assert.equal(parsed.findings.length, 1);
  assert.equal(parsed.findings[0].ruleId, 'secret/aws-access-key-id');
  assert.ok(!stdout.includes('AKIAIOSFODNN7EXAMPLE'));
});

test('exit code 0 for a clean change', () => {
  const dir = initRepo({ 'app.ts': 'export const answer = 42;\n' });
  const { code, stdout } = runCli(['--staged'], dir);
  assert.equal(code, 0);
  assert.ok(stdout.includes('no findings'));
});

test('--fail-on gates the exit code', () => {
  const dir = initRepo({ 'app.ts': 'console.log("debug");\n' });
  assert.equal(runCli(['--staged', '--fail-on', 'info'], dir).code, 1);
  assert.equal(runCli(['--staged', '--fail-on', 'critical'], dir).code, 0);
  assert.equal(runCli(['--staged', '--fail-on', 'none'], dir).code, 0);
});

test('range shorthand scans a git range', () => {
  const dir = initRepo({ 'app.ts': 'export const a = 1;\n' });
  git(['commit', '-qm', 'init'], dir);
  writeFileSync(join(dir, 'app.ts'), "export const key = 'AKIAIOSFODNN7EXAMPLE';\n");
  git(['commit', '-qam', 'leak'], dir);

  const { code, stdout } = runCli(['HEAD~1..HEAD', '--format', 'json'], dir);
  assert.equal(code, 1);
  assert.equal(JSON.parse(stdout).findings[0].ruleId, 'secret/aws-access-key-id');
});

test('--output writes a markdown report', () => {
  const dir = initRepo({ 'app.ts': "export const key = 'AKIAIOSFODNN7EXAMPLE';\n" });
  runCli(['--staged', '--output', 'guard-report.md'], dir);

  const report = readFileSync(join(dir, 'guard-report.md'), 'utf8');
  assert.ok(report.includes('## 🛡️ LocalDiff Guard'));
  assert.ok(report.includes('src/app.ts') || report.includes('`app.ts'));
});

test('hook install blocks the commit and uninstall removes it', () => {
  const dir = initRepo({ 'app.ts': "export const key = 'AKIAIOSFODNN7EXAMPLE';\n" });
  mkdirSync(join(dir, 'node_modules', '.bin'), { recursive: true });
  chmodSync(BIN, 0o755);
  symlinkSync(BIN, join(dir, 'node_modules', '.bin', 'localdiff-guard'));

  const install = runCli(['hook', 'install'], dir);
  assert.equal(install.code, 0);
  assert.ok(existsSync(join(dir, '.git', 'hooks', 'pre-commit')));
  assert.match(runCli(['hook', 'status'], dir).stdout, /installed/);

  let blocked = false;
  try {
    git(['commit', '-m', 'leak'], dir);
  } catch (error) {
    blocked = true;
    assert.equal(error.status, 1);
  }
  assert.ok(blocked, 'commit should have been blocked by the hook');

  assert.equal(runCli(['hook', 'uninstall'], dir).code, 0);
  assert.ok(!existsSync(join(dir, '.git', 'hooks', 'pre-commit')));
});

test('hook install refuses to clobber a foreign hook', () => {
  const dir = initRepo({ 'app.ts': 'export const a = 1;\n' });
  writeFileSync(join(dir, '.git', 'hooks', 'pre-commit'), '#!/bin/sh\necho custom\n', { mode: 0o755 });

  const result = runCli(['hook', 'install'], dir);
  assert.equal(result.code, 2);
  assert.match(result.stdout, /already exists/);
  assert.match(readFileSync(join(dir, '.git', 'hooks', 'pre-commit'), 'utf8'), /custom/);

  assert.equal(runCli(['hook', 'install', '--force'], dir).code, 0);
  assert.ok(existsSync(join(dir, '.git', 'hooks', 'pre-commit.localdiff-guard.bak')));
});

test('rules and init commands work', () => {
  const dir = initRepo({ 'app.ts': 'export const a = 1;\n' });

  const rules = runCli(['rules'], dir);
  assert.equal(rules.code, 0);
  assert.match(rules.stdout, /secret\/aws-access-key-id/);

  const json = runCli(['rules', '--json'], dir);
  assert.ok(Array.isArray(JSON.parse(json.stdout)));

  assert.equal(runCli(['init'], dir).code, 0);
  assert.ok(existsSync(join(dir, '.localdiff.json')));
  assert.equal(runCli(['init'], dir).code, 2);
  assert.equal(runCli(['init', '--force'], dir).code, 0);
});

test('version, help and bad flags', () => {
  const dir = initRepo({ 'app.ts': 'export const a = 1;\n' });

  assert.match(runCli(['version'], dir).stdout.trim(), /^\d+\.\d+\.\d+$/);
  assert.match(runCli(['--help'], dir).stdout, /Usage/);
  assert.equal(runCli(['--nope'], dir).code, 2);
  assert.equal(runCli(['scan', '--fail-on', 'bogus'], dir).code, 2);
  assert.equal(runCli(['scan', '--format', 'xml'], dir).code, 2);
});

test('reports a clear error outside a git repository', () => {
  const dir = mkdtempSync(join(tmpdir(), 'ldg-nogit-'));
  const result = runCli([], dir);
  assert.equal(result.code, 2);
  assert.match(result.stderr, /not a git repository/);
});

test('--stdin scans a piped diff without git', () => {
  const dir = mkdtempSync(join(tmpdir(), 'ldg-stdin-'));
  const patch = [
    'diff --git a/x.ts b/x.ts',
    'new file mode 100644',
    '--- /dev/null',
    '+++ b/x.ts',
    '@@ -0,0 +1,1 @@',
    "+export const k = 'AKIAIOSFODNN7EXAMPLE';",
    '',
  ].join('\n');

  const stdout = execFileSync(process.execPath, [BIN, 'scan', '--stdin', '--format', 'json', '--fail-on', 'none'], {
    cwd: dir,
    input: patch,
    encoding: 'utf8',
  });
  const parsed = JSON.parse(stdout);
  assert.equal(parsed.range, 'stdin');
  assert.equal(parsed.findings[0].ruleId, 'secret/aws-access-key-id');
});
