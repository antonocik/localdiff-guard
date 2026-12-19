import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { hooksPath } from './git.js';
import type { Severity } from './types.js';

export const HOOK_MARKER = '# localdiff-guard:managed';

export interface HookStatus {
  path: string;
  exists: boolean;
  managed: boolean;
}

export interface HookResult extends HookStatus {
  message: string;
}

export function hookStatus(cwd: string): HookStatus {
  const path = join(hooksPath(cwd), 'pre-commit');
  if (!existsSync(path)) return { path, exists: false, managed: false };
  const content = readFileSync(path, 'utf8');
  return { path, exists: true, managed: content.includes(HOOK_MARKER) };
}

function hookScript(failOn: Severity | 'none'): string {
  return `#!/bin/sh
${HOOK_MARKER}
# Blocks commits that introduce secrets or risky patterns.
# Remove with: npx localdiff-guard hook uninstall
set -u

ROOT=$(git rev-parse --show-toplevel 2>/dev/null) || exit 0
BIN="$ROOT/node_modules/.bin/localdiff-guard"

if [ -x "$BIN" ]; then
  "$BIN" scan --staged --fail-on ${failOn}
elif command -v localdiff-guard >/dev/null 2>&1; then
  localdiff-guard scan --staged --fail-on ${failOn}
else
  echo "localdiff-guard: not installed, skipping hook (npm i -D localdiff-guard)" >&2
  exit 0
fi
`;
}

export function installHook(
  cwd: string,
  options: { force?: boolean; failOn?: Severity | 'none' } = {}
): HookResult {
  const status = hookStatus(cwd);
  const failOn = options.failOn ?? 'high';
  const script = hookScript(failOn);

  if (status.exists && !status.managed && !options.force) {
    return {
      ...status,
      message:
        `A pre-commit hook already exists at ${status.path} and was not created by localdiff-guard. ` +
        'Re-run with --force to back it up and replace it, or add this command to your own hook:\n' +
        `  localdiff-guard scan --staged --fail-on ${failOn}`,
    };
  }

  if (status.exists && !status.managed && options.force) {
    renameSync(status.path, `${status.path}.localdiff-guard.bak`);
  }

  mkdirSync(dirname(status.path), { recursive: true });
  writeFileSync(status.path, script, 'utf8');
  chmodSync(status.path, 0o755);

  return { ...status, managed: true, exists: true, message: `Installed pre-commit hook at ${status.path}` };
}

export function uninstallHook(cwd: string): HookResult {
  const status = hookStatus(cwd);
  if (!status.exists) {
    return { ...status, message: `No pre-commit hook found at ${status.path}` };
  }
  if (!status.managed) {
    return {
      ...status,
      message: `Refusing to delete ${status.path}: it was not created by localdiff-guard.`,
    };
  }
  unlinkSync(status.path);
  return { ...status, exists: false, managed: false, message: `Removed pre-commit hook at ${status.path}` };
}
