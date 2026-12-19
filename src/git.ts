import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';

export class GitError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'GitError';
  }
}

export function git(args: string[], cwd?: string): string {
  try {
    return execFileSync('git', args, {
      cwd,
      encoding: 'utf8',
      maxBuffer: 64 * 1024 * 1024,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch (error) {
    const stderr = (error as { stderr?: Buffer | string }).stderr;
    const detail = typeof stderr === 'string' ? stderr : stderr?.toString() ?? '';
    throw new GitError(`git ${args.join(' ')} failed: ${detail.trim() || (error as Error).message}`);
  }
}

export function isGitRepo(cwd?: string): boolean {
  try {
    git(['rev-parse', '--is-inside-work-tree'], cwd);
    return true;
  } catch {
    return false;
  }
}

export function gitRoot(cwd?: string): string {
  return git(['rev-parse', '--show-toplevel'], cwd).trim();
}

export function hasHeadCommit(cwd?: string): boolean {
  try {
    git(['rev-parse', '--verify', 'HEAD'], cwd);
    return true;
  } catch {
    return false;
  }
}

export interface DiffRequest {
  cwd?: string;
  staged?: boolean;
  range?: string;
  base?: string;
  includeUntracked?: boolean;
}

export interface DiffResponse {
  range: string;
  patch: string;
}

const DIFF_FLAGS = ['--no-color', '--no-ext-diff', '--unified=0', '-M'];

export function resolveDiff(request: DiffRequest): DiffResponse {
  const { cwd, staged, range, base } = request;

  if (range) {
    return {
      range,
      patch: git(['diff', ...DIFF_FLAGS, range, '--'], cwd),
    };
  }

  if (base) {
    const mergeBase = git(['merge-base', 'HEAD', base], cwd).trim();
    return {
      range: `${mergeBase.slice(0, 12)}...worktree (base ${base})`,
      patch: git(['diff', ...DIFF_FLAGS, mergeBase, '--'], cwd),
    };
  }

  if (staged) {
    const patch = git(['diff', '--cached', ...DIFF_FLAGS, '--'], cwd);
    return { range: 'staged (index vs HEAD)', patch };
  }

  if (hasHeadCommit(cwd)) {
    const patch = git(['diff', 'HEAD', ...DIFF_FLAGS, '--'], cwd);
    if (patch.trim()) return { range: 'worktree + index vs HEAD', patch };
  } else {
    const patch = git(['diff', '--cached', ...DIFF_FLAGS, '--'], cwd);
    if (patch.trim()) return { range: 'staged (index vs empty tree)', patch };
  }

  return { range: 'worktree vs HEAD', patch: '' };
}

/** Untracked, non-ignored files rendered as a synthetic diff so they can be scanned too. */
export function untrackedPatch(cwd?: string): string {
  let listing: string;
  try {
    listing = git(['ls-files', '--others', '--exclude-standard'], cwd);
  } catch {
    return '';
  }
  const root = gitRoot(cwd);
  const chunks: string[] = [];

  for (const path of listing.split('\n').filter(Boolean)) {
    let content: string;
    try {
      const buffer = readFileSync(`${root}/${path}`);
      if (buffer.includes(0)) continue;
      content = buffer.toString('utf8');
    } catch {
      continue;
    }
    if (!content) continue;

    const lines = content.split('\n');
    if (lines[lines.length - 1] === '') lines.pop();
    chunks.push(
      `diff --git a/${path} b/${path}`,
      'new file mode 100644',
      '--- /dev/null',
      `+++ b/${path}`,
      `@@ -0,0 +1,${lines.length} @@`,
      ...lines.map((line) => `+${line}`)
    );
  }

  return chunks.length > 0 ? `${chunks.join('\n')}\n` : '';
}

export function currentBranch(cwd?: string): string | undefined {
  try {
    const name = git(['rev-parse', '--abbrev-ref', 'HEAD'], cwd).trim();
    return name === 'HEAD' ? undefined : name;
  } catch {
    return undefined;
  }
}

export function hooksPath(cwd?: string): string {
  try {
    const configured = git(['config', '--get', 'core.hooksPath'], cwd).trim();
    if (configured) {
      return configured.startsWith('/') ? configured : `${gitRoot(cwd)}/${configured}`;
    }
  } catch {
    /* not configured */
  }
  return `${gitRoot(cwd)}/.git/hooks`;
}
