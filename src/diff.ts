import type { FileDiff } from './types.js';
import { stripGitPrefix } from './util.js';

interface ParseState {
  current: FileDiff | null;
  newLine: number;
  binary: boolean;
}

/**
 * Parses `git diff` output (ideally with `--unified=0`) into added lines per file.
 * Only added lines are collected, with their line number in the post-image.
 */
export function parseUnifiedDiff(patch: string): FileDiff[] {
  const files: FileDiff[] = [];
  const state: ParseState = { current: null, newLine: 0, binary: false };

  for (const raw of patch.split('\n')) {
    if (raw.startsWith('diff --git ')) {
      const match = /^diff --git (.+?) (.+)$/.exec(raw);
      const file: FileDiff = {
        path: match ? stripGitPrefix(match[2]!) : '',
        oldPath: match ? stripGitPrefix(match[1]!) : undefined,
        status: 'modified',
        addedLines: [],
        addedCount: 0,
        removedCount: 0,
      };
      files.push(file);
      state.current = file;
      state.binary = false;
      state.newLine = 0;
      continue;
    }

    const file = state.current;
    if (!file) continue;

    if (raw.startsWith('new file mode')) {
      file.status = 'added';
      continue;
    }
    if (raw.startsWith('deleted file mode')) {
      file.status = 'deleted';
      continue;
    }
    if (raw.startsWith('rename from ')) {
      file.oldPath = stripGitPrefix(raw.slice('rename from '.length));
      file.status = 'renamed';
      continue;
    }
    if (raw.startsWith('rename to ')) {
      file.path = stripGitPrefix(raw.slice('rename to '.length));
      continue;
    }
    if (raw.startsWith('Binary files ') || raw.startsWith('GIT binary patch')) {
      state.binary = true;
      if (file.status !== 'added' && file.status !== 'deleted') file.status = 'binary';
      continue;
    }
    if (raw.startsWith('--- ')) {
      const value = raw.slice(4);
      if (value === '/dev/null') {
        file.status = 'added';
      } else {
        file.oldPath = stripGitPrefix(value);
      }
      continue;
    }
    if (raw.startsWith('+++ ')) {
      const value = raw.slice(4);
      if (value === '/dev/null') {
        file.status = 'deleted';
      } else {
        file.path = stripGitPrefix(value);
      }
      continue;
    }

    const hunk = /^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/.exec(raw);
    if (hunk) {
      state.newLine = Number(hunk[2]);
      continue;
    }

    if (state.binary) continue;

    if (raw.startsWith('+')) {
      file.addedLines.push({ line: state.newLine, text: raw.slice(1) });
      file.addedCount += 1;
      state.newLine += 1;
      continue;
    }
    if (raw.startsWith('-')) {
      file.removedCount += 1;
      continue;
    }
    if (raw.startsWith(' ')) {
      state.newLine += 1;
    }
  }

  return files.filter((file) => file.path.length > 0);
}
