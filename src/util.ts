/** Shared string, glob, entropy and semver helpers. No dependencies on purpose. */

export function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function toPosixPath(value: string): string {
  return value.replace(/\\/g, '/');
}

/**
 * Translates a glob (supporting `**`, `*`, `?` and `{a,b}`) into an anchored RegExp.
 * `**` crosses directory separators, `*` and `?` do not.
 */
export function globToRegExp(pattern: string): RegExp {
  let out = '';
  let i = 0;
  while (i < pattern.length) {
    const char = pattern[i]!;
    if (char === '*') {
      const isDouble = pattern[i + 1] === '*';
      if (isDouble) {
        const next = pattern[i + 2];
        if (next === '/') {
          out += '(?:.*/)?';
          i += 3;
        } else {
          out += '.*';
          i += 2;
        }
        continue;
      }
      out += '[^/]*';
      i += 1;
      continue;
    }
    if (char === '?') {
      out += '[^/]';
      i += 1;
      continue;
    }
    if (char === '{') {
      const end = pattern.indexOf('}', i);
      if (end !== -1) {
        const options = pattern
          .slice(i + 1, end)
          .split(',')
          .map((option) => escapeRegExp(option.trim()));
        out += `(?:${options.join('|')})`;
        i = end + 1;
        continue;
      }
    }
    out += escapeRegExp(char);
    i += 1;
  }
  return new RegExp(`^${out}$`);
}

const globCache = new Map<string, RegExp>();

export function matchGlob(path: string, pattern: string): boolean {
  const normalizedPath = toPosixPath(path);
  const normalizedPattern = toPosixPath(pattern);
  let regex = globCache.get(normalizedPattern);
  if (!regex) {
    regex = globToRegExp(normalizedPattern);
    globCache.set(normalizedPattern, regex);
  }
  if (regex.test(normalizedPath)) return true;
  if (!normalizedPattern.includes('/')) {
    const base = normalizedPath.slice(normalizedPath.lastIndexOf('/') + 1);
    return regex.test(base);
  }
  return false;
}

/** Shannon entropy in bits per character. */
export function shannonEntropy(value: string): number {
  if (!value) return 0;
  const counts = new Map<string, number>();
  for (const char of value) counts.set(char, (counts.get(char) ?? 0) + 1);
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / value.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

/** Renders a secret so it is recognisable in a report but cannot be reused. */
export function redactSecret(secret: string): string {
  const value = secret.trim();
  if (value.length <= 8) return '******';
  if (value.length <= 16) return `${value.slice(0, 2)}${'*'.repeat(6)}${value.slice(-2)}`;
  return `${value.slice(0, 4)}${'*'.repeat(8)}${value.slice(-4)}`;
}

/** Replaces every literal occurrence of `secret` inside `text` with its redacted form. */
export function maskSecret(text: string, secret: string): string {
  if (!secret) return text;
  const masked = redactSecret(secret);
  return text.split(secret).join(masked);
}

export function truncate(value: string, max: number): string {
  if (value.length <= max) return value;
  return `${value.slice(0, Math.max(0, max - 1))}…`;
}

export function compareVersions(a: string, b: string): number {
  const left = parseVersion(a);
  const right = parseVersion(b);
  for (let i = 0; i < 3; i += 1) {
    const diff = (left[i] ?? 0) - (right[i] ?? 0);
    if (diff !== 0) return diff > 0 ? 1 : -1;
  }
  return 0;
}

function parseVersion(version: string): number[] {
  const cleaned = version.trim().replace(/^[v=\s]+/, '').split('-')[0] ?? '';
  return cleaned.split('.').map((part) => {
    const match = /^\d+/.exec(part);
    return match ? Number(match[0]) : 0;
  });
}

/**
 * Minimal semver range check: supports `||`, comma/space separated comparators,
 * `>=`, `>`, `<=`, `<`, `=`, `^` and `~`. Prerelease tags are ignored.
 */
export function satisfiesRange(version: string, range: string): boolean {
  const alternatives = range.split('||').map((part) => part.trim());
  return alternatives.some((alternative) => {
    const comparators = alternative.split(/\s+/).filter(Boolean);
    if (comparators.length === 0) return false;
    return comparators.every((comparator) => satisfiesComparator(version, comparator));
  });
}

function satisfiesComparator(version: string, comparator: string): boolean {
  const match = /^(>=|<=|>|<|==|=|\^|~)?\s*(.+)$/.exec(comparator);
  if (!match) return false;
  const operator = match[1] ?? '=';
  const target = match[2]!.replace(/^[v=]+/, '');
  const cmp = compareVersions(version, target);

  switch (operator) {
    case '>=':
      return cmp >= 0;
    case '>':
      return cmp > 0;
    case '<=':
      return cmp <= 0;
    case '<':
      return cmp < 0;
    case '^': {
      const parts = parseVersion(target);
      const upper =
        (parts[0] ?? 0) > 0
          ? `${(parts[0] ?? 0) + 1}.0.0`
          : (parts[1] ?? 0) > 0
            ? `0.${(parts[1] ?? 0) + 1}.0`
            : `0.0.${(parts[2] ?? 0) + 1}`;
      return cmp >= 0 && compareVersions(version, upper) < 0;
    }
    case '~': {
      const parts = parseVersion(target);
      const upper = `${parts[0] ?? 0}.${(parts[1] ?? 0) + 1}.0`;
      return cmp >= 0 && compareVersions(version, upper) < 0;
    }
    default:
      return cmp === 0;
  }
}

export function isLoopbackEndpoint(endpoint: string): boolean {
  try {
    const url = new URL(endpoint);
    const host = url.hostname.replace(/^\[|\]$/g, '').toLowerCase();
    return (
      host === 'localhost' ||
      host === '127.0.0.1' ||
      host === '::1' ||
      host === '0.0.0.0' ||
      host.endsWith('.localhost')
    );
  } catch {
    return false;
  }
}

export function languageForPath(path: string): string {
  const ext = path.slice(path.lastIndexOf('.') + 1).toLowerCase();
  const map: Record<string, string> = {
    ts: 'ts',
    tsx: 'tsx',
    js: 'js',
    jsx: 'jsx',
    mjs: 'js',
    cjs: 'js',
    py: 'python',
    rb: 'ruby',
    go: 'go',
    rs: 'rust',
    java: 'java',
    kt: 'kotlin',
    php: 'php',
    cs: 'csharp',
    sh: 'bash',
    bash: 'bash',
    zsh: 'bash',
    yml: 'yaml',
    yaml: 'yaml',
    json: 'json',
    toml: 'toml',
    sql: 'sql',
    html: 'html',
    css: 'css',
    md: 'markdown',
    tf: 'hcl',
    env: 'bash',
  };
  return map[ext] ?? 'text';
}

/** Unwraps the quoted paths git emits for names with special characters. */
export function unquoteGitPath(raw: string): string {
  const value = raw.trim();
  if (!value.startsWith('"') || !value.endsWith('"')) return value;
  const inner = value.slice(1, -1);
  return inner.replace(/\\(.)/g, (_match, char: string) => {
    if (char === 'n') return '\n';
    if (char === 't') return '\t';
    if (char === 'r') return '\r';
    return char;
  });
}

export function stripGitPrefix(raw: string): string {
  const value = unquoteGitPath(raw);
  if (value.startsWith('a/') || value.startsWith('b/')) return value.slice(2);
  return value;
}
