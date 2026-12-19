import { readFileSync } from 'node:fs';
import type { FileDiff, Severity } from '../types.js';
import type { Rule } from './types.js';
import { compareVersions, satisfiesRange } from '../util.js';

export type Ecosystem = 'npm' | 'pypi';

/** Declaration-only entries so `localdiff-guard rules` lists them and config can target them. */
export const dependencyRules: Rule[] = [
  {
    id: 'dependency/known-vulnerable',
    title: 'Known vulnerable dependency (offline advisory snapshot)',
    severity: 'high',
    category: 'dependency',
    fix: 'Upgrade to the fixed version named in the finding.',
  },
  {
    id: 'dependency/osv',
    title: 'Known vulnerable dependency (OSV.dev, requires --online)',
    severity: 'high',
    category: 'dependency',
    fix: 'Upgrade to the fixed version named in the finding.',
  },
];

export interface DependencyRef {
  name: string;
  version: string;
  ecosystem: Ecosystem;
  file: string;
  line: number;
}

export interface Advisory {
  id: string;
  ecosystem: Ecosystem;
  package: string;
  affected: string;
  severity: Severity;
  title: string;
  fixedIn?: string;
  url?: string;
}

export interface DependencyFinding {
  dependency: DependencyRef;
  advisory: Advisory;
}

const ADVISORY_URL = new URL('../../data/advisories.json', import.meta.url);
let advisoryCache: Advisory[] | undefined;

export function loadAdvisories(): Advisory[] {
  if (advisoryCache) return advisoryCache;
  try {
    const parsed = JSON.parse(readFileSync(ADVISORY_URL, 'utf8')) as { advisories?: Advisory[] };
    advisoryCache = Array.isArray(parsed.advisories) ? parsed.advisories : [];
  } catch {
    advisoryCache = [];
  }
  return advisoryCache;
}

const MANIFEST_MATCHERS: Array<{
  pattern: RegExp;
  ecosystem: Ecosystem;
  extract: (line: string) => Array<{ name: string; version: string }>;
}> = [
  {
    pattern: /(?:^|\/)package\.json$/,
    ecosystem: 'npm',
    extract(line) {
      // Minified manifests put several packages on one line, so collect every match.
      const pattern = /(?:^|[,{])\s*"(@?[A-Za-z0-9._/-]+)"\s*:\s*"([~^<>=v\s]*\d[^"]*)"/g;
      return [...line.matchAll(pattern)].map((match) => ({ name: match[1]!, version: match[2]! }));
    },
  },
  {
    pattern: /(?:^|\/)(?:requirements[^/]*\.txt|constraints[^/]*\.txt)$/,
    ecosystem: 'pypi',
    extract(line) {
      const match = /^\s*([A-Za-z0-9._-]+)\s*(?:==|>=|~=|<=)\s*(\d[A-Za-z0-9._+-]*)/.exec(line);
      return match ? [{ name: match[1]!, version: match[2]! }] : [];
    },
  },
  {
    pattern: /(?:^|\/)pyproject\.toml$/,
    ecosystem: 'pypi',
    extract(line) {
      const match = /^\s*["']([A-Za-z0-9._-]+)\s*(?:==|>=|~=|<=)\s*(\d[A-Za-z0-9._+-]*)/.exec(line);
      return match ? [{ name: match[1]!, version: match[2]! }] : [];
    },
  },
];

export function extractDependencies(files: FileDiff[]): DependencyRef[] {
  const dependencies: DependencyRef[] = [];
  for (const file of files) {
    const matcher = MANIFEST_MATCHERS.find((candidate) => candidate.pattern.test(file.path));
    if (!matcher) continue;
    for (const added of file.addedLines) {
      for (const parsed of matcher.extract(added.text)) {
        dependencies.push({
          name: parsed.name,
          version: normalizeVersion(parsed.version),
          ecosystem: matcher.ecosystem,
          file: file.path,
          line: added.line,
        });
      }
    }
  }
  return dependencies;
}

export function normalizeVersion(value: string): string {
  const match = /\d[A-Za-z0-9.+_-]*/.exec(value);
  return match ? match[0].replace(/\.$/, '') : value.trim();
}

export function checkDependencies(
  dependencies: DependencyRef[],
  advisories: Advisory[] = loadAdvisories()
): DependencyFinding[] {
  const findings: DependencyFinding[] = [];
  for (const dependency of dependencies) {
    for (const advisory of advisories) {
      if (advisory.ecosystem !== dependency.ecosystem) continue;
      if (advisory.package.toLowerCase() !== dependency.name.toLowerCase()) continue;
      if (!satisfiesRange(dependency.version, advisory.affected)) continue;
      findings.push({ dependency, advisory });
    }
  }
  return findings;
}

interface OsvVulnerability {
  id: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  severity?: Array<{ type: string; score: string }>;
  database_specific?: { severity?: string };
  affected?: Array<{
    ranges?: Array<{ events?: Array<{ fixed?: string }> }>;
  }>;
}

interface OsvBatchResponse {
  results?: Array<{ vulns?: OsvVulnerability[] }>;
}

/** Opt-in network lookup. Only package names and versions are sent to OSV.dev. */
export async function queryOsv(
  dependencies: DependencyRef[],
  options: { timeoutMs?: number; fetchImpl?: typeof fetch } = {}
): Promise<DependencyFinding[]> {
  const fetchImpl = options.fetchImpl ?? fetch;
  const timeoutMs = options.timeoutMs ?? 10_000;
  const findings: DependencyFinding[] = [];

  for (let offset = 0; offset < dependencies.length; offset += 100) {
    const chunk = dependencies.slice(offset, offset + 100);
    const response = await fetchImpl('https://api.osv.dev/v1/querybatch', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        queries: chunk.map((dependency) => ({
          package: {
            name: dependency.name,
            ecosystem: dependency.ecosystem === 'npm' ? 'npm' : 'PyPI',
          },
          version: dependency.version,
        })),
      }),
      signal: AbortSignal.timeout(timeoutMs),
    });

    if (!response.ok) {
      throw new Error(`OSV query failed with HTTP ${response.status}`);
    }

    const body = (await response.json()) as OsvBatchResponse;
    const results = body.results ?? [];
    results.forEach((result, index) => {
      const dependency = chunk[index];
      if (!dependency) return;
      for (const vulnerability of result.vulns ?? []) {
        findings.push({
          dependency,
          advisory: {
            id: vulnerability.id,
            ecosystem: dependency.ecosystem,
            package: dependency.name,
            affected: dependency.version,
            severity: osvSeverity(vulnerability),
            title: vulnerability.summary ?? vulnerability.id,
            fixedIn: firstFixedVersion(vulnerability),
            url: `https://osv.dev/vulnerability/${vulnerability.id}`,
          },
        });
      }
    });
  }

  return findings;
}

function firstFixedVersion(vulnerability: OsvVulnerability): string | undefined {
  for (const affected of vulnerability.affected ?? []) {
    for (const range of affected.ranges ?? []) {
      for (const event of range.events ?? []) {
        if (event.fixed) return event.fixed;
      }
    }
  }
  return undefined;
}

function osvSeverity(vulnerability: OsvVulnerability): Severity {
  const label = vulnerability.database_specific?.severity?.toLowerCase();
  if (label === 'critical' || label === 'high' || label === 'medium' || label === 'low') {
    return label;
  }
  for (const entry of vulnerability.severity ?? []) {
    const score = cvssBaseScore(entry.score);
    if (score === undefined) continue;
    if (score >= 9) return 'critical';
    if (score >= 7) return 'high';
    if (score >= 4) return 'medium';
    return 'low';
  }
  return 'medium';
}

function cvssBaseScore(vector: string): number | undefined {
  const match = /^CVSS:\d\.\d\/.*/.test(vector) ? undefined : /^(\d+(?:\.\d+)?)$/.exec(vector);
  if (match) return Number(match[1]);
  return undefined;
}

export function isNewerVersion(candidate: string, current: string): boolean {
  return compareVersions(candidate, current) > 0;
}
