import { isAllowlisted, isIgnored, loadConfig, type GuardConfig } from './config.js';
import { parseUnifiedDiff } from './diff.js';
import { resolveDiff, untrackedPatch } from './git.js';
import { reviewDiff } from './llm/ollama.js';
import { allRules } from './rules/index.js';
import { checkDependencies, extractDependencies, queryOsv } from './rules/deps.js';
import type { Rule } from './rules/types.js';
import {
  SEVERITIES,
  SEVERITY_PENALTY,
  SEVERITY_RANK,
  type Category,
  type DiffSet,
  type FileDiff,
  type Finding,
  type ScanResult,
  type Severity,
  type Summary,
} from './types.js';
import { maskSecret, matchGlob, truncate } from './util.js';

export interface ScanOptions {
  cwd?: string;
  staged?: boolean;
  range?: string;
  base?: string;
  configPath?: string;
  config?: Partial<GuardConfig>;
  /** Skip git entirely and scan this patch. Used by tests and by agent integrations. */
  diffText?: string;
  rangeLabel?: string;
  includeUntracked?: boolean;
  /** Opt in to OSV.dev lookups for newly added dependencies. */
  online?: boolean;
  llm?: boolean;
  maxFindings?: number;
  failOn?: Severity | 'none';
  fetchImpl?: typeof fetch;
}

const SYNTHETIC_VALUE_PATHS = [
  '**/*.test.*',
  '**/*.spec.*',
  '**/test/**',
  '**/tests/**',
  '**/__tests__/**',
  '**/fixtures/**',
  '**/__fixtures__/**',
  '**/examples/**',
  '**/docs/**',
  '**/*.md',
];

const DOCUMENTATION_PATHS = ['**/*.md', '**/*.mdx', '**/docs/**'];

/** Fixtures hold fake keys and docs quote dangerous code; keep the finding, drop the alarm level. */
function demoteSyntheticSecrets(finding: Finding): Finding {
  const inDocumentation = DOCUMENTATION_PATHS.some((glob) => matchGlob(finding.file, glob));
  const inFixtures =
    finding.category === 'secret' && SYNTHETIC_VALUE_PATHS.some((glob) => matchGlob(finding.file, glob));
  if (!inDocumentation && !inFixtures) return finding;
  if (finding.severity === 'low' || finding.severity === 'info') return finding;

  const note = inDocumentation
    ? 'Documentation example: confirm it is not copied into production code.'
    : 'This path usually holds synthetic values: confirm the value is not live.';
  return { ...finding, severity: 'low', message: `${finding.message} ${note}` };
}

const MAX_SCANNED_LINE_LENGTH = 4000;
const MAX_SNIPPET_LENGTH = 160;

export async function scan(options: ScanOptions = {}): Promise<ScanResult> {
  const startedAt = Date.now();
  const cwd = options.cwd ?? process.cwd();
  const warnings: string[] = [];
  const config = resolveConfig(cwd, options);

  const { diff, patch } = buildDiff(options, config, warnings);
  const findings: Finding[] = [];
  const seen = new Set<string>();
  let filesSkipped = 0;
  let addedLines = 0;

  for (const file of diff.files) {
    if (file.status === 'deleted') continue;
    if (isIgnored(file.path, config)) {
      filesSkipped += 1;
      continue;
    }
    addedLines += file.addedCount;
    scanFile(file, config, findings, seen);
  }

  const dependencies = extractDependencies(diff.files);
  if (dependencies.length > 0) {
    const offlineRuleId = 'dependency/known-vulnerable';
    const offlineSetting = config.rules[offlineRuleId];
    if (offlineSetting?.enabled !== false) {
      for (const match of checkDependencies(dependencies)) {
        pushFinding(findings, seen, {
          ruleId: offlineRuleId,
          title: `${match.dependency.name} ${match.dependency.version} is affected by ${match.advisory.id}`,
          severity: offlineSetting?.severity ?? match.advisory.severity,
          category: 'dependency',
          file: match.dependency.file,
          line: match.dependency.line,
          message: `${match.advisory.title}. Affected range: ${match.advisory.affected}.`,
          fix: match.advisory.fixedIn
            ? `Upgrade ${match.dependency.name} to ${match.advisory.fixedIn} or later.`
            : `Upgrade ${match.dependency.name} to a patched release.`,
          docs: match.advisory.url,
        });
      }
    }

    const onlineRuleId = 'dependency/osv';
    const onlineSetting = config.rules[onlineRuleId];
    if (options.online && onlineSetting?.enabled !== false) {
      try {
        const online = await queryOsv(dependencies, { fetchImpl: options.fetchImpl });
        for (const match of online) {
          pushFinding(findings, seen, {
            ruleId: onlineRuleId,
            title: `${match.dependency.name} ${match.dependency.version}: ${match.advisory.id}`,
            severity: onlineSetting?.severity ?? match.advisory.severity,
            category: 'dependency',
            file: match.dependency.file,
            line: match.dependency.line,
            message: match.advisory.title,
            fix: match.advisory.fixedIn
              ? `Upgrade ${match.dependency.name} to ${match.advisory.fixedIn} or later.`
              : `Upgrade ${match.dependency.name} to a patched release.`,
            docs: match.advisory.url,
          });
        }
      } catch (error) {
        warnings.push(`OSV lookup failed: ${(error as Error).message}`);
      }
    }
  }

  if (options.llm || config.llm.enabled) {
    const review = await reviewDiff(patch, diff.files, {
      endpoint: config.llm.endpoint,
      model: config.llm.model,
      allowRemote: config.llm.allowRemote,
      timeoutMs: config.llm.timeoutMs,
      fetchImpl: options.fetchImpl,
    });
    if (review.warning) warnings.push(review.warning);
    for (const finding of review.findings) pushFinding(findings, seen, finding);
  }

  const filtered = findings
    .filter((finding) => !isAllowlisted(finding, config))
    .map(demoteSyntheticSecrets)
    .sort(compareFindings);

  const maxFindings = config.maxFindings;
  const capped = filtered.slice(0, maxFindings);
  if (filtered.length > capped.length) {
    warnings.push(`Showing ${capped.length} of ${filtered.length} findings (maxFindings=${maxFindings}).`);
  }

  const summary = buildSummary(capped, diff, addedLines, filesSkipped, Date.now() - startedAt);

  return {
    range: diff.range,
    findings: capped,
    summary,
    files: diff.files.map((file) => ({
      path: file.path,
      status: file.status,
      addedCount: file.addedCount,
      removedCount: file.removedCount,
    })),
    warnings,
    failOn: config.failOn,
  };
}

function resolveConfig(cwd: string, options: ScanOptions): GuardConfig {
  const loaded = loadConfig(cwd, options.configPath);
  const config: GuardConfig = {
    ...loaded.config,
    rules: { ...loaded.config.rules },
    allowlist: [...loaded.config.allowlist],
    llm: { ...loaded.config.llm },
  };

  const overrides = options.config;
  if (overrides) {
    if (overrides.failOn !== undefined) config.failOn = overrides.failOn;
    if (overrides.ignore !== undefined) config.ignore = [...config.ignore, ...overrides.ignore];
    if (overrides.rules !== undefined) config.rules = { ...config.rules, ...overrides.rules };
    if (overrides.allowlist !== undefined) config.allowlist = [...config.allowlist, ...overrides.allowlist];
    if (overrides.maxFindings !== undefined) config.maxFindings = overrides.maxFindings;
    if (overrides.includeUntracked !== undefined) config.includeUntracked = overrides.includeUntracked;
    if (overrides.llm !== undefined) config.llm = { ...config.llm, ...overrides.llm };
  }

  if (options.maxFindings !== undefined) config.maxFindings = options.maxFindings;
  if (options.failOn !== undefined) config.failOn = options.failOn;
  if (options.includeUntracked !== undefined) config.includeUntracked = options.includeUntracked;

  return config;
}

function buildDiff(
  options: ScanOptions,
  config: GuardConfig,
  warnings: string[]
): { diff: DiffSet; patch: string } {
  if (options.diffText !== undefined) {
    return {
      diff: {
        range: options.rangeLabel ?? 'provided diff',
        files: parseUnifiedDiff(options.diffText),
      },
      patch: options.diffText,
    };
  }

  const cwd = options.cwd ?? process.cwd();
  const resolved = resolveDiff({
    cwd,
    staged: options.staged,
    range: options.range,
    base: options.base,
  });

  let patch = resolved.patch;
  const includeUntracked =
    config.includeUntracked && !options.staged && !options.range && !options.base;

  if (includeUntracked) {
    try {
      const extra = untrackedPatch(cwd);
      if (extra) patch = `${patch}\n${extra}`;
    } catch (error) {
      warnings.push(`Could not read untracked files: ${(error as Error).message}`);
    }
  }

  const files = parseUnifiedDiff(patch);
  if (files.length === 0) {
    warnings.push(`No changes to scan (${resolved.range}).`);
  }
  return { diff: { range: resolved.range, files }, patch };
}

function scanFile(
  file: FileDiff,
  config: GuardConfig,
  findings: Finding[],
  seen: Set<string>
): void {
  for (const rule of allRules) {
    if (!isRuleEnabled(rule, config)) continue;
    if (!ruleAppliesToPath(rule, file.path)) continue;

    if (rule.matchFile) {
      const hit = rule.matchFile(file);
      if (hit) {
        const finding = toFinding(rule, file, undefined, hit, config);
        pushFinding(findings, seen, finding);
      }
    }

    if (!rule.matchLine) continue;
    for (const added of file.addedLines) {
      if (added.text.length > MAX_SCANNED_LINE_LENGTH) continue;
      const hit = rule.matchLine(added.text, file);
      if (!hit) continue;
      const finding = toFinding(rule, file, added.line, hit, config, added.text);
      pushFinding(findings, seen, finding);
    }
  }
}

function isRuleEnabled(rule: Rule, config: GuardConfig): boolean {
  const setting = config.rules[rule.id];
  if (setting?.enabled !== undefined) return setting.enabled;
  return rule.enabled !== false;
}

function ruleAppliesToPath(rule: Rule, path: string): boolean {
  if (rule.paths && !rule.paths.some((pattern) => matchGlob(path, pattern))) return false;
  if (rule.excludePaths?.some((pattern) => matchGlob(path, pattern))) return false;
  return true;
}

function toFinding(
  rule: Rule,
  file: FileDiff,
  line: number | undefined,
  hit: { message: string; secret?: string; fix?: string; severity?: Severity },
  config: GuardConfig,
  lineText?: string
): Finding {
  const severity = config.rules[rule.id]?.severity ?? hit.severity ?? rule.severity;
  let snippet: string | undefined;
  if (lineText !== undefined) {
    const trimmed = lineText.trim();
    snippet = truncate(
      hit.secret ? maskSecret(trimmed, hit.secret) : trimmed,
      MAX_SNIPPET_LENGTH
    );
  }

  return {
    ruleId: rule.id,
    title: rule.title,
    severity,
    category: rule.category as Category,
    file: file.path,
    line,
    message: hit.secret ? maskSecret(hit.message, hit.secret) : hit.message,
    snippet,
    fix: hit.fix ?? rule.fix,
    docs: rule.docs,
  };
}

function pushFinding(findings: Finding[], seen: Set<string>, finding: Finding): void {
  const key = `${finding.ruleId}|${finding.file}|${finding.line ?? 0}`;
  if (seen.has(key)) return;
  seen.add(key);
  findings.push(finding);
}

function compareFindings(a: Finding, b: Finding): number {
  const bySeverity = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
  if (bySeverity !== 0) return bySeverity;
  if (a.file !== b.file) return a.file < b.file ? -1 : 1;
  return (a.line ?? 0) - (b.line ?? 0);
}

function buildSummary(
  findings: Finding[],
  diff: DiffSet,
  addedLines: number,
  filesSkipped: number,
  elapsedMs: number
): Summary {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const finding of findings) counts[finding.severity] += 1;

  const penalty = findings.reduce((total, finding) => total + SEVERITY_PENALTY[finding.severity], 0);
  const score = Math.max(0, 100 - penalty);

  return {
    score,
    grade: score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 70 ? 'C' : score >= 50 ? 'D' : 'F',
    counts,
    total: findings.length,
    filesScanned: diff.files.filter((file) => file.status !== 'deleted').length,
    filesSkipped,
    addedLines,
    elapsedMs,
  };
}

/** True when at least one finding is at or above the configured threshold. */
export function shouldFail(result: ScanResult, failOn: Severity | 'none' = 'high'): boolean {
  if (failOn === 'none') return false;
  const threshold = SEVERITY_RANK[failOn];
  return result.findings.some((finding) => SEVERITY_RANK[finding.severity] >= threshold);
}

export { SEVERITIES };
