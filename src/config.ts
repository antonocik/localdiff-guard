import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { SEVERITIES, type Severity } from './types.js';
import { matchGlob } from './util.js';

export interface RuleSetting {
  enabled?: boolean;
  severity?: Severity;
}

export interface AllowEntry {
  rule: string;
  path?: string;
  /** Plain substring or /regex/ matched against the finding message. */
  match?: string;
  reason?: string;
}

export interface LlmConfig {
  enabled: boolean;
  model: string;
  endpoint: string;
  allowRemote: boolean;
  timeoutMs: number;
}

export interface GuardConfig {
  failOn: Severity | 'none';
  ignore: string[];
  rules: Record<string, RuleSetting>;
  allowlist: AllowEntry[];
  llm: LlmConfig;
  maxFindings: number;
  includeUntracked: boolean;
}

export class ConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ConfigError';
  }
}

export const DEFAULT_IGNORE = [
  'node_modules/**',
  '**/node_modules/**',
  'dist/**',
  '**/dist/**',
  'build/**',
  '**/build/**',
  'coverage/**',
  '**/coverage/**',
  '.git/**',
  '**/*.min.js',
  '**/*.min.css',
  '**/*.map',
  '**/*.snap',
  '**/package-lock.json',
  '**/yarn.lock',
  '**/pnpm-lock.yaml',
  '**/poetry.lock',
  '**/Cargo.lock',
  '**/composer.lock',
  '**/go.sum',
  '**/vendor/**',
];

export const DEFAULT_CONFIG: GuardConfig = {
  failOn: 'high',
  ignore: [],
  rules: {},
  allowlist: [],
  llm: {
    enabled: false,
    model: 'qwen2.5-coder:7b',
    endpoint: 'http://127.0.0.1:11434',
    allowRemote: false,
    timeoutMs: 90_000,
  },
  maxFindings: 200,
  includeUntracked: true,
};

const CONFIG_FILENAMES = ['.localdiff.json', '.localdiffguard.json', 'localdiff.config.json'];

export interface LoadedConfig {
  config: GuardConfig;
  source?: string;
}

export function loadConfig(cwd: string, explicitPath?: string): LoadedConfig {
  const candidates = explicitPath
    ? [explicitPath]
    : CONFIG_FILENAMES.map((name) => join(cwd, name));

  for (const candidate of candidates) {
    if (!existsSync(candidate)) {
      if (explicitPath) throw new ConfigError(`Config file not found: ${explicitPath}`);
      continue;
    }
    return { config: normalizeConfig(readJson(candidate), candidate), source: candidate };
  }

  const packageJson = join(cwd, 'package.json');
  if (existsSync(packageJson)) {
    try {
      const parsed = JSON.parse(readFileSync(packageJson, 'utf8')) as Record<string, unknown>;
      if (parsed.localdiff && typeof parsed.localdiff === 'object') {
        return {
          config: normalizeConfig(parsed.localdiff as Record<string, unknown>, packageJson),
          source: `${packageJson}#localdiff`,
        };
      }
    } catch {
      /* ignore malformed package.json, git level problems surface elsewhere */
    }
  }

  return { config: { ...DEFAULT_CONFIG } };
}

function readJson(path: string): Record<string, unknown> {
  let raw: string;
  try {
    raw = readFileSync(path, 'utf8');
  } catch (error) {
    throw new ConfigError(`Cannot read ${path}: ${(error as Error).message}`);
  }
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new ConfigError(`Config root must be a JSON object: ${path}`);
    }
    return parsed as Record<string, unknown>;
  } catch (error) {
    if (error instanceof ConfigError) throw error;
    throw new ConfigError(`Invalid JSON in ${path}: ${(error as Error).message}`);
  }
}

export function normalizeConfig(raw: Record<string, unknown>, source = 'config'): GuardConfig {
  const config: GuardConfig = {
    ...DEFAULT_CONFIG,
    ignore: [...DEFAULT_CONFIG.ignore],
    rules: {},
    allowlist: [],
    llm: { ...DEFAULT_CONFIG.llm },
  };

  if (raw.failOn !== undefined) {
    const value = String(raw.failOn).toLowerCase();
    if (value !== 'none' && !isSeverity(value)) {
      throw new ConfigError(
        `${source}: failOn must be one of ${SEVERITIES.join(', ')} or "none" (got "${raw.failOn}")`
      );
    }
    config.failOn = value as Severity | 'none';
  }

  if (raw.ignore !== undefined) {
    config.ignore = [...DEFAULT_CONFIG.ignore, ...toStringArray(raw.ignore, `${source}: ignore`)];
  }

  if (raw.maxFindings !== undefined) {
    const value = Number(raw.maxFindings);
    if (!Number.isFinite(value) || value <= 0) {
      throw new ConfigError(`${source}: maxFindings must be a positive number`);
    }
    config.maxFindings = Math.floor(value);
  }

  if (raw.includeUntracked !== undefined) {
    config.includeUntracked = Boolean(raw.includeUntracked);
  }

  if (raw.rules !== undefined) {
    if (typeof raw.rules !== 'object' || raw.rules === null) {
      throw new ConfigError(`${source}: rules must be an object keyed by rule id`);
    }
    for (const [ruleId, setting] of Object.entries(raw.rules as Record<string, unknown>)) {
      if (typeof setting === 'boolean') {
        config.rules[ruleId] = { enabled: setting };
        continue;
      }
      if (typeof setting !== 'object' || setting === null) {
        throw new ConfigError(`${source}: rules.${ruleId} must be an object or boolean`);
      }
      const entry = setting as Record<string, unknown>;
      const ruleSetting: RuleSetting = {};
      if (entry.enabled !== undefined) ruleSetting.enabled = Boolean(entry.enabled);
      if (entry.severity !== undefined) {
        const severity = String(entry.severity).toLowerCase();
        if (!isSeverity(severity)) {
          throw new ConfigError(
            `${source}: rules.${ruleId}.severity must be one of ${SEVERITIES.join(', ')}`
          );
        }
        ruleSetting.severity = severity;
      }
      config.rules[ruleId] = ruleSetting;
    }
  }

  if (raw.allowlist !== undefined) {
    if (!Array.isArray(raw.allowlist)) {
      throw new ConfigError(`${source}: allowlist must be an array`);
    }
    config.allowlist = raw.allowlist.map((entry, index) => {
      if (typeof entry !== 'object' || entry === null) {
        throw new ConfigError(`${source}: allowlist[${index}] must be an object`);
      }
      const item = entry as Record<string, unknown>;
      if (typeof item.rule !== 'string') {
        throw new ConfigError(`${source}: allowlist[${index}].rule is required`);
      }
      return {
        rule: item.rule,
        path: typeof item.path === 'string' ? item.path : undefined,
        match: typeof item.match === 'string' ? item.match : undefined,
        reason: typeof item.reason === 'string' ? item.reason : undefined,
      };
    });
  }

  if (raw.llm !== undefined) {
    if (typeof raw.llm !== 'object' || raw.llm === null) {
      throw new ConfigError(`${source}: llm must be an object`);
    }
    const llm = raw.llm as Record<string, unknown>;
    if (llm.enabled !== undefined) config.llm.enabled = Boolean(llm.enabled);
    if (llm.model !== undefined) config.llm.model = String(llm.model);
    if (llm.endpoint !== undefined) config.llm.endpoint = String(llm.endpoint);
    if (llm.allowRemote !== undefined) config.llm.allowRemote = Boolean(llm.allowRemote);
    if (llm.timeoutMs !== undefined) config.llm.timeoutMs = Number(llm.timeoutMs);
  }

  return config;
}

function toStringArray(value: unknown, label: string): string[] {
  if (!Array.isArray(value)) throw new ConfigError(`${label} must be an array of globs`);
  return value.map((item) => {
    if (typeof item !== 'string') throw new ConfigError(`${label} must contain only strings`);
    return item;
  });
}

export function isSeverity(value: string): value is Severity {
  return (SEVERITIES as readonly string[]).includes(value);
}

export function isIgnored(path: string, config: GuardConfig): boolean {
  return config.ignore.some((pattern) => matchGlob(path, pattern));
}

export function isAllowlisted(
  finding: { ruleId: string; file: string; message: string },
  config: GuardConfig
): boolean {
  return config.allowlist.some((entry) => {
    if (entry.rule !== finding.ruleId) return false;
    if (entry.path && !matchGlob(finding.file, entry.path)) return false;
    if (entry.match) {
      if (entry.match.startsWith('/') && entry.match.endsWith('/') && entry.match.length > 2) {
        const body = entry.match.slice(1, -1);
        try {
          if (!new RegExp(body).test(finding.message)) return false;
        } catch {
          return false;
        }
      } else if (!finding.message.includes(entry.match)) {
        return false;
      }
    }
    return true;
  });
}
