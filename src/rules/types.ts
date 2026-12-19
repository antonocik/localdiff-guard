import type { Category, FileDiff, Severity } from '../types.js';

export interface RuleHit {
  message: string;
  /** Raw secret material; the scanner redacts it before it reaches any output. */
  secret?: string;
  fix?: string;
  severity?: Severity;
}

export interface Rule {
  id: string;
  title: string;
  severity: Severity;
  category: Category;
  /** Defaults to true. */
  enabled?: boolean;
  fix?: string;
  docs?: string;
  /** Glob list restricting which paths the rule applies to. */
  paths?: string[];
  /** Glob list of paths to skip. */
  excludePaths?: string[];
  matchLine?: (line: string, file: FileDiff) => RuleHit | null;
  matchFile?: (file: FileDiff) => RuleHit | null;
}
