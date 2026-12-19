export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;
export type Severity = (typeof SEVERITIES)[number];

export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

export const SEVERITY_PENALTY: Record<Severity, number> = {
  critical: 25,
  high: 12,
  medium: 5,
  low: 1,
  info: 0,
};

export type Category = 'secret' | 'security' | 'dependency' | 'style' | 'review';

export interface AddedLine {
  /** Line number in the post-image of the file. */
  line: number;
  text: string;
}

export type FileStatus = 'added' | 'modified' | 'deleted' | 'renamed' | 'binary';

export interface FileDiff {
  path: string;
  oldPath?: string;
  status: FileStatus;
  addedLines: AddedLine[];
  addedCount: number;
  removedCount: number;
}

export interface DiffSet {
  /** Human readable description of what was compared, e.g. "staged" or "main...HEAD". */
  range: string;
  files: FileDiff[];
}

export interface Finding {
  ruleId: string;
  title: string;
  severity: Severity;
  category: Category;
  file: string;
  line?: number;
  message: string;
  /** Redacted excerpt of the offending line. Never contains raw secret material. */
  snippet?: string;
  fix?: string;
  docs?: string;
}

export interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

export interface Summary {
  score: number;
  grade: string;
  counts: SeverityCounts;
  total: number;
  filesScanned: number;
  filesSkipped: number;
  addedLines: number;
  elapsedMs: number;
}

export interface ScannedFile {
  path: string;
  status: FileStatus;
  addedCount: number;
  removedCount: number;
}

export interface ScanResult {
  range: string;
  findings: Finding[];
  summary: Summary;
  /** File level summary only: raw diff content is never copied into reports. */
  files: ScannedFile[];
  warnings: string[];
  /** Threshold that decides the exit code. */
  failOn: Severity | 'none';
}
