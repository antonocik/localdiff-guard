import type { Finding, ScanResult, Severity } from '../types.js';
import { SEVERITIES } from '../types.js';

const ANSI: Record<Severity, string> = {
  critical: '\u001b[1;91m',
  high: '\u001b[91m',
  medium: '\u001b[93m',
  low: '\u001b[96m',
  info: '\u001b[90m',
};
const BOLD = '\u001b[1m';
const DIM = '\u001b[2m';
const RESET = '\u001b[0m';
const GREEN = '\u001b[92m';
const RED = '\u001b[91m';

export interface TerminalOptions {
  color?: boolean;
  showFixes?: boolean;
}

export function formatTerminal(result: ScanResult, options: TerminalOptions = {}): string {
  const color = options.color ?? false;
  const paint = (text: string, code: string): string => (color ? `${code}${text}${RESET}` : text);
  const lines: string[] = [];

  lines.push(
    `${paint('localdiff-guard', BOLD)} ${paint(`· ${result.range}`, DIM)}`
  );
  lines.push('');

  if (result.findings.length === 0) {
    lines.push(`  ${paint('✔ no findings', GREEN)} ${paint(`(${result.summary.filesScanned} files, ${result.summary.addedLines} added lines)`, DIM)}`);
  } else {
    let currentFile: string | undefined;
    for (const finding of result.findings) {
      if (finding.file !== currentFile) {
        if (currentFile !== undefined) lines.push('');
        lines.push(`  ${paint(finding.file, BOLD)}`);
        currentFile = finding.file;
      }
      lines.push(...renderFinding(finding, paint, options.showFixes ?? true));
    }
  }

  lines.push('');
  lines.push(paint('─'.repeat(64), DIM));

  const counts = SEVERITIES.filter((severity) => result.summary.counts[severity] > 0)
    .map((severity) => paint(`${result.summary.counts[severity]} ${severity}`, ANSI[severity]))
    .join(paint(' · ', DIM));
  if (counts) lines.push(`  ${counts}`);

  const { score, grade } = result.summary;
  const scoreColor = score >= 90 ? GREEN : score >= 70 ? ANSI.medium : RED;
  lines.push(
    `  ${paint(`risk score ${score}/100 (${grade})`, scoreColor)} ${paint(
      `· ${result.summary.filesScanned} files · ${result.summary.addedLines} added lines · ${result.summary.elapsedMs}ms`,
      DIM
    )}`
  );

  if (result.summary.filesSkipped > 0) {
    lines.push(`  ${paint(`${result.summary.filesSkipped} files skipped by ignore rules`, DIM)}`);
  }

  for (const warning of result.warnings) {
    lines.push(`  ${paint(`! ${warning}`, ANSI.medium)}`);
  }

  return lines.join('\n');
}

function renderFinding(
  finding: Finding,
  paint: (text: string, code: string) => string,
  showFixes: boolean
): string[] {
  const location = finding.line ? `${finding.line}` : '-';
  const badge = paint(finding.severity.toUpperCase().padEnd(8), ANSI[finding.severity]);
  const lines = [
    `    ${location.padStart(5)}  ${badge} ${paint(finding.ruleId, DIM)}  ${finding.title}`,
  ];
  lines.push(`           ${finding.message}`);
  if (finding.snippet) {
    lines.push(`           ${paint(`| ${finding.snippet}`, DIM)}`);
  }
  if (showFixes && finding.fix) {
    lines.push(`           ${paint(`fix: ${finding.fix}`, DIM)}`);
  }
  return lines;
}

export function formatTerminalCompact(result: ScanResult): string {
  return result.findings
    .map((finding) => `${finding.file}:${finding.line ?? 0} ${finding.severity} ${finding.ruleId}`)
    .join('\n');
}
