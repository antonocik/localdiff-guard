import type { Finding, ScanResult, Severity } from '../types.js';
import { SEVERITIES } from '../types.js';
import { languageForPath } from '../util.js';

const ICONS: Record<Severity, string> = {
  critical: '🟥',
  high: '🟧',
  medium: '🟨',
  low: '🟦',
  info: '⬜',
};

const LABELS: Record<Severity, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  info: 'Info',
};

export interface MarkdownOptions {
  version?: string;
  includeHeader?: boolean;
}

export function formatMarkdown(result: ScanResult, options: MarkdownOptions = {}): string {
  const { summary } = result;
  const lines: string[] = [];

  if (options.includeHeader !== false) {
    lines.push('## 🛡️ LocalDiff Guard', '');
  }

  if (summary.total === 0) {
    lines.push(
      `✅ **No findings.** Risk score **${summary.score}/100 (${summary.grade})** across ${summary.filesScanned} files (${summary.addedLines} added lines).`,
      ''
    );
  } else {
    lines.push(
      `**Risk score: ${summary.score}/100 (${summary.grade})** — ${summary.total} finding${
        summary.total === 1 ? '' : 's'
      } across ${summary.filesScanned} files (${summary.addedLines} added lines).`,
      ''
    );

    lines.push('| Severity | Count |', '| --- | --- |');
    for (const severity of SEVERITIES) {
      const count = summary.counts[severity];
      if (count === 0) continue;
      lines.push(`| ${ICONS[severity]} ${LABELS[severity]} | ${count} |`);
    }
    lines.push('');

    for (const severity of SEVERITIES) {
      const group = result.findings.filter((finding) => finding.severity === severity);
      if (group.length === 0) continue;
      lines.push(`### ${ICONS[severity]} ${LABELS[severity]}`, '');
      for (const finding of group) lines.push(...renderFinding(finding));
    }
  }

  lines.push('<details>', '<summary>Scan details</summary>', '');
  lines.push(`- Compared: \`${result.range}\``);
  lines.push(`- Files scanned: ${summary.filesScanned} (${summary.filesSkipped} skipped by ignore rules)`);
  lines.push(`- Added lines: ${summary.addedLines}`);
  lines.push(`- Duration: ${summary.elapsedMs}ms`);
  if (options.version) lines.push(`- Generated locally by localdiff-guard ${options.version}`);
  if (result.warnings.length > 0) {
    lines.push('- Warnings:');
    for (const warning of result.warnings) lines.push(`  - ${warning}`);
  }
  lines.push('', '</details>', '');

  return lines.join('\n');
}

function renderFinding(finding: Finding): string[] {
  const location = finding.line ? `\`${finding.file}:${finding.line}\`` : `\`${finding.file}\``;
  const lines = [`#### ${finding.title} — ${location}`, '', `\`${finding.ruleId}\` · ${finding.message}`, ''];

  if (finding.snippet) {
    lines.push('```' + languageForPath(finding.file), finding.snippet, '```', '');
  }
  if (finding.fix) {
    lines.push(`**Suggested fix:** ${finding.fix}`, '');
  }
  if (finding.docs) {
    lines.push(`[Advisory](${finding.docs})`, '');
  }
  return lines;
}

export function formatPrComment(result: ScanResult, options: MarkdownOptions = {}): string {
  const body = formatMarkdown(result, options);
  return `${body}\n<sub>Local-first scan: the diff was analysed on the machine that produced it.</sub>\n`;
}
