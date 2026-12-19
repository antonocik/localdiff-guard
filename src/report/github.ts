import type { ScanResult, Severity } from '../types.js';

const COMMAND: Record<Severity, 'error' | 'warning' | 'notice'> = {
  critical: 'error',
  high: 'error',
  medium: 'warning',
  low: 'notice',
  info: 'notice',
};

function escapeData(value: string): string {
  return value.replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
}

function escapeProperty(value: string): string {
  return escapeData(value).replace(/:/g, '%3A').replace(/,/g, '%2C');
}

/** GitHub Actions workflow commands: inline annotations without any extra dependency. */
export function formatGitHubAnnotations(result: ScanResult): string {
  return result.findings
    .map((finding) => {
      const properties = [`file=${escapeProperty(finding.file)}`];
      if (finding.line) properties.push(`line=${finding.line}`);
      properties.push(`title=${escapeProperty(`localdiff-guard: ${finding.ruleId}`)}`);
      const message = `${finding.title}. ${finding.message}${finding.fix ? ` Fix: ${finding.fix}` : ''}`;
      return `::${COMMAND[finding.severity]} ${properties.join(',')}::${escapeData(message)}`;
    })
    .join('\n');
}
