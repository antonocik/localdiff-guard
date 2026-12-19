import type { Finding, ScanResult, Severity } from '../types.js';

const LEVEL: Record<Severity, 'error' | 'warning' | 'note'> = {
  critical: 'error',
  high: 'error',
  medium: 'warning',
  low: 'note',
  info: 'note',
};

const SECURITY_SEVERITY: Record<Severity, string> = {
  critical: '9.5',
  high: '8.0',
  medium: '5.5',
  low: '2.5',
  info: '0.0',
};

export interface SarifOptions {
  version?: string;
  informationUri?: string;
}

export function formatSarif(result: ScanResult, options: SarifOptions = {}): string {
  const rules = new Map<string, Finding>();
  for (const finding of result.findings) {
    if (!rules.has(finding.ruleId)) rules.set(finding.ruleId, finding);
  }

  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'localdiff-guard',
            version: options.version ?? '0.0.0',
            informationUri: options.informationUri ?? 'https://github.com/localdiff-guard/localdiff-guard',
            rules: [...rules.values()].map((finding) => ({
              id: finding.ruleId,
              name: finding.title.replace(/\W+/g, ''),
              shortDescription: { text: finding.title },
              fullDescription: { text: finding.message },
              defaultConfiguration: { level: LEVEL[finding.severity] },
              properties: {
                tags: ['security', finding.category],
                'security-severity': SECURITY_SEVERITY[finding.severity],
              },
            })),
          },
        },
        results: result.findings.map((finding) => ({
          ruleId: finding.ruleId,
          level: LEVEL[finding.severity],
          message: { text: `${finding.message}${finding.fix ? ` Fix: ${finding.fix}` : ''}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: finding.file, uriBaseId: '%SRCROOT%' },
                region: { startLine: finding.line ?? 1, startColumn: 1 },
              },
            },
          ],
          properties: { severity: finding.severity, category: finding.category },
        })),
        properties: {
          riskScore: result.summary.score,
          grade: result.summary.grade,
          compared: result.range,
        },
      },
    ],
  };

  return `${JSON.stringify(sarif, null, 2)}\n`;
}
