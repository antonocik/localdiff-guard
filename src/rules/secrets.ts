import type { Severity } from '../types.js';
import { shannonEntropy } from '../util.js';
import type { Rule, RuleHit } from './types.js';

const ROTATE_HINT =
  'Revoke and rotate the credential now, then load it from an environment variable or secret manager. ' +
  'If it was already pushed, rewrite history and treat it as public.';

interface PatternRuleOptions {
  severity: Severity;
  pattern: RegExp;
  message: string;
  /** Capture group holding the secret. Defaults to group 1 when present, else the whole match. */
  group?: number;
  fix?: string;
  paths?: string[];
  excludePaths?: string[];
}

function patternRule(id: string, title: string, options: PatternRuleOptions): Rule {
  return {
    id,
    title,
    severity: options.severity,
    category: 'secret',
    fix: options.fix ?? ROTATE_HINT,
    paths: options.paths,
    excludePaths: options.excludePaths,
    matchLine(line) {
      const match = options.pattern.exec(line);
      if (!match) return null;
      const secret = match[options.group ?? 1] ?? match[0];
      if (!secret || secret.trim().length === 0) return null;
      if (looksLikePlaceholder(secret) || isEnvReference(line)) return null;
      return { message: options.message, secret: secret.trim() };
    },
  };
}

const PLACEHOLDER_PATTERNS = [
  /^(?:x{3,}|\*{3,}|\.{3,}|-{3,}|_{3,})$/i,
  /^(?:changeme|change_me|replace_?me|your[_-]|placeholder|example|sample|dummy|fake|test|redacted|todo|fixme|insert[_-]?)/i,
  /^(?:null|none|undefined|true|false|n\/a|na|secret|password|token|api[_-]?key)$/i,
  /(?:your|my)[-_]?(?:api|secret|access)?[-_]?(?:key|token|password)/i,
  /^(?:<.*>|\$\{.*\}|\{\{.*\}\}|%.*%|\[.*\])$/,
];

export function looksLikePlaceholder(value: string): boolean {
  const trimmed = value.trim();
  if (trimmed.length < 8) return true;
  if (PLACEHOLDER_PATTERNS.some((pattern) => pattern.test(trimmed))) return true;
  if (trimmed.includes('${') || trimmed.includes('{{') || trimmed.includes('%s')) return true;
  if (/^(.)\1+$/.test(trimmed)) return true;
  return false;
}

/** Lines that read a value from the environment or a template engine are not leaks. */
function isEnvReference(line: string): boolean {
  return /(?:process\.env|os\.environ|os\.getenv|System\.getenv|ENV\[|getenv\(|import\.meta\.env|\$\{\{\s*secrets|vault:|op:\/\/|ssm:)/i.test(
    line
  );
}

export const secretRules: Rule[] = [
  patternRule('secret/aws-access-key-id', 'AWS access key ID', {
    severity: 'critical',
    pattern: /\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[0-9A-Z]{16}\b/,
    message: 'A hardcoded AWS access key ID was added.',
    fix: `${ROTATE_HINT} Prefer an IAM role or AWS_PROFILE over static keys.`,
  }),
  patternRule('secret/aws-secret-access-key', 'AWS secret access key', {
    severity: 'critical',
    pattern:
      /(?:aws[_-]?secret[_-]?(?:access[_-]?)?key|AWS_SECRET_ACCESS_KEY)\s*[:=]\s*['"]?([A-Za-z0-9/+=]{40})['"]?/i,
    message: 'A hardcoded AWS secret access key was added.',
  }),
  patternRule('secret/github-token', 'GitHub token', {
    severity: 'critical',
    pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{50,255})\b/,
    message: 'A hardcoded GitHub token was added.',
    fix: `${ROTATE_HINT} Use GITHUB_TOKEN or a GitHub App installation token instead.`,
  }),
  patternRule('secret/gitlab-token', 'GitLab token', {
    severity: 'critical',
    pattern: /\bglpat-[A-Za-z0-9_-]{20,}\b/,
    message: 'A hardcoded GitLab personal access token was added.',
  }),
  patternRule('secret/slack-token', 'Slack token', {
    severity: 'critical',
    pattern: /\bxox[abposr]-[A-Za-z0-9-]{10,}\b/,
    message: 'A hardcoded Slack token was added.',
  }),
  patternRule('secret/slack-webhook', 'Slack webhook URL', {
    severity: 'high',
    pattern: /https:\/\/hooks\.slack\.com\/services\/T[A-Za-z0-9_]+\/B[A-Za-z0-9_]+\/[A-Za-z0-9_]+/,
    message: 'A Slack incoming webhook URL was added.',
  }),
  patternRule('secret/stripe-key', 'Stripe secret key', {
    severity: 'critical',
    pattern: /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/,
    message: 'A Stripe live secret key was added.',
  }),
  patternRule('secret/openai-key', 'OpenAI API key', {
    severity: 'critical',
    pattern: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}\b/,
    message: 'An OpenAI API key was added.',
  }),
  patternRule('secret/anthropic-key', 'Anthropic API key', {
    severity: 'critical',
    pattern: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/,
    message: 'An Anthropic API key was added.',
  }),
  patternRule('secret/google-api-key', 'Google API key', {
    severity: 'high',
    pattern: /\bAIza[0-9A-Za-z_-]{35}\b/,
    message: 'A Google API key was added.',
  }),
  patternRule('secret/npm-token', 'npm token', {
    severity: 'critical',
    pattern: /\bnpm_[A-Za-z0-9]{36}\b/,
    message: 'An npm access token was added.',
  }),
  patternRule('secret/sendgrid-key', 'SendGrid API key', {
    severity: 'critical',
    pattern: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/,
    message: 'A SendGrid API key was added.',
  }),
  patternRule('secret/digitalocean-token', 'DigitalOcean token', {
    severity: 'critical',
    pattern: /\bdop_v1_[a-f0-9]{64}\b/,
    message: 'A DigitalOcean personal access token was added.',
  }),
  patternRule('secret/terraform-cloud-token', 'Terraform Cloud token', {
    severity: 'critical',
    pattern: /\b[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_-]{60,}\b/,
    message: 'A Terraform Cloud API token was added.',
  }),
  patternRule('secret/azure-storage-key', 'Azure Storage account key', {
    severity: 'critical',
    pattern: /AccountKey=([A-Za-z0-9+/=]{60,})/,
    message: 'An Azure Storage account key was added.',
  }),
  patternRule('secret/private-key-block', 'Private key material', {
    severity: 'critical',
    pattern: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/,
    message: 'A private key block was added to the repository.',
    fix:
      'Remove the key from the diff, rotate it, and store it outside the repository. ' +
      'Commit a public key or a reference to a secret store instead.',
  }),
  patternRule('secret/jwt', 'JSON Web Token', {
    severity: 'medium',
    pattern: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/,
    message: 'A literal JWT was added; tokens usually belong in runtime configuration.',
    fix: 'Load the token at runtime and keep it out of the repository. Rotate it if it was a real credential.',
  }),
  patternRule('secret/database-url', 'Database URL with password', {
    severity: 'high',
    pattern:
      /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql):\/\/[^\s:@/'"]+:([^\s@/'"]{3,})@/i,
    message: 'A database connection string with an inline password was added.',
    fix: 'Read the connection string from an environment variable and rotate the password.',
  }),
  patternRule('secret/url-token', 'Credential in URL query string', {
    severity: 'medium',
    pattern: /[?&](?:token|api_?key|access_?token|auth|password|secret|sig)=([^&\s"'#]{12,})/i,
    message: 'A credential appears in a URL query string.',
    fix: 'Pass credentials in a header and load them from configuration.',
  }),
  {
    id: 'secret/high-entropy-string',
    title: 'High-entropy string assigned to a secret-looking name',
    severity: 'high',
    category: 'secret',
    fix: ROTATE_HINT,
    matchLine(line) {
      const assignment =
        /(?:api[_-]?key|apikey|secret|token|passwd|password|pwd|credential|private[_-]?key|access[_-]?key|client[_-]?secret|auth[_-]?token)\w*\s*[:=]\s*['"`]([^'"`\s]{16,})['"`]/i.exec(
          line
        );
      if (!assignment) return null;
      const value = assignment[1]!;
      if (looksLikePlaceholder(value) || isEnvReference(line)) return null;
      if (/^[a-z0-9_/-]+$/i.test(value) && !/\d/.test(value)) return null;
      const entropy = shannonEntropy(value);
      if (entropy < 3.6) return null;
      const hit: RuleHit = {
        message: `A string with ${entropy.toFixed(1)} bits/char entropy is assigned to a secret-like name.`,
        secret: value,
        severity: entropy >= 4.4 ? 'high' : 'medium',
      };
      return hit;
    },
  },
  {
    id: 'secret/aws-credentials-file',
    title: 'AWS credentials file committed',
    severity: 'critical',
    category: 'secret',
    fix: 'Remove the file from git history and rotate every key it contained.',
    matchFile(file) {
      if (!/(^|\/)\.aws\/credentials$/.test(file.path)) return null;
      return { message: 'A file that stores AWS credentials was added to the repository.' };
    },
  },
];
