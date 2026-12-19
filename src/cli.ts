import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { boolFlag, parseArgs, stringFlag } from './args.js';
import { ConfigError, isSeverity } from './config.js';
import { GitError, isGitRepo } from './git.js';
import { hookStatus, installHook, uninstallHook } from './hook.js';
import { formatGitHubAnnotations } from './report/github.js';
import { formatMarkdown } from './report/markdown.js';
import { formatSarif } from './report/sarif.js';
import { formatTerminal, formatTerminalCompact } from './report/terminal.js';
import { allRules } from './rules/index.js';
import { scan, shouldFail } from './scan.js';
import type { ScanResult, Severity } from './types.js';
import { version } from './version.js';

const FORMATS = ['terminal', 'markdown', 'json', 'sarif', 'github'] as const;
type OutputFormat = (typeof FORMATS)[number];

const EXIT_OK = 0;
const EXIT_FINDINGS = 1;
const EXIT_ERROR = 2;

// Piping into `head` closes stdout early; that is not an error worth a stack trace.
for (const stream of [process.stdout, process.stderr]) {
  stream.on('error', (error: NodeJS.ErrnoException) => {
    if (error.code === 'EPIPE') process.exit(process.exitCode ?? 0);
    throw error;
  });
}

const HELP = `localdiff-guard ${version()} — local-first guard for git diffs and pull requests

Usage
  localdiff-guard [scan] [range] [options]     scan the working tree, the index or a range
  localdiff-guard hook install|uninstall|status
  localdiff-guard rules [--json]               list detection rules
  localdiff-guard init [--force]               write a starter .localdiff.json
  localdiff-guard version

Scan options
  --staged                 scan only what is staged (what a commit would contain)
  --stdin                  read a unified diff from standard input instead of git
  --range <rev>            scan a git range, e.g. main...HEAD or HEAD~1..HEAD
  --base <ref>             scan everything since the merge-base with <ref>
  --no-untracked           ignore untracked files
  --format <fmt>           terminal | markdown | json | sarif | github  (default: terminal)
  --output <file>          also write the report to a file
  --fail-on <severity>     critical | high | medium | low | info | none  (default: high)
  --config <file>          explicit config file (default: .localdiff.json)
  --max-findings <n>       cap the number of reported findings (default: 200)
  --online                 query OSV.dev for newly added dependencies (opt-in network call)
  --llm                    review the diff with a local Ollama model (loopback only)
  --model <name>           Ollama model to use
  --endpoint <url>         Ollama endpoint (default: http://127.0.0.1:11434)
  --allow-remote-llm       allow a non-loopback LLM endpoint
  --cwd <dir>              run as if started in <dir>
  --no-color               disable ANSI colours
  --quiet                  only print findings
  -h, --help               show this help
  -v, --version            print the version

Exit codes
  0  clean (or below --fail-on)     1  findings at or above --fail-on     2  error

Examples
  localdiff-guard --staged
  localdiff-guard main...HEAD --format markdown --output guard-report.md
  localdiff-guard scan --staged --fail-on critical
  localdiff-guard hook install
`;

export interface RunOptions {
  stdout?: (text: string) => void;
  stderr?: (text: string) => void;
  isTTY?: boolean;
}

export async function run(argv: string[], options: RunOptions = {}): Promise<number> {
  const stdout = options.stdout ?? ((text: string) => process.stdout.write(`${text}\n`));
  const stderr = options.stderr ?? ((text: string) => process.stderr.write(`${text}\n`));

  const parsed = parseArgs(argv);

  if (parsed.errors.length > 0) {
    for (const error of parsed.errors) stderr(`localdiff-guard: ${error}`);
    stderr('Run "localdiff-guard --help" for usage.');
    return EXIT_ERROR;
  }

  if (boolFlag(parsed.flags, 'help') || parsed.command === 'help') {
    stdout(HELP);
    return EXIT_OK;
  }
  if (boolFlag(parsed.flags, 'version') || parsed.command === 'version') {
    stdout(version());
    return EXIT_OK;
  }

  const cwd = resolve(stringFlag(parsed.flags, 'cwd') ?? process.cwd());

  try {
    switch (parsed.command) {
      case 'scan':
        return await runScan(parsed.positionals, parsed.flags, cwd, stdout, stderr, options);
      case 'hook':
        return runHook(parsed.subcommand ?? 'status', parsed.flags, cwd, stdout, stderr);
      case 'rules':
        return runRules(parsed.flags, stdout);
      case 'init':
        return runInit(parsed.flags, cwd, stdout, stderr);
      default:
        stderr(`localdiff-guard: unknown command "${parsed.command}"`);
        return EXIT_ERROR;
    }
  } catch (error) {
    if (error instanceof ConfigError || error instanceof GitError) {
      stderr(`localdiff-guard: ${error.message}`);
      return EXIT_ERROR;
    }
    throw error;
  }
}

async function runScan(
  positionals: string[],
  flags: Record<string, string | boolean>,
  cwd: string,
  stdout: (text: string) => void,
  stderr: (text: string) => void,
  options: RunOptions
): Promise<number> {
  const format = (stringFlag(flags, 'format') ?? 'terminal').toLowerCase();
  if (!(FORMATS as readonly string[]).includes(format)) {
    stderr(`localdiff-guard: unknown format "${format}" (expected ${FORMATS.join(', ')})`);
    return EXIT_ERROR;
  }

  const failOnRaw = stringFlag(flags, 'fail-on');
  if (failOnRaw !== undefined && failOnRaw !== 'none' && !isSeverity(failOnRaw.toLowerCase())) {
    stderr(`localdiff-guard: invalid --fail-on "${failOnRaw}"`);
    return EXIT_ERROR;
  }

  const maxFindingsRaw = stringFlag(flags, 'max-findings');
  const maxFindings = maxFindingsRaw === undefined ? undefined : Number(maxFindingsRaw);
  if (maxFindings !== undefined && (!Number.isFinite(maxFindings) || maxFindings <= 0)) {
    stderr(`localdiff-guard: invalid --max-findings "${maxFindingsRaw}"`);
    return EXIT_ERROR;
  }

  const range = stringFlag(flags, 'range') ?? positionals[0];
  if (positionals.length > 1) {
    stderr(`localdiff-guard: unexpected argument "${positionals[1]}"`);
    return EXIT_ERROR;
  }

  const staged = boolFlag(flags, 'staged');
  const base = stringFlag(flags, 'base');
  const useLlm = boolFlag(flags, 'llm');
  const useStdin = boolFlag(flags, 'stdin');

  if (!useStdin && !isGitRepo(cwd)) {
    stderr(`localdiff-guard: ${cwd} is not a git repository (or git is not installed)`);
    return EXIT_ERROR;
  }

  let diffText: string | undefined;
  if (useStdin) {
    try {
      diffText = readFileSync(0, 'utf8');
    } catch (error) {
      stderr(`localdiff-guard: could not read the diff from stdin: ${(error as Error).message}`);
      return EXIT_ERROR;
    }
  }

  const result = await scan({
    cwd,
    staged,
    range,
    base,
    diffText,
    rangeLabel: useStdin ? 'stdin' : undefined,
    configPath: stringFlag(flags, 'config'),
    includeUntracked: boolFlag(flags, 'untracked', true),
    online: boolFlag(flags, 'online'),
    llm: useLlm,
    maxFindings,
    failOn: failOnRaw ? (failOnRaw === 'none' ? 'none' : (failOnRaw.toLowerCase() as Severity)) : undefined,
    ...(useLlm
      ? {
          config: {
            llm: {
              enabled: true,
              model: stringFlag(flags, 'model') ?? 'qwen2.5-coder:7b',
              endpoint: stringFlag(flags, 'endpoint') ?? 'http://127.0.0.1:11434',
              allowRemote: boolFlag(flags, 'allow-remote-llm'),
              timeoutMs: 90_000,
            },
          },
        }
      : {}),
  });

  const color = boolFlag(
    flags,
    'color',
    options.isTTY ?? (process.stdout.isTTY === true && !process.env.NO_COLOR)
  );
  const quiet = boolFlag(flags, 'quiet');

  const rendered = render(result, format as OutputFormat, { color, quiet });
  if (rendered) stdout(rendered);

  const outputPath = stringFlag(flags, 'output');
  if (outputPath) {
    const target = resolve(cwd, outputPath);
    mkdirSync(dirname(target), { recursive: true });
    const fileContent = format === 'terminal' ? `${render(result, 'markdown', { color: false, quiet: false })}\n` : `${rendered}\n`;
    writeFileSync(target, fileContent, 'utf8');
    stdout(`localdiff-guard: report written to ${target}`);
  }

  if (format === 'markdown' && process.env.GITHUB_STEP_SUMMARY) {
    try {
      appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${rendered}\n`, 'utf8');
    } catch {
      /* the summary file is best effort */
    }
  }

  return shouldFail(result, result.failOn) ? EXIT_FINDINGS : EXIT_OK;
}

function render(
  result: ScanResult,
  format: OutputFormat,
  options: { color: boolean; quiet: boolean }
): string {
  switch (format) {
    case 'json':
      return JSON.stringify(result, null, 2);
    case 'markdown':
      return formatMarkdown(result, { version: version() });
    case 'sarif':
      return formatSarif(result, { version: version() });
    case 'github':
      return formatGitHubAnnotations(result);
    default:
      if (options.quiet) {
        if (result.findings.length === 0) return '';
        return formatTerminalCompact(result);
      }
      return formatTerminal(result, { color: options.color });
  }
}

function runHook(
  subcommand: string,
  flags: Record<string, string | boolean>,
  cwd: string,
  stdout: (text: string) => void,
  stderr: (text: string) => void
): number {
  if (!isGitRepo(cwd)) {
    stderr(`localdiff-guard: ${cwd} is not a git repository`);
    return EXIT_ERROR;
  }

  const failOnRaw = stringFlag(flags, 'fail-on') ?? 'high';
  if (failOnRaw !== 'none' && !isSeverity(failOnRaw)) {
    stderr(`localdiff-guard: invalid --fail-on "${failOnRaw}"`);
    return EXIT_ERROR;
  }

  switch (subcommand) {
    case 'install': {
      const result = installHook(cwd, {
        force: boolFlag(flags, 'force'),
        failOn: failOnRaw as Severity | 'none',
      });
      stdout(result.message);
      return result.managed ? EXIT_OK : EXIT_ERROR;
    }
    case 'uninstall': {
      const before = hookStatus(cwd);
      if (before.exists && !before.managed) {
        stdout(`Refusing to delete ${before.path}: it was not created by localdiff-guard.`);
        return EXIT_ERROR;
      }
      const result = uninstallHook(cwd);
      stdout(result.message);
      return EXIT_OK;
    }
    case 'status': {
      const status = hookStatus(cwd);
      if (!status.exists) {
        stdout(`No pre-commit hook at ${status.path}`);
        return EXIT_OK;
      }
      stdout(
        status.managed
          ? `localdiff-guard hook installed at ${status.path}`
          : `${status.path} exists but is not managed by localdiff-guard`
      );
      return EXIT_OK;
    }
    default:
      stderr(`localdiff-guard: unknown hook subcommand "${subcommand}" (install|uninstall|status)`);
      return EXIT_ERROR;
  }
}

function runRules(flags: Record<string, string | boolean>, stdout: (text: string) => void): number {
  if (boolFlag(flags, 'json')) {
    stdout(
      JSON.stringify(
        allRules.map((rule) => ({
          id: rule.id,
          title: rule.title,
          severity: rule.severity,
          category: rule.category,
          enabled: rule.enabled !== false,
          fix: rule.fix,
        })),
        null,
        2
      )
    );
    return EXIT_OK;
  }

  const byCategory = new Map<string, typeof allRules>();
  for (const rule of allRules) {
    const list = byCategory.get(rule.category) ?? [];
    list.push(rule);
    byCategory.set(rule.category, list);
  }

  for (const [category, rules] of [...byCategory.entries()].sort()) {
    stdout(`${category} (${rules.length})`);
    for (const rule of rules) {
      stdout(`  ${rule.severity.padEnd(9)} ${rule.id.padEnd(38)} ${rule.title}`);
    }
    stdout('');
  }
  stdout(`${allRules.length} rules. Override any of them under "rules" in .localdiff.json.`);
  return EXIT_OK;
}

function runInit(
  flags: Record<string, string | boolean>,
  cwd: string,
  stdout: (text: string) => void,
  stderr: (text: string) => void
): number {
  const target = resolve(cwd, stringFlag(flags, 'config') ?? '.localdiff.json');
  if (existsSync(target) && !boolFlag(flags, 'force')) {
    stderr(`localdiff-guard: ${target} already exists (use --force to overwrite)`);
    return EXIT_ERROR;
  }

  const starter = {
    $schema:
      'https://raw.githubusercontent.com/localdiff-guard/localdiff-guard/main/schema/config.schema.json',
    failOn: 'high',
    ignore: ['docs/examples/**'],
    rules: {
      'style/console-log': { severity: 'info' },
    },
    allowlist: [
      {
        rule: 'secret/high-entropy-string',
        path: 'test/fixtures/**',
        reason: 'Synthetic values used by the test suite',
      },
    ],
    llm: {
      enabled: false,
      model: 'qwen2.5-coder:7b',
      endpoint: 'http://127.0.0.1:11434',
    },
  };

  writeFileSync(target, `${JSON.stringify(starter, null, 2)}\n`, 'utf8');
  stdout(`Wrote ${target}`);
  return EXIT_OK;
}

run(process.argv.slice(2))
  .then((code) => {
    process.exitCode = code;
  })
  .catch((error: unknown) => {
    process.stderr.write(`localdiff-guard: ${(error as Error)?.stack ?? String(error)}\n`);
    process.exitCode = EXIT_ERROR;
  });
