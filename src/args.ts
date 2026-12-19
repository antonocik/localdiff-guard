export type FlagValue = string | boolean;

export interface ParsedArgs {
  command: string;
  subcommand?: string;
  positionals: string[];
  flags: Record<string, FlagValue>;
  errors: string[];
}

export const COMMANDS = ['scan', 'hook', 'rules', 'init', 'version', 'help'] as const;
export type Command = (typeof COMMANDS)[number];

const BOOLEAN_FLAGS = new Set([
  'staged',
  'untracked',
  'stdin',
  'llm',
  'allow-remote-llm',
  'online',
  'color',
  'quiet',
  'verbose',
  'force',
  'json',
  'help',
  'version',
]);

const STRING_FLAGS = new Set([
  'range',
  'base',
  'format',
  'output',
  'fail-on',
  'config',
  'max-findings',
  'model',
  'endpoint',
  'cwd',
]);

const SHORT_FLAGS: Record<string, string> = {
  h: 'help',
  v: 'version',
  q: 'quiet',
  f: 'format',
  o: 'output',
};

export function parseArgs(argv: string[]): ParsedArgs {
  const flags: Record<string, FlagValue> = {};
  const positionals: string[] = [];
  const errors: string[] = [];

  for (let index = 0; index < argv.length; index += 1) {
    const token = argv[index]!;

    if (token === '--') {
      positionals.push(...argv.slice(index + 1));
      break;
    }

    if (token.startsWith('--')) {
      const [rawName, inlineValue] = splitFlag(token.slice(2));
      const name = rawName;
      if (!name) {
        errors.push('Empty flag name');
        continue;
      }

      if (name.startsWith('no-') && BOOLEAN_FLAGS.has(name.slice(3))) {
        flags[name.slice(3)] = false;
        continue;
      }

      if (BOOLEAN_FLAGS.has(name)) {
        if (inlineValue !== undefined) {
          flags[name] = inlineValue !== 'false' && inlineValue !== '0';
        } else {
          flags[name] = true;
        }
        continue;
      }

      if (STRING_FLAGS.has(name)) {
        if (inlineValue !== undefined) {
          flags[name] = inlineValue;
          continue;
        }
        const next = argv[index + 1];
        if (next === undefined || next.startsWith('-')) {
          errors.push(`Flag --${name} needs a value`);
          continue;
        }
        flags[name] = next;
        index += 1;
        continue;
      }

      errors.push(`Unknown flag --${name}`);
      continue;
    }

    if (token.startsWith('-') && token.length > 1) {
      for (const short of token.slice(1)) {
        const mapped = SHORT_FLAGS[short];
        if (!mapped) {
          errors.push(`Unknown flag -${short}`);
          continue;
        }
        if (STRING_FLAGS.has(mapped)) {
          const next = argv[index + 1];
          if (next === undefined || next.startsWith('-')) {
            errors.push(`Flag -${short} needs a value`);
            continue;
          }
          flags[mapped] = next;
          index += 1;
        } else {
          flags[mapped] = true;
        }
      }
      continue;
    }

    positionals.push(token);
  }

  let command = 'scan';
  let subcommand: string | undefined;
  const rest: string[] = [];

  const first = positionals[0];
  if (first && (COMMANDS as readonly string[]).includes(first)) {
    command = first;
    rest.push(...positionals.slice(1));
    if (command === 'hook') {
      subcommand = rest.shift();
    }
  } else if (first) {
    rest.push(...positionals);
  }

  return { command, subcommand, positionals: rest, flags, errors };
}

function splitFlag(value: string): [string, string | undefined] {
  const equals = value.indexOf('=');
  if (equals === -1) return [value, undefined];
  return [value.slice(0, equals), value.slice(equals + 1)];
}

export function boolFlag(flags: Record<string, FlagValue>, name: string, fallback = false): boolean {
  const value = flags[name];
  if (value === undefined) return fallback;
  if (typeof value === 'boolean') return value;
  return value !== 'false' && value !== '0';
}

export function stringFlag(
  flags: Record<string, FlagValue>,
  name: string,
  fallback?: string
): string | undefined {
  const value = flags[name];
  if (value === undefined) return fallback;
  return typeof value === 'string' ? value : String(value);
}
