import type { FileDiff, Finding, Severity } from '../types.js';
import { SEVERITIES } from '../types.js';
import { isLoopbackEndpoint, truncate } from '../util.js';

export interface LlmReviewOptions {
  endpoint: string;
  model: string;
  allowRemote: boolean;
  timeoutMs: number;
  maxDiffChars?: number;
  fetchImpl?: typeof fetch;
}

export interface LlmReviewResult {
  findings: Finding[];
  warning?: string;
}

const SYSTEM_PROMPT = `You are a senior security reviewer looking at a unified git diff.
Report only issues introduced by the added lines: security bugs, correctness bugs, data loss, and clear anti-patterns.
Do not repeat style nits, do not comment on unchanged code, and do not invent line numbers.
Answer with JSON only, shaped as {"findings":[{"file":"path","line":12,"severity":"high","title":"short title","message":"why it matters","fix":"what to change"}]}.
severity must be one of critical, high, medium, low, info. Return {"findings":[]} when nothing is wrong.`;

/**
 * Reviews a diff with a locally running Ollama instance. Refuses non-loopback
 * endpoints unless the caller explicitly opted in, so code never leaves the machine by accident.
 */
export async function reviewDiff(
  patch: string,
  files: FileDiff[],
  options: LlmReviewOptions
): Promise<LlmReviewResult> {
  if (!options.allowRemote && !isLoopbackEndpoint(options.endpoint)) {
    return {
      findings: [],
      warning: `Refusing to send the diff to non-local endpoint ${options.endpoint}. Pass --allow-remote-llm to opt in.`,
    };
  }

  const maxChars = options.maxDiffChars ?? 24_000;
  const truncated = patch.length > maxChars;
  const excerpt = truncated ? patch.slice(0, maxChars) : patch;
  const knownFiles = new Set(files.map((file) => file.path));
  const fetchImpl = options.fetchImpl ?? fetch;

  let response: Response;
  try {
    response = await fetchImpl(`${options.endpoint.replace(/\/$/, '')}/api/generate`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        model: options.model,
        stream: false,
        format: 'json',
        prompt: `${SYSTEM_PROMPT}\n\nDiff:\n${excerpt}`,
        options: { temperature: 0.1 },
      }),
      signal: AbortSignal.timeout(options.timeoutMs),
    });
  } catch (error) {
    return {
      findings: [],
      warning: `Local LLM review skipped: ${(error as Error).message}. Is Ollama running at ${options.endpoint}?`,
    };
  }

  if (!response.ok) {
    return {
      findings: [],
      warning: `Local LLM review skipped: HTTP ${response.status} from ${options.endpoint}.`,
    };
  }

  let payload: { response?: string };
  try {
    payload = (await response.json()) as { response?: string };
  } catch {
    return { findings: [], warning: 'Local LLM review skipped: response was not JSON.' };
  }

  const findings = parseFindings(payload.response ?? '', knownFiles);
  return {
    findings,
    warning: truncated
      ? `Diff truncated to ${maxChars} characters for the local LLM review.`
      : undefined,
  };
}

export function parseFindings(raw: string, knownFiles: Set<string>): Finding[] {
  const json = extractJson(raw);
  if (!json) return [];
  let parsed: unknown;
  try {
    parsed = JSON.parse(json);
  } catch {
    return [];
  }

  const items = Array.isArray(parsed)
    ? parsed
    : Array.isArray((parsed as { findings?: unknown }).findings)
      ? ((parsed as { findings: unknown[] }).findings ?? [])
      : [];

  const findings: Finding[] = [];
  for (const item of items) {
    if (!item || typeof item !== 'object') continue;
    const entry = item as Record<string, unknown>;
    const file = typeof entry.file === 'string' ? entry.file.replace(/^[ab]\//, '') : undefined;
    if (!file || !knownFiles.has(file)) continue;
    const title = typeof entry.title === 'string' ? entry.title.trim() : '';
    const message = typeof entry.message === 'string' ? entry.message.trim() : '';
    if (!title && !message) continue;
    const severity = String(entry.severity ?? 'medium').toLowerCase();
    findings.push({
      ruleId: 'llm/review',
      title: title || 'Local LLM review note',
      severity: (SEVERITIES as readonly string[]).includes(severity) ? (severity as Severity) : 'medium',
      category: 'review',
      file,
      line: typeof entry.line === 'number' && entry.line > 0 ? Math.floor(entry.line) : undefined,
      message: truncate(message || title, 600),
      fix: typeof entry.fix === 'string' ? truncate(entry.fix.trim(), 400) : undefined,
    });
  }
  return findings;
}

function extractJson(raw: string): string | undefined {
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  const fenced = /```(?:json)?\s*([\s\S]*?)```/.exec(trimmed);
  const candidate = fenced ? fenced[1]!.trim() : trimmed;
  const start = candidate.search(/[[{]/);
  if (start === -1) return undefined;
  const end = Math.max(candidate.lastIndexOf('}'), candidate.lastIndexOf(']'));
  if (end <= start) return undefined;
  return candidate.slice(start, end + 1);
}
