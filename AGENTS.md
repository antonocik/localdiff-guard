# AGENTS.md

Repository memory for coding agents working on LocalDiff Guard.

## What this is

A zero-dependency TypeScript CLI that scans `git diff` output for leaked secrets, risky code
patterns and vulnerable dependencies. Everything runs locally; network access is opt-in only.

## Commands

```bash
npm install          # dev dependencies only (typescript, @types/node)
npm run build        # tsc -> dist/
npm test             # build + node --test (57 tests)
npm run typecheck    # tsc --noEmit
npm run dev -- --staged   # run from src with type stripping
```

`node --test` with no arguments is the only working invocation here: passing a directory
(`node --test test/`) makes this Node build try to load the directory as a module.

## Layout

```
src/cli.ts          arg dispatch, exit codes, output writing (entry point, executes on import)
src/args.ts         flag parsing (boolean/string/`--no-x`, short flags)
src/scan.ts         orchestration: config -> diff -> rules -> deps -> llm -> sort -> summary
src/diff.ts         unified diff parser, tracks post-image line numbers
src/git.ts          git plumbing: ranges, merge-base, untracked files as synthetic diff
src/config.ts       .localdiff.json loading, defaults, ignore/allowlist matching
src/rules/          rule definitions (secrets.ts, antipatterns.ts, deps.ts) + Rule contract
src/report/         terminal, markdown, sarif, github-actions renderers
src/llm/ollama.ts   optional local model review, loopback-only by default
src/hook.ts         pre-commit hook install/uninstall with marker ownership
data/advisories.json offline advisory snapshot (bundled in the npm package)
```

## Invariants (do not break)

- **No raw secret material in any output object.** Findings redact values via `redactSecret`.
  `ScanResult.files` carries counts only, never diff text — a test asserts the raw key does not
  appear anywhere in the JSON.
- **No network by default.** Only `--online` (OSV.dev) and `--llm` reach out; the LLM path refuses
  non-loopback endpoints unless `allowRemote` is set.
- **`ScanOptions.diffText`** is the seam used by tests and agent integrations: it bypasses git.
- Rule contract: a rule either defines `matchLine(line, file)` or `matchFile(file)`. Return `null`
  for "no finding". `RuleHit.secret` is the only way to hand a value to the redactor.
- Severity resolution order: config override > hit override > rule default, then a final
  demotion to `low` for documentation paths (`**/*.md`, `docs/**`) and for secrets in
  test/fixture paths. Demoted, never dropped.
- Exit codes: 0 clean, 1 findings at/above `failOn`, 2 usage/config/git error.

## Adding a rule

1. Append to `secretRules` / `securityRules` / `styleRules` with a stable `namespace/id`.
2. Include a `fix` string that names the safe alternative.
3. Add a positive test and a near-miss test in `test/antipatterns.test.mjs` or
   `test/secrets.test.mjs`.
4. If the rule is a file-level rule, use `matchFile` and check `file.status`.

## Gotchas

- `git diff` needs `--unified=0`; line numbers come from the hunk header.
- Do not use `^` alone as an anchor for manifest lines: minified `package.json` puts keys after
  `{` or `,`, and multi-line JSON indents them. Use `(?:^|[,{])\s*`.
- Beware regex backtracking holes: `\s*=\s*(?!...)` can re-evaluate the lookahead at a different
  position. Prefer extracting the right-hand side and testing it explicitly.
- `process.stdout` is patched for `EPIPE` in `cli.ts` so `| head` does not throw.
- `hooksPath()` honours `core.hooksPath` (husky); never overwrite a hook without the marker
  `# localdiff-guard:managed`.
