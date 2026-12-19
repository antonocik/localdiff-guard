---
name: localdiff-guard
description: Scan a git diff, staged changes or pull request for leaked secrets, risky patterns and vulnerable dependencies before committing or pushing. Use when about to commit, push, open a PR, or when asked to security-review a diff locally without sending code to a cloud service.
---

# LocalDiff Guard

Local-first diff scanner. Everything runs on this machine: the deterministic rules are offline,
and the optional model review talks to a local Ollama endpoint only.

## When to run it

Run it **before** every commit or push, and whenever a task touches credentials, CI config,
infrastructure, authentication, or dependency manifests.

## Commands

```bash
# what the next commit would contain (fastest, use this before committing)
npx localdiff-guard scan --staged

# everything not yet committed, including untracked files
npx localdiff-guard scan

# a branch or PR range
npx localdiff-guard scan --range origin/main...HEAD

# machine readable, for parsing
npx localdiff-guard scan --staged --format json

# paste-ready PR comment
npx localdiff-guard scan --range origin/main...HEAD --format markdown --output guard-report.md
```

Exit codes: `0` clean, `1` findings at or above `--fail-on` (default `high`), `2` usage or git error.

## How to act on the output

1. Parse the JSON (`summary.score`, `summary.counts`, `findings[]`).
2. Fix every `critical` and `high` finding before committing:
   - **secrets** — remove the value, load it from an environment variable, and tell the user the
     credential must be rotated. If it was already pushed, say so explicitly: rotation and history
     rewrite are required.
   - **security** — apply the `fix` field; it names the safe API to use.
   - **dependency** — bump to the `fixedIn` version and run the test suite.
3. Re-run until `critical`/`high` are gone.
4. Do not silence a finding to make the scan pass. If a finding is a true false positive, add a
   narrow `allowlist` entry in `.localdiff.json` with `rule`, `path` and a `reason`.

## Rules for agents

- Never print, echo or copy raw secret values, not even to confirm them. The tool redacts them;
  keep it that way.
- Never commit `.env`, key material or registry tokens to make progress. Stop and ask the user.
- Do not add `--no-verify` to bypass the hook. Fix the finding instead.
- Do not run with `--online` unless the user asked for it: it sends package names and versions to
  OSV.dev. `--llm` is local-only and must stay on a loopback endpoint.
- Prefer `--format json` for parsing and `--format markdown` when the result is shown to a human.

## Configuration

`.localdiff.json` at the repository root:

```json
{
  "failOn": "high",
  "ignore": ["docs/examples/**"],
  "rules": { "style/console-log": { "severity": "info" } },
  "allowlist": [{ "rule": "secret/high-entropy-string", "path": "test/fixtures/**", "reason": "synthetic" }]
}
```

`localdiff-guard rules --json` lists every rule id, its default severity and category.
