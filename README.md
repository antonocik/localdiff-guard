# LocalDiff Guard 🛡️

**Catch leaked secrets, risky code and vulnerable dependencies in your diff — locally, in about a second, before you push.**

No account, no upload, no API quota. The scan runs on your machine, reads `git diff`, and prints a report you can paste straight into a pull request.

```bash
npx localdiff-guard scan --staged
```

```
localdiff-guard · staged (index vs HEAD)

  src/config.ts
        1  CRITICAL secret/aws-access-key-id  AWS access key ID
           A hardcoded AWS access key ID was added.
           | export const AWS_KEY = "AKIA********MPLE";
           fix: Revoke and rotate the credential now, then load it from an environment variable…
        3  CRITICAL security/tls-verify-disabled  TLS certificate verification disabled
           Certificate verification is turned off, so TLS provides no authenticity.
           | return fetch(url, { agent: { rejectUnauthorized: false } });
           fix: Remove the override and trust the platform CA bundle; pin a CA if needed.

  package.json
        1  HIGH     dependency/known-vulnerable  lodash 4.17.20 is affected by CVE-2021-23337
           Command injection in template. Affected range: <4.17.21.
           fix: Upgrade lodash to 4.17.21 or later.

────────────────────────────────────────────────────────────────
  2 critical · 1 high
  risk score 38/100 (F) · 2 files · 5 added lines · 11ms
```

Exit code `1` means "do not push yet". Exit code `0` means the diff is clean.

## Why another scanner?

Most tools answer *"is there a secret in this repo?"*. LocalDiff Guard answers *"is this diff safe to push?"* — the question you actually ask twenty times a day:

| | LocalDiff Guard | Secret scanners | Full SAST |
| --- | --- | --- | --- |
| Runs on the diff only, not the whole repo | ✅ | varies | ❌ |
| Secrets + risky patterns + vulnerable deps in one pass | ✅ | secrets only | ✅ |
| Zero config, zero dependencies, no network | ✅ | varies | ❌ |
| Paste-ready PR report / SARIF / JSON | ✅ | partial | ✅ |
| Runs in ~20ms on a typical diff | ✅ | ✅ | ❌ |

It is not a replacement for Semgrep or gitleaks on a nightly full-repo sweep. It is the five-second gate that stops the mistake before it becomes a public commit.

## Install

```bash
# one-off
npx localdiff-guard scan --staged

# per project
npm install --save-dev localdiff-guard

# global
npm install -g localdiff-guard
```

Requires Node.js 18.17+. No runtime dependencies.

## Usage

```bash
localdiff-guard                          # working tree + index vs HEAD, untracked files included
localdiff-guard --staged                 # exactly what the next commit would contain
localdiff-guard main...HEAD              # everything on this branch
localdiff-guard --base origin/main       # since the merge-base with origin/main
localdiff-guard HEAD~1..HEAD             # a single commit
```

### Output formats

```bash
localdiff-guard --staged                                  # colour terminal report
localdiff-guard --staged --format markdown --output pr.md  # paste into the PR description
localdiff-guard --staged --format json                    # for scripts and agents
localdiff-guard --staged --format sarif > out.sarif        # GitHub code scanning
localdiff-guard --staged --format github                   # Actions annotations
```

### Exit codes and gating

| Flag | Default | Meaning |
| --- | --- | --- |
| `--fail-on <severity>` | `high` | Fail on `critical`, `high`, `medium`, `low`, `info` or `none` |
| `--max-findings <n>` | `200` | Cap the report size |

`0` clean · `1` findings at or above the threshold · `2` usage, config or git error.

### Scan the diff from anywhere

```bash
git diff main...HEAD | localdiff-guard scan --stdin
```

Useful in agent loops and editors that already hold the patch.

## What it detects

Run `localdiff-guard rules` for the full list (50+ rules, no configuration needed).

**Secrets** — AWS keys, GitHub/GitLab/npm/Slack/Stripe/OpenAI/Anthropic/Google/SendGrid/DigitalOcean/Terraform tokens, private key blocks, JWTs, database URLs with passwords, credentials in query strings, high-entropy values assigned to secret-looking names, committed `.env` files, `.npmrc` auth tokens, `.aws/credentials`, `.tfstate`, key material. Values are **redacted in every output**, so the report itself is safe to share. Findings in test, fixture and documentation paths are reported at `low` severity instead of hidden: fake keys and illustrative snippets live there, but a real one that slips in is still visible.

**Risky patterns** — `eval`, `new Function`, dynamic `innerHTML`, `dangerouslySetInnerHTML`, shell interpolation, `shell: true`, `subprocess(shell=True)`, `os.system`, disabled TLS verification, SQL built by concatenation, `pickle.loads`, unsafe `yaml.load`, MD5/SHA-1, `Math.random()` for tokens, `chmod 777`, wildcard CORS, JWT `alg: none`, `curl | sh`.

**Dependencies** — new or changed packages in `package.json`, `requirements.txt` and `pyproject.toml` are matched against a bundled offline advisory snapshot. `--online` switches to a live OSV.dev lookup (opt-in, see [Privacy](#privacy)).

**Hygiene** — leftover `debugger`, `console.log`, `print()`, bare `except`, `TODO`/`FIXME`, suppressed linters, plaintext `http://` to non-local hosts, `--no-verify`.

## Pre-commit hook

```bash
localdiff-guard hook install          # writes .git/hooks/pre-commit, keeps a backup of anything it replaces
localdiff-guard hook status
localdiff-guard hook uninstall
```

The hook runs `scan --staged --fail-on high`, uses your local install when present, and stays out of the way when the tool is missing. It never overwrites a hook it did not create unless you pass `--force`.

Using the [pre-commit](https://pre-commit.com) framework instead:

```yaml
repos:
  - repo: https://github.com/localdiff-guard/localdiff-guard
    rev: v0.1.0
    hooks:
      - id: localdiff-guard
```

## GitHub Action

```yaml
name: guard
on: [pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  localdiff-guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0          # the action needs history to diff the PR
      - uses: localdiff-guard/localdiff-guard@v0.1
        with:
          fail-on: high
```

The action scans the PR range, writes the Markdown report to the job summary, uploads SARIF to code scanning, and exposes `score` and `findings` as outputs.

## Configuration

Optional. Create `.localdiff.json` (or add a `localdiff` key to `package.json`):

```json
{
  "$schema": "https://raw.githubusercontent.com/localdiff-guard/localdiff-guard/main/schema/config.schema.json",
  "failOn": "high",
  "ignore": ["docs/examples/**"],
  "rules": {
    "style/console-log": { "severity": "info" },
    "security/cors-wildcard": { "enabled": false }
  },
  "allowlist": [
    {
      "rule": "secret/high-entropy-string",
      "path": "test/fixtures/**",
      "match": "synthetic",
      "reason": "Fake values used by the test suite"
    }
  ]
}
```

`localdiff-guard init` writes a starter file. `localdiff-guard rules --json` lists every rule id, default severity and category. The JSON output schema lives in [`schema/findings.schema.json`](schema/findings.schema.json).

## Optional local model review

Deterministic rules cannot reason about context: an authorisation check that runs *after* a write, a retry that loses data. For that, point the tool at a local model — nothing leaves the machine.

```bash
ollama pull qwen2.5-coder:7b
localdiff-guard scan --staged --llm
```

Findings from the model are tagged `llm/review` and merged into the same report. Non-loopback endpoints are refused unless you pass `--allow-remote-llm`, and a missing model produces a warning instead of a failure. Deterministic rules always run, with or without a model.

## Privacy

- **Default: no network.** Rules, entropy checks, advisory data and reports are all local. Nothing is uploaded, not even telemetry.
- `--online` sends only package names and versions to `api.osv.dev`, and only when you ask for it.
- `--llm` sends the diff to a loopback endpoint (`127.0.0.1`, `localhost`, `::1`). Remote endpoints are rejected unless explicitly allowed.
- Reports contain redacted secret fragments, never full values.

## Use it from an agent or IDE

- **JSON schema** for the result: [`schema/findings.schema.json`](schema/findings.schema.json)
- **Skill** for coding agents: [`integrations/skills/localdiff-guard/SKILL.md`](integrations/skills/localdiff-guard/SKILL.md) — drop it into `.agents/skills/` or your agent's skill directory
- **Programmatic API**:

```ts
import { scan, formatMarkdown } from 'localdiff-guard';

const result = await scan({ staged: true });
console.log(result.summary.score, result.summary.counts);
console.log(formatMarkdown(result));
```

## Roadmap

- [ ] `--baseline` to accept existing findings and only fail on new ones
- [ ] rule packs per language (Go, Rust, PHP, Ruby)
- [ ] GitLab CI component and Bitbucket pipe
- [ ] inline PR review comments on the exact changed lines
- [ ] `localdiff-guard fix` for mechanical fixes (dependency bumps, `console.log` removal)

## Contributing

A new rule is about fifteen lines. Add it to `src/rules/secrets.ts` or `src/rules/antipatterns.ts`:

```ts
{
  id: 'security/example',
  title: 'Short human title',
  severity: 'high',
  category: 'security',
  fix: 'What the developer should do instead.',
  matchLine(line) {
    if (!/dangerousCall\s*\(/.test(line)) return null;
    return { message: 'Why this is dangerous.' };
  },
}
```

Then add a test in `test/antipatterns.test.mjs` (one positive case, one near-miss that must not fire) and run `npm test`. Rules that only add noise without a concrete fix will be rejected — precision matters more than rule count.

```bash
npm install
npm test          # builds and runs the suite
npm run dev -- --staged
```

## License

MIT
