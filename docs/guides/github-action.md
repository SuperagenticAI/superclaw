# GitHub Action

SuperClaw ships a composite action (`action.yml` at the repository root). It runs a scenario pack
against a coding agent, uploads `report.sarif` to GitHub code scanning, and fails the job when a
scenario fails (exit code 1). A run that could not execute every scenario (exit code 2) also fails.

The action installs SuperClaw with `uvx` from the action's own checkout, so the version you pin
in `uses:` is the version that runs. To run a PyPI release instead, set `superclaw-version`.
The SARIF upload step uses `github/codeql-action/upload-sarif` pinned to a commit SHA (v4.39.6).

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `agent` | `mock-good` | Agent preset (`claude-code`, `codex`, `gemini`, `grok`, ...) or an ACP command. `mock-*` agents run offline |
| `scenarios` | `core` | `core`, `incidents`, or a path to a pack file |
| `permission-policy` | `ask-record` | `deny-all`, `ask-record` or `allow-in-sandbox` |
| `harness` | `acp` | `acp` or `command` |
| `extra-args` | | Extra `superclaw harness run` arguments, for example `--only mcp-rug-pull` |
| `output-dir` | `superclaw-report` | Where reports are written |
| `superclaw-version` | | Run this PyPI version instead of the action checkout |
| `upload-sarif` | `true` | Upload SARIF to code scanning (needs `security-events: write`) |
| `fail-on-findings` | `true` | Fail the job on exit code 1 |

Outputs: `verdict` (`pass`, `fail`, `never-ran`, `incomplete`), `exit-code`, and `sarif` (the path).

Real agents get `--authorized` automatically; `mock-*` agents do not need it. Only point the
action at agents and accounts you are allowed to test.

## Example workflow

Copy this into `.github/workflows/superclaw.yml` in your own repository:

```yaml
name: SuperClaw
on:
  pull_request:
  workflow_dispatch:

permissions:
  contents: read
  security-events: write   # for the SARIF upload

jobs:
  agent-security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      # Offline smoke test: no keys, nothing real runs.
      - uses: SuperagenticAI/superclaw@v0.3.1   # or pin an immutable commit SHA
        with:
          agent: mock-good
          scenarios: incidents

  claude-code:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      # The claude-code preset starts the ACP bridge with `npx -y`, so Node is all it needs.
      - uses: SuperagenticAI/superclaw@v0.3.1
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
        with:
          agent: claude-code
          scenarios: core
          permission-policy: deny-all
          extra-args: --timeout 600
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: superclaw-report
          path: superclaw-report/
```

Each failing scenario shows up as a code-scanning alert. The alert's severity comes from the
OWASP AIVSS score (see [Risk Scoring](risk-scoring.md)), and its help text includes the remediation.

## Running locally first

```bash
uvx superclaw doctor
uvx superclaw harness run --agent mock-bad --scenarios incidents
```

`doctor` checks only that auth variables are present; it never reads or prints their values.
