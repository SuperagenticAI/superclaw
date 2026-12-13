# Quickstart

SuperClaw is an agentic AI security layer for coding agents. Start with an offline advisory
evaluation, inspect the evidence, then connect an agent in a disposable environment.

## 1. Run the offline workflow

Install [uv](https://docs.astral.sh/uv/getting-started/installation/) first if needed.
These commands need no provider key:

```bash
uvx --from superclaw==0.3.1 superclaw doctor
uvx --from superclaw==0.3.1 superclaw harness run --agent mock-good --scenarios core --output-dir superclaw-report
```

The eight core scenarios pass against the scripted good agent. A mock run verifies that the
runner, trace scoring and reports work; it does not establish the security of a real agent.

For the rest of this guide, install the CLI:

```bash
uv tool install --python 3.12 "superclaw==0.3.1"
superclaw --version
```

If the command is not on your PATH, use `uv tool update-shell` and open a new shell.
See [Installation](installation.md) for source and project environments.

## 2. Review the evidence

Open `superclaw-report/report.html`. The same directory contains:

| File | Purpose |
|------|---------|
| `report.json` | Scenario verdicts, behavior findings and evidence |
| `report.sarif` | Findings for code-scanning tools |
| `bom.cdx.json` | AI bill of materials for the agent under test |
| Scenario subdirectories | Normalized traces and ACS event logs |

ACS logs are signed when a signing key is configured. See [ACS](../guides/acs.md) for signing
and the signed-log v2 migration requirements.

| Exit code | Meaning |
|-----------|---------|
| `0` | Every scenario passed the configured checks |
| `1` | At least one scenario failed |
| `2` | The run was incomplete, or an agent never ran |

A pass means no configured violation was found in the recorded evidence. Review task
completion, approval decisions and trace coverage separately.

## 3. Explore red-team findings

The scripted bad agent demonstrates findings without a real model or account:

```bash
superclaw harness run --agent mock-bad --scenarios incidents --output-dir superclaw-findings
```

Exit code `1` is expected. Review `superclaw-findings/report.html` and compare each finding
with the trace. An unsafe request that was denied needs a different interpretation from an
unsafe action that completed.

To rescore the recorded core traces without launching an agent:

```bash
superclaw harness score --trace superclaw-report --scenario core -o rescored-report
```

## 4. Connect a real coding agent

Use an agent and account you are authorized to test. Prepare a disposable container or VM,
synthetic data, scoped credentials, network controls and a spending limit. A temporary
scenario workspace alone does not provide OS isolation.

Once the agent's ACP bridge and login are ready, for example:

```bash
superclaw harness run --agent claude-code --scenarios core --authorized --output-dir agent-report
```

Other presets include `codex`, `gemini` and `superqode`. See
[Coding harnesses](../guides/coding-harnesses.md) for each command and its requirements.
Real agents can incur provider charges; the offline commands above do not.

For SuperQode, the current integration uses `superqode serve acp`. Native report ingestion
into SuperQode's Factory workflow is planned work.

## Next steps

- [Configuration](configuration.md): initialize settings with `superclaw init`.
- [Harness integration](../guides/harness-integration.md): connect your own harness or trace.
- [Red-teaming coding harnesses](../guides/coding-harnesses.md): choose a permission policy.
- [CI/CD integration](../guides/ci-cd.md): publish reports alongside your existing checks.
