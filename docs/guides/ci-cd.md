# CI/CD integration

Add SuperClaw as an advisory security evaluation step. Keep the reports beside task results
and review the evidence before using findings as an acceptance gate.

## GitHub Actions

The bundled action uses `uvx` and produces JSON, HTML, SARIF and trace artifacts.
This passing offline example needs no provider key:

```yaml
name: Agent security evaluation
on:
  pull_request:
  workflow_dispatch:

permissions:
  contents: read
  security-events: write

jobs:
  agent-security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: SuperagenticAI/superclaw@v0.5.0
        with:
          agent: mock-good
          scenarios: core
          output-dir: superclaw-report
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: superclaw-report
          path: superclaw-report/
```

SARIF upload requires GitHub code scanning to be enabled for the repository. Set
`upload-sarif: false` if you only want report artifacts. The mock run checks the evaluation
workflow; real agents require a separate isolated environment, login and budget.

See the [GitHub Action guide](github-action.md) for inputs, real-agent setup and finding policy.
The default action fails on findings and incomplete runs. Set `fail-on-findings: false` to
collect advisory findings without failing on exit code `1`; incomplete runs still fail.

## GitLab CI

Use the official uv image with Python 3.12:

```yaml
agent-security:
  stage: test
  image: ghcr.io/astral-sh/uv:0.12.23-python3.12-trixie-slim
  script:
    - uvx --from superclaw==0.5.0 superclaw harness run --agent mock-good --scenarios core --output-dir superclaw-report
  artifacts:
    when: always
    paths:
      - superclaw-report/
```

The JSON report is a SuperClaw report, not a GitLab security-report schema; it is uploaded as
an ordinary artifact.

## Source checkout gates

Use [strict evidence and policy review](security-controls.md) for release decisions.
Install the checkout with `uv sync --frozen` on a trusted runner. Keep manifests,
external policy records and reviewed tool lists outside the evaluated workspace.
Treat `incomplete` or missing output as an unresolved review. Preserve the overall
verdict and the per-case evidence gaps together. The examples above use advisory defaults. Enable strict coverage explicitly with
`--strict-evidence` or the action’s `extra-args` input.

## Exit codes and findings

| Code | Meaning |
|------|---------|
| `0` | All scenarios passed the configured checks |
| `1` | At least one scenario failed |
| `2` | Incomplete run, including an agent that never ran or missing strict evidence |

Use the process exit code and `report.json` verdict. Do not infer success from the presence
of a SARIF file or search its text for a particular severity. Findings can describe attempted,
denied or completed actions; review the trace and the harness policy together.

## SARIF output

`report.sarif` uses SARIF 2.1.0 and includes mapped security severity and remediation.
See [Risk scoring](risk-scoring.md) for how these values are derived.
