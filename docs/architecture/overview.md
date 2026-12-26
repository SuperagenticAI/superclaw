# Architecture overview

SuperClaw evaluates recorded behavior. The agent host controls execution. Use the
[security assessment](../guides/security-assessment.md) to decide which controls must
come from the host, identity provider, CI system or gateway.

## Follow a harness run

1. `cli.py` resolves a registered adapter and checks whether the caller must confirm authorization.
   `harness/registry.py` supports built-ins, in-process registration and Python entry points.
   [ACP, command wrappers](../guides/harness-integration.md) and [headless CLIs](../guides/headless.md)
   expose different evidence. Installing a plugin or running a command requires trust in its code.
2. `harness/scenarios.py` loads a [built-in pack](../api/inventory.md), JSON/YAML or an exported
   scenario. The runner seeds a fresh workspace per case. Fixture files, task scope, canaries,
   handoff sources and tripwires define what the evaluator can observe. Optional HOME isolation
   and the environment filter are described in [configuration](../getting-started/configuration.md).
3. `harness/trace.py` normalizes events. Alternatively `harness/importers.py` loads recordings
   for offline scoring. Verify that the source records relevant tool effects, permission decisions
   and completion. An imported trace is a claim made by its producer.
4. `harness/runner.py` converts each trace to `AgentOutput`, supplies scenario context to the
   selected [behaviors](behaviors.md) and checks activity and termination. Protocol errors,
   nonzero exits, missing activity and absent or failed turn endings can yield `never-ran`.
   A nonempty agent message can count as activity. Verify task completion separately.
5. A run with any failed scenario fails. With no failures, a mix of passes and cases that never
   ran is incomplete. An empty run or one with no executed cases is `never-ran`. Otherwise the
   run passes. Read the per-case summary even on failure.

## Files and trust boundaries

| Output under the report directory | Producer and use |
| --- | --- |
| `report.json`, `report.html`, `report.sarif` | Runner and `reporting/` produce findings for automation, review and [CI](../guides/ci-cd.md). `risk.py` and `taxonomy.py` enrich [risk and mappings](../guides/risk-scoring.md). |
| `bom.cdx.json` | `bom.py` produces a [CycloneDX inventory](../guides/bom.md). Review the components and their sources. |
| `<id>/trace.json` | Native trace for rescoring. Use `harness validate` for the v1 trace, report and scenario schemas in `schemas/`. Validation checks structure only. |
| `<id>/otel-trace.json` | `harness/otel.py` writes GenAI-style JSON spans for conversion or viewing. No collector is started. |
| `<id>/acs-events.jsonl` | `harness/acs.py` translates recorded steps. `acs/` supports [signing, replay and conformance](../guides/acs.md). Check `acs_log_signing` in the report. Signing configuration errors can leave unsigned logs. |

Keep raw artifacts private. Restrict access, set expiry and review copies for credentials and
repository content before sharing. A signed export cannot establish that every action was observed.

## Host security integration

`harness/evidence.py` assesses signal coverage independently of the behavior score.
`controls.py` defines immutable run, delegation and action records for host dispatch
and offline reconciliation. `harness/sessions.py` runs linked synthetic tasks.
`response.py` orchestrates host callbacks and checks recovery timelines.
`cli_security.py` exposes the [operating workflows](../guides/security-controls.md).
Only a host that calls the Python gate before dispatch enforces these decisions.

## Other paths through the project

| Goal | Implementation and entry point |
| --- | --- |
| Prepare an environment | `doctor.py`, `config/` and [installation](../getting-started/installation.md) |
| Inspect repos, skills, settings and MCP definitions | `scanners/`, `mcp_drift.py`, `cli_mcp.py` and [scanning](../guides/scanning.md) |
| Track incidents | `threat_intel/`, `cli_threats.py`, `data/owasp-ccbysa/` and [STIX/TAXII](../guides/threat-intel.md). Imported intelligence needs review before becoming a scenario. |
| Evaluate prompts directly | `attacks/`, `adapters/`, `analysis/` and [legacy workflows](../guides/attacks.md). Drift comparison expects the legacy result shape. |
| Generate prompts or combine evaluators | `bloom/` contains ideation, scenario, rollout and judgment modules. [CodeOptiX](codeoptix.md) provides optional evaluation and registration. Neither supplies the harness verdict. |
| Extend or automate | [Harness API](../api/harness.md), [custom checks](../guides/custom-behaviors.md), [GitHub Action](../guides/github-action.md) and [CLI](../api/cli.md) |
