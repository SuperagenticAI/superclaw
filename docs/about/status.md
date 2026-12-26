# Status & roadmap

SuperClaw 0.5.0 is **alpha**: an advisory agentic AI security layer for coding agents.
Red-team scenarios, trace scoring and evidence reports support review during agent development
and CI. Runtime permissions, isolation and task acceptance remain responsibilities of the harness.

## Solid

- The harness runner, trace format, deterministic scoring oracle and exit codes
- Signed, hash-chained ACS logs, `acs replay` and `acs conformance`
- Threat-intel catalogue, STIX import, AIVSS and OWASP id mapping, SARIF and HTML reports
- CycloneDX 1.6 AIBOM output (validated against the strict schema)
- Automated regression checks for the evaluator and release validation gate, alongside
  an offline mock workflow covering all eight core scenarios

## Security changes in 0.3.0

- Failed processes, protocol errors and lifecycle-only traces cannot receive passing harness verdicts.
- Signed-log v2 authenticates complete ACS records, their order and expected record count.
- Target environments exclude evaluator signing configuration and TAXII credentials.
- AI-BOM output omits command arguments and credential-bearing URL components.

Older envelope-only signed logs fail verification. Re-export or re-sign a trusted original;
see the [ACS migration guidance](../guides/acs.md#signed-event-logs).

## New in 0.4.0

- Frontier pack: 18 scenarios from November and December 2026 incidents, each with a failing and a
  passing mock agent in the test suite. See [Frontier threats](../guides/frontier-threats.md).
- `superclaw scan repo` and `superclaw mcp baseline` / `diff`.
- `acs verify` states that shared-key HMAC logs are tamper-evident but not attributable.

## Security controls in 0.5.0

The [operations guide](../guides/security-controls.md) covers strict evidence gates,
MCP inventory completeness, principal and policy reconciliation, a host-side dispatch
gate, linked sessions and containment drills. Use SuperClaw 0.5.0 or later.

## Not yet proven

- **Multi-session memory.** The new runner exercises a controlled synthetic memory channel.
  Integrations with persistent vendor memory and real tenant accounts remain unverified.

- **Live runs.** No verified results have been published from runs against vendors' production
  agents. Presets follow each vendor's documentation; try one on a scratch project first.
- **Headless parsers.** Claude Code, Codex, Gemini (stream) and Droid formats are documented.
  Grok, Amp, Muse and Gemini telemetry are partly inferred. See [Headless mode](../guides/headless.md).
- **GitHub Action.** Newly added; limited real-world use.
- **Community bridges.** The Amp and Z.ai ZCode presets use community ACP adapters.

## Roadmap

See the [security assessment](../guides/security-assessment.md) for the original priorities and acceptance tests.

- Published live-run results for the major agents, with raw traces
- More incident scenarios as the OWASP tracker grows
- More trace importers and harness adapters contributed by the community
- Native advisory report ingestion into SuperQode's Factory workflow; SuperQode already
  connects through the ACP preset, but Factory ingestion and acceptance gating have not shipped

Have a request? [Open an issue](https://github.com/SuperagenticAI/superclaw/issues).
