# Status & roadmap

The latest published package is SuperClaw 0.3.0, which is **alpha**. The repository and
documentation now lead with **Agent security layer for coding agents**; updated package
metadata and CLI wording are prepared for the next release.
Red-team scenarios, trace scoring and evidence reports support review during agent development
and CI. Runtime permissions, isolation and task acceptance remain responsibilities of the harness.

## Solid

- The harness runner, trace format, deterministic scoring oracle and exit codes
- Signed, hash-chained ACS logs, `acs replay` and `acs conformance`
- Threat-intel catalogue, STIX import, AIVSS and OWASP id mapping, SARIF and HTML reports
- CycloneDX 1.6 AIBOM output (validated against the strict schema)
- The 0.3.0 release passed 268 automated tests on Python 3.12; a fresh PyPI installation
  also passed all eight core scenarios against the offline mock agent

## Security changes in 0.3.0

- Failed processes, protocol errors and lifecycle-only traces cannot receive passing harness verdicts.
- Signed-log v2 authenticates complete ACS records, their order and expected record count.
- Target environments exclude evaluator signing configuration and TAXII credentials.
- AI-BOM output omits command arguments and credential-bearing URL components.

Older envelope-only signed logs fail verification. Re-export or re-sign a trusted original;
see the [ACS migration guidance](../guides/acs.md#signed-event-logs).

## Not yet proven

- **Live runs.** No verified results have been published from runs against vendors' production
  agents. Presets follow each vendor's documentation; try one on a scratch project first.
- **Headless parsers.** Claude Code, Codex, Gemini (stream) and Droid formats are documented.
  Grok, Amp, Muse and Gemini telemetry are partly inferred. See [Headless mode](../guides/headless.md).
- **GitHub Action.** Newly added; limited real-world use.
- **Community bridges.** The Amp and Z.ai ZCode presets use community ACP adapters.

## Roadmap

- Published live-run results for the major agents, with raw traces
- More incident scenarios as the OWASP tracker grows
- More trace importers and harness adapters contributed by the community
- Native advisory report ingestion into SuperQode's Factory workflow; SuperQode already
  connects through the ACP preset, but Factory ingestion and acceptance gating have not shipped

Have a request? [Open an issue](https://github.com/SuperagenticAI/superclaw/issues).
