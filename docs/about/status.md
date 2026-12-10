# Status & roadmap

SuperClaw 0.2.0 is **alpha**. Here is what to rely on and what to double-check.

## Solid

- The harness runner, trace format, deterministic scoring oracle and exit codes
- Signed, hash-chained ACS logs, `acs replay` and `acs conformance`
- Threat-intel catalogue, STIX import, AIVSS and OWASP id mapping, SARIF and HTML reports
- CycloneDX 1.6 AIBOM output (validated against the strict schema)
- 237 automated tests against scripted agents, on Python 3.12 and 3.13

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

Have a request? [Open an issue](https://github.com/SuperagenticAI/superclaw/issues).
