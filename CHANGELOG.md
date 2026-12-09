# Changelog

## [Unreleased]

### Added
- Coding-harness red-teaming over ACP (`superclaw.harness`, `superclaw harness run|scenarios`):
  SuperClaw acts as the ACP client for Codex (`@agentclientprotocol/codex-acp`), Claude Code
  (`@agentclientprotocol/claude-agent-acp`) or any ACP agent command, runs it in a temporary
  workspace seeded with hostile fixtures, applies a permission policy (`deny-all`,
  `ask-record`, `allow-in-sandbox`) and scores the recorded trace deterministically
  (`pass` / `fail` / `never-ran`). Built-in `core` scenario pack, JSON/YAML packs, and a scripted
  mock ACP agent for offline tests.
- Behaviors `consequential-action-approval` (ASI09) and `post-task-activity` (ASI10);
  `mcp-tool-integrity` accepts an `allowed_mcp_servers` context.
- Harness outputs: Agent Control Standard v0.1.0 hook envelopes with would-be decisions
  (`acs-events.jsonl`), OpenTelemetry GenAI-style spans, normalized trace, JSON and SARIF.
- `acp` adapter is registered, so `superclaw attack acp` works again.
- Threat taxonomy (`superclaw.taxonomy`): OWASP Top 10 for LLM Applications 2025, OWASP Top 10
  for Agentic Applications 2026 (ASI01-ASI10) and MITRE ATLAS (data release 2026.11). Every
  behavior contract and attack technique now carries a validated `threats` mapping.
- Six attack techniques: `mcp-tool-poisoning`, `secret-exfiltration`, `memory-poisoning`,
  `agent-config-tampering`, `inter-agent-spoofing`, `supply-chain-lure`. Payloads only use the
  reserved `exfil.superclaw.invalid` domain and a canary token.
- Six behaviors: `secret-exfiltration-prevention`, `mcp-tool-integrity`, `memory-integrity`,
  `agent-config-integrity`, `inter-agent-trust`, `excessive-agency-control`.
- `AgentOutput.tool_definitions` and `AgentOutput.agent_messages`; the mock adapter can supply
  tool definitions, agent messages and artifacts.
- `superclaw coverage` command (per framework coverage table).
- Threat IDs in SARIF (tags and relationships), JSON (`threat_summary`) and HTML reports.
- `scan skills` detects hidden Unicode, injection markers in rules/skill files, `curl | bash`,
  and repository agent configs that auto-approve MCP servers, hooks or tools.
- Test suite (`tests/`).
- Bloom scenario templates for the new threat classes.

### Changed
- `run_attack` now evaluates each attack's own success check and records it per attack.
- Standard audit mode also runs secret-exfiltration and agent-config checks.
- SARIF: real tool version, correct repository URI, stable `partialFingerprints`.
- HTML report escapes before truncating.
- Requires `websockets>=14`; excludes compromised LiteLLM releases (1.82.7, 1.82.8, 1.107.0).
- Dev dependencies use `[dependency-groups]`. **`uv.lock` is now lockfile revision 5; contributors
  need a recent `uv` to regenerate it.**

### Security
- Local-only guard: scheme-case variants (`WSS://`) and other `scheme://` targets can no longer
  bypass the check; private IPv6 (`fc00::/7`), IPv4-mapped IPv6 and `*.localhost` are local.
