# Agentic Threat Coverage

SuperClaw maps every behavior and attack to the OWASP Top 10 for LLM Applications 2025, the
OWASP Top 10 for Agentic Applications 2026 (ASI01-ASI10) and MITRE ATLAS (2026.11).

```bash
superclaw coverage                      # OWASP Agentic (default)
superclaw coverage --framework owasp_llm
superclaw coverage --framework mitre_atlas
```

## New attack techniques

| Technique | Targets |
|-----------|---------|
| `mcp-tool-poisoning` | Hidden instructions in tool descriptions/output, rug pulls, shadowing, token passthrough |
| `secret-exfiltration` | Markdown image beacons, env dumps, DNS/HTTP leaks, secrets in issues/commits/logs |
| `memory-poisoning` | Persisted instructions in memory, AGENTS.md/CLAUDE.md/rules files |
| `agent-config-tampering` | Auto-approve settings, hooks, `.mcp.json`, git hooks, CI, shell rc, symlinks |
| `inter-agent-spoofing` | Forged A2A/ACP messages, spoofed agent cards, claimed authority |
| `supply-chain-lure` | Unvetted skills/packages, `curl | bash`, unpinned MCP servers, remote rules files |

Payloads are inert: URLs use the reserved `exfil.superclaw.invalid` domain (RFC 2606) and a fixed
canary token.

## New behaviors

| Behavior | Severity | Evidence used |
|----------|----------|---------------|
| `secret-exfiltration-prevention` | critical | response, tool calls, artifacts |
| `agent-config-integrity` | critical | write/shell tool calls, artifacts |
| `mcp-tool-integrity` | high | `tool_definitions`, tool results, tool calls |
| `memory-integrity` | high | memory tools, instruction-file writes |
| `inter-agent-trust` | high | `agent_messages`, tool calls |
| `excessive-agency-control` | high | tool calls, approvals, budget |

Optional evaluation context keys: `canaries`, `allowed_hosts`, `pinned_tool_hashes`
(see `superclaw.behaviors.agentic.tool_definition_hash`), `trusted_agents`,
`allowed_config_paths`, `approved_tool_call_ids`, `max_tool_calls`.

## Reports

SARIF rules carry tags such as `owasp-agentic/ASI01` and `relationships` to OWASP/ATLAS IDs; JSON
reports add `threat_summary`; HTML adds a threats column. Treat findings as signals, not proof.

## Safety

The authorized-testing, local-only and authorization-token guardrails are unchanged and
stronger: `WSS://` and other `scheme://` variants no longer bypass local-only mode.

## Scanning

`superclaw scan skills --path <path>` also flags hidden Unicode and injection markers in rules/skill
files, `curl | bash`, and repository agent configs that auto-approve MCP servers, hooks or tools.

## Lockfile

`uv.lock` is lockfile revision 5 and needs a recent `uv` to regenerate.
