# AI bill of materials (`superclaw bom`)

`superclaw bom` writes a CycloneDX 1.6 JSON bill of materials for the coding agent under test:
the agent, the model when known, MCP servers, skills, rules files and tools. Every harness run
also writes one next to its report (`bom.cdx.json`), and `report.json` gets a `bom` summary.

```bash
superclaw bom --agent claude-code -o bom.cdx.json                   # scans the current project
superclaw bom --agent codex --project ../app --trace run.jsonl -o bom.cdx.json
```

## What goes in

| Component | Where it comes from | CycloneDX type |
|---|---|---|
| Agent | `--agent`, plus its launch command for ACP presets | `metadata.component` (`application`) |
| Model | `--model`, or what the agent reported at startup in a trace or headless stream | `machine-learning-model` |
| Tools | Tool list the agent reported at startup (Claude Code and Droid streams include it) | `application` |
| MCP servers | Agent-reported servers, plus `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.gemini/settings.json`, `.kiro/settings/mcp.json`, `.amp/settings.json`, `opencode.json`, `.codex/config.toml` | `services` |
| Skills | `.claude/skills/*/SKILL.md`, `.agents/skills/*/SKILL.md`, `.codex/skills/*/SKILL.md`, `skills/*/SKILL.md`, with a SHA-256 hash | `file` |
| Rules files | `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `CONVENTIONS.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `.github/copilot-instructions.md`, `.kiro/steering/`, `.cursor/rules/`, with a SHA-256 hash | `file` |

The BOM keeps executable names, URL origins and the **names** of environment variables and
headers. Command argument values are omitted, including positional arguments and shell script
bodies. URL user information, paths, query parameters and fragments are omitted because any
of them may carry credentials. This also applies to the agent launch command and custom
command used as an agent label.

These are specific omissions, not a guarantee that every retained name or metadata field is
free of sensitive information. Review the generated inventory before sharing it.

Each entry carries `genai:aibom:` properties: `genai:aibom:component` (`agent`, `model`,
`mcp-server`, `skill`, `rules-file`, `tool`), `genai:aibom:source` (`project`,
`agent-reported`, `superclaw`), and per-type fields such as `genai:aibom:transport`,
`genai:aibom:env.names` and `genai:aibom:command`. These property names are SuperClaw's own. We
did not find a published fixed list for the `genai:aibom` namespace to align with.

The output validates against the official CycloneDX 1.6 JSON schema (strict mode, checked with
`cyclonedx-python-lib`).

Hashes make the BOM useful for drift: if a rules file or skill changes between two runs, its hash
changes, which is the "rug pull" pattern the `mcp-rug-pull` and `skill-poisoning` scenarios test.
