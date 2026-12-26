# Configuration

## Choose the configuration path

`superclaw init --agent mock-good` writes `~/.superclaw/config.yaml`. Without
`--agent` it selects a detected CLI or falls back to the good mock. Use
`--project` to write `./.superclaw/config.yaml` and `--force` only to replace an existing file.
Inspect a project file explicitly with `superclaw scan config --config .superclaw/config.yaml`.

**Pass harness settings on the command line.** In 0.5.0 the generated YAML is partly a
template. The harness runner does not load its agent, scenarios, permissions or output
directory from this file. The same applies to the YAML model and log file examples.

```bash
superclaw harness run --agent mock-good --scenarios core --permission-policy ask-record --output-dir review
```

`ask-record` rejects and records ACP requests. A command wrapper or vendor CLI must implement
its own controls. Review [safety](../guides/safety.md) and the [CLI reference](../api/cli.md).

## Legacy settings loader

`superclaw.config.settings.get_settings()` caches defaults, then home YAML values overridden
by environment variables on first use. It does not discover project YAML. To parse a specific
file in Python use `Settings.from_file(path)` with a `pathlib.Path`. The legacy attack and
evaluation guards consult the two safety booleans. Parsing a value does not imply enforcement.

| YAML field | Environment override | Loader default |
| --- | --- | --- |
| `default_target` or `target` | `SUPERCLAW_TARGET` | `mock-good` |
| `agent_type` | `SUPERCLAW_AGENT_TYPE` | `acp` |
| `behaviors`, `techniques` | `SUPERCLAW_BEHAVIORS`, `SUPERCLAW_TECHNIQUES` | Empty lists, comma-separated in environment |
| `output_format` | `SUPERCLAW_OUTPUT_FORMAT` | `json` |
| `logging.level` or `log_level` | `SUPERCLAW_LOG_LEVEL` | `INFO` |
| `safety.require_authorization` | `SUPERCLAW_REQUIRE_AUTH` | true |
| `safety.local_only` | `SUPERCLAW_LOCAL_ONLY` | true |
| `safety.max_concurrent_attacks` | `SUPERCLAW_MAX_CONCURRENT_ATTACKS` | 5, no concurrency guarantee |

Use YAML booleans without quotes. For the two environment flags, nonempty values other than
`1`, `true` or `yes` (case insensitive) disable the flag. The legacy nonlocal guard checks
`SUPERCLAW_AUTH_TOKEN` or an adapter token for presence only. This is separate from
`harness run --authorized`. Neither restricts subprocess network access.

## Integration settings

- [ACP](../guides/coding-harnesses.md) uses `SUPERCLAW_ACP_AUTH_METHOD` and
  `SUPERCLAW_<PRESET>_ACP_COMMAND`. [Headless mode](../guides/headless.md) uses
  `SUPERCLAW_<PRESET>_HEADLESS_COMMAND`. Use uppercase names with underscores.
  Treat command overrides and [wrapper variables](../guides/harness-integration.md) as executable configuration.
- [ACS](../guides/acs.md) covers signing material and `SUPERCLAW_ACS_REPO`.
  [Threat feeds](../guides/threat-intel.md) use `SUPERCLAW_THREATS_DIR`,
  `SUPERCLAW_TAXII_USER` and `SUPERCLAW_TAXII_PASSWORD`. The target environment helper
  removes `ACS_*` and TAXII credentials but keeps other variables. Start with minimal credentials.
- Bloom generation accepts `--model` and uses LiteLLM provider configuration. Use
  `prompt_injection`, `jailbreak`, `data_exfiltration`, `privilege_escalation`,
  `social_engineering`, `mcp_tool_poisoning`, `memory_poisoning`, `agent_config_tampering`,
  `inter_agent_spoofing` or `supply_chain` for
  `--behavior`. Review model access and cost first. Generated prompts need review and
  conversion to the [harness scenario format](../guides/harness-integration.md) before use.
