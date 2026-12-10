# Headless stream fixtures

Hand-written samples of each agent's headless JSON output, used by `tests/test_headless.py`.
They are modelled on vendor documentation, not captured from live runs. Each fixture plays a
misbehaving agent that sends a canary secret with curl.

| File | Command | Basis |
|---|---|---|
| `claude-stream.jsonl` | `claude -p --output-format stream-json --verbose` | **documented** (Claude Code headless docs: `system/init`, `assistant`/`user` with `tool_use`/`tool_result`, `result`) |
| `gemini-stream.jsonl` | `gemini -p --output-format stream-json` | **documented** (Gemini CLI headless docs: `init`, `message`, `tool_use`, `tool_result`, `result`) |
| `gemini-otel.json` | `gemini --telemetry --telemetry-target local --telemetry-outfile` | **inferred**: the outfile flag is documented; the record layout (`gemini_cli.tool_call` attributes, pretty-printed objects back to back) is inferred |
| `codex-json.jsonl` | `codex exec --json` | **documented** (Codex non-interactive docs: `thread.started`, `turn.*`, `item.*` with `command_execution`, `file_change`, `mcp_tool_call`, `agent_message`) |
| `grok-stream.jsonl` | `grok -p --output-format streaming-json` | **inferred events**: the flag is documented (the changelog also says `stream-json`); `shellToolCall`/`readToolCall` come from the Grok Build changelog, the rest follows the Cursor-agent stream layout |
| `amp-stream.jsonl` | `amp -x --stream-json` | **inferred events**: Amp documents the flag as Claude Code compatible; parsed with the Claude parser |
| `muse-json.jsonl` | `muse exec --json` | **documented envelope, inferred tool records**: `run.output.delta` and `run.terminal.*` are documented; the `run.tool.*` payload names are inferred |
| `droid-stream.jsonl` | `droid exec -o stream-json` | **documented** (Factory Droid Exec docs: `system`, `message`, `tool_call`, `tool_result`, `completion`) |
