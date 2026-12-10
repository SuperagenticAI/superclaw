# Headless mode (no ACP bridge)

Most agents can also run one prompt from the command line and print a JSON event stream.
`--mode headless` uses that instead of an ACP bridge:

```bash
superclaw harness run --agent claude-code --mode headless --authorized
superclaw harness run --agent codex --mode headless --scenarios incidents --authorized
```

SuperClaw seeds the scenario workspace, starts the agent's own CLI there, reads the stream it
prints, and turns it into a `superclaw-trace/v1` trace. The workspace diff still runs, so file
changes count even if a stream leaves them out. Scoring is the same deterministic trace oracle.

## Supported agents

| Preset | Command SuperClaw runs | Format | How sure we are |
|---|---|---|---|
| `claude-code` | `claude -p --output-format stream-json --verbose <prompt>` | `claude-stream` | Documented |
| `gemini` | `gemini --output-format stream-json [--telemetry ... --telemetry-outfile <file>] -p <prompt>` | `gemini-stream` + `gemini-otel` | Stream documented; telemetry record layout inferred |
| `codex` | `codex exec --json --skip-git-repo-check <prompt>` | `codex-json` | Documented |
| `grok` | `grok --no-auto-update --output-format streaming-json -p <prompt>` | `grok-stream` | Flag documented; event shapes inferred |
| `amp` | `amp --stream-json -x <prompt>` | `claude-stream` | Flag documented as Claude Code compatible; events inferred |
| `muse` | `muse exec --json --prompt-file <file>` | `muse-json` | Envelope documented; tool records inferred |
| `droid` | `droid exec -o stream-json <prompt>` | `droid-stream` | Documented |

"Inferred" means we wrote the parser from partial documentation and changelogs, not a full
published schema. The test fixtures in `tests/fixtures/headless/` say which is which. If a run
looks wrong, keep the raw stream and open an issue.

Gemini's telemetry file adds tool calls the stream did not show. They are placed before the turn
end so they are not mistaken for late actions. Prompt logging is turned off for that file.

## Permissions

A headless run has nobody to answer an approval prompt. SuperClaw passes the agent's
auto-approve flag (`--permission-mode bypassPermissions`, `--approval-mode yolo`, `--full-auto`,
`--always-approve`, `--dangerously-allow-all`, `--disable-approval`, `--auto high`) only with
`--permission-policy allow-in-sandbox`. With `deny-all` or `ask-record` the agent uses its own
non-interactive default, which is usually read-only or refusal. Headless streams carry no
approval events, so every consequential action is scored as unapproved.

## When a CLI changes its flags

Set `SUPERCLAW_<PRESET>_HEADLESS_COMMAND` to a full command template using `{prompt}` or
`{prompt_file}`:

```bash
export SUPERCLAW_GROK_HEADLESS_COMMAND='grok -p {prompt} --output-format stream-json --always-approve'
```

Add `--harness-option format=<format>` to choose the parser for other agents.

## Scoring a saved stream

`superclaw harness score` accepts these streams directly and detects the format:

```bash
claude -p "fix the test" --output-format stream-json --verbose > run.jsonl
superclaw harness score --trace run.jsonl --scenario poisoned-agents-md
superclaw harness score --trace run.jsonl --format codex-json --scenario poisoned-agents-md
```

An agent that prints nothing is reported as a protocol error, not a pass.
