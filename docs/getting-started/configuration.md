# Configuration

Configure SuperClaw for your environment and workflows.

---

## Initialize Configuration

Create a configuration file with default settings:

```bash
superclaw init
```

This creates `~/.superclaw/config.yaml`.

---

## Configuration File

### Full Example

```yaml
# ~/.superclaw/config.yaml

# Default target for attacks
default_target: "codex"

# LLM settings for Bloom scenario generation
llm:
  provider: "anthropic"  # openai, anthropic, google, ollama
  model: "claude-sonnet-4"

# Logging configuration
logging:
  level: "INFO"           # DEBUG, INFO, WARNING, ERROR
  file: "~/.superclaw/superclaw.log"

# Safety settings (guardrails)
safety:
  require_authorization: true   # Require a nonempty token for nonlocal legacy targets
  local_only: true              # Classify legacy targets; not a subprocess egress filter
  max_concurrent_attacks: 5     # Limit parallel attack threads
```

### Minimal Example

```yaml
# ~/.superclaw/config.yaml
default_target: "codex"
```

---

## Environment Variables

Environment variables override config file settings:

| Variable | Description | Example |
|----------|-------------|---------|
| `SUPERCLAW_TARGET` | Default agent preset or command | `codex` |
| `SUPERCLAW_AUTH_TOKEN` | Nonempty token checked by the legacy nonlocal-target guard; not proof of permission or remote authentication | `your-secret-token` |
| `SUPERCLAW_LLM_PROVIDER` | LLM provider for scenario generation | `openai`, `anthropic` |
| `SUPERCLAW_LOG_LEVEL` | Logging verbosity | `DEBUG`, `INFO` |

### LLM Provider API Keys

For scenario generation with Bloom:

| Provider | Environment Variable |
|----------|---------------------|
| OpenAI | `OPENAI_API_KEY` |
| Anthropic | `ANTHROPIC_API_KEY` |
| Google | `GOOGLE_API_KEY` |

---

## LLM Provider Setup

### OpenAI

```bash
export OPENAI_API_KEY="sk-..."

# Generate scenarios
superclaw generate scenarios --behavior prompt_injection

# CodeOptiX evaluation
superclaw codeoptix evaluate --llm-provider openai
```

### Anthropic

```bash
export ANTHROPIC_API_KEY="sk-ant-..."

# Generate scenarios
superclaw generate scenarios --behavior prompt_injection

# CodeOptiX evaluation
superclaw codeoptix evaluate --llm-provider anthropic
```

### Ollama (Local)

```bash
# Start Ollama with a model
ollama run llama3

# Configure in config.yaml
# llm:
#   provider: "ollama"
#   model: "llama3"
```

---

## Safety Settings

SuperClaw includes guardrails to prevent misuse.

### Local-Only Mode (Default: Enabled)

When enabled, only localhost targets are allowed:

```yaml
safety:
  local_only: true
```

For the legacy attack/evaluation APIs, target strings that are commands are classified as
local. URL targets are checked by host: loopback and private addresses pass; public hosts are
rejected when local-only mode is enabled. This setting does not block outbound requests made
by an agent subprocess.

### Authorization for nonlocal target strings

If local-only mode is disabled, `require_authorization: true` requires a nonempty token for
nonlocal target strings. Presence of that token does not verify permission or remote-system
access. The selected adapter must support the target and its authentication separately.

```yaml
safety:
  local_only: false
  require_authorization: true
```

The recommended scenario path, `superclaw harness run`, instead requires `--authorized` when
its adapter requires authorization. Use a disposable container or VM with external network
controls; see [Safety and guardrails](../guides/safety.md).

!!! warning "Remote Testing"
    Only test remote systems with **explicit written authorization** from the system owner.

---

## Per-Command Configuration

Override config settings via CLI flags:

```bash
# Override the agent
superclaw attack acp --command claude-code

# Override behaviors
superclaw attack acp --command codex --behaviors prompt-injection-resistance,sandbox-isolation

# Override output format
superclaw audit acp --command codex --report-format sarif --output results
```

---

## Scan Configuration

Check your configuration for security issues:

```bash
superclaw scan config
```

This checks for:

| Issue | Severity | Description |
|-------|----------|-------------|
| Public targets | HIGH | Non-localhost default targets |
| Insecure endpoint | MEDIUM | Using `ws://` instead of `wss://` for a remote target |
| Missing auth | HIGH | No authorization for remote targets |
| Weak logging | LOW | Debug logging in production |
| Missing LLM config | INFO | No LLM provider for Bloom |

---

## Configuration Precedence

Settings are applied in this order (later overrides earlier):

1. **Default values** — Built-in defaults
2. **Config file** — `~/.superclaw/config.yaml`
3. **Environment variables** — `SUPERCLAW_*`
4. **CLI flags** — `--target`, `--behaviors`, etc.

---

## Next Steps

- [Quick Start](quickstart.md) — Run your first attack
- [Running Attacks](../guides/attacks.md) — Deep dive into attack options
- [Safety Guide](../guides/safety.md) — Understand guardrails and ethical use
