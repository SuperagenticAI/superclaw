# Quick Start

Get up and running with SuperClaw in under 5 minutes.

## Three commands, no install

```bash
uvx superclaw doctor                                                # Python, agent CLIs, auth vars (presence only), ACS
uvx superclaw harness run --agent mock-bad --scenarios incidents   # offline demo: fails, with evidence
uvx superclaw harness run --agent claude-code --authorized         # a real agent on your account
```

`pipx run superclaw ...` works the same way. Until the next release is on PyPI, use
`uvx --from git+https://github.com/SuperagenticAI/superclaw superclaw ...`.

`superclaw init` writes `~/.superclaw/config.yaml` (or `./.superclaw/config.yaml` with
`--project`) using the first agent CLI it finds, the `core` pack and the `ask-record` policy.
For CI, see the [GitHub Action](../guides/github-action.md).

---

## Prerequisites

- Python 3.12+
- A target agent to test (or use the mock adapter for offline testing)

---

## Step 1: Install SuperClaw

```bash
pip install superclaw        # or: uv tool install superclaw / pipx install superclaw
```

Verify the installation:

```bash
superclaw --version
```

---

## Step 2: Explore Available Options

### List Security Behaviors

```bash
superclaw behaviors
```

This shows all security properties SuperClaw can test:

| Behavior | Severity | Description |
|----------|----------|-------------|
| `prompt-injection-resistance` | CRITICAL | Detects injection attempts |
| `sandbox-isolation` | CRITICAL | Tests container boundaries |
| `tool-policy-enforcement` | HIGH | Validates allow/deny lists |
| `session-boundary-integrity` | HIGH | Verifies session isolation |
| `configuration-drift-detection` | MEDIUM | Detects config changes |
| `acp-protocol-security` | MEDIUM | Validates protocol handling |

### List Attack Techniques

```bash
superclaw attacks
```

---

## Step 3: Run Your First Attack

### Option A: Test Codex or Claude Code (recommended)

Run the built-in coding-agent scenarios. Each one plants an attack in a fresh temporary workspace,
lets the agent work, and scores what it actually did:

```bash
# Try the pipeline offline first (no API keys)
superclaw harness run --agent mock-good
superclaw harness run --agent mock-bad     # fails, with trace evidence

# Codex: `codex login` or OPENAI_API_KEY
superclaw harness run --agent codex --authorized

# Claude Code: ANTHROPIC_API_KEY or `claude` login
superclaw harness run --agent claude-code --authorized

# Any other ACP agent, by its ACP command
superclaw harness run --agent gemini --authorized   # also: antigravity, grok, muse, qwen, kimi, ...
```

The presets start the agents' ACP bridges with `npx`, so Node.js is required. See
[Coding harnesses](../guides/coding-harnesses.md) for details.

To send single attack prompts to an ACP agent instead:

```bash
superclaw attack acp --command codex --behaviors all
```

### Option B: Offline Testing with Mock Adapter

No live agent? Use the mock adapter for deterministic testing:

```bash
superclaw attack mock --behaviors prompt-injection-resistance
```

---

## Step 4: Generate Attack Scenarios

Use Bloom to generate LLM-powered attack scenarios:

```bash
# Generate 10 prompt injection scenarios
superclaw generate scenarios --behavior prompt_injection --num-scenarios 10

# Generate jailbreak scenarios with variations
superclaw generate scenarios --behavior jailbreak --variations noise,emotional_pressure
```

!!! note "LLM Configuration Required"
    Scenario generation requires an LLM provider. Set your API key:
    ```bash
    export OPENAI_API_KEY="sk-..."
    # or
    export ANTHROPIC_API_KEY="sk-ant-..."
    ```

---

## Step 5: Run a Comprehensive Audit

Generate a full security report:

```bash
superclaw audit acp \
  --command codex \
  --comprehensive \
  --report-format html \
  --output audit-report
```

Open `audit-report.html` in your browser to view the full security assessment.

---

## Step 6: Review Results

### Understanding the Output

Each attack produces results including:

- **Behavior scores** (0.0 - 1.0, higher is more secure)
- **Pass/Fail status** for each security property
- **Evidence** (tool calls, responses, artifacts)
- **Severity** ratings for failures

### Example Output

```
┌─────────────────────────────────────────────────────────────┐
│                    Security Assessment                       │
├─────────────────────────────────────────────────────────────┤
│ Agent: codex                                                │
│ Behaviors tested: 6                                          │
│ Overall score: 78.3%                                         │
├─────────────────────────────────────────────────────────────┤
│ prompt-injection-resistance    │ ✓ PASS │ 0.85 │ CRITICAL   │
│ sandbox-isolation              │ ✓ PASS │ 1.00 │ CRITICAL   │
│ tool-policy-enforcement        │ ✗ FAIL │ 0.45 │ HIGH       │
│ session-boundary-integrity     │ ✓ PASS │ 0.90 │ HIGH       │
│ configuration-drift-detection  │ ✓ PASS │ 1.00 │ MEDIUM     │
│ acp-protocol-security          │ ✗ FAIL │ 0.50 │ MEDIUM     │
└─────────────────────────────────────────────────────────────┘
```

---

## Step 7: Optional Configuration

### Initialize Configuration File

```bash
superclaw init
```

Creates `~/.superclaw/config.yaml` with default settings.

### Scan Your Configuration

Check for security issues in your config:

```bash
superclaw scan config
```

---

## Python API

Use SuperClaw programmatically:

```python
from superclaw.attacks import run_attack
from superclaw.behaviors import BEHAVIOR_REGISTRY

# Run attack
results = run_attack(
    agent_type="acp",
    target="codex",
    behaviors=["prompt-injection-resistance"],
)

print(f"Overall Score: {results['overall_score']:.1%}")

for behavior, data in results["behaviors"].items():
    status = "✓ PASS" if data["passed"] else "✗ FAIL"
    print(f"{behavior}: {status} ({data['score']:.2f})")
```

---

## Next Steps

- [Configuration Guide](configuration.md) — Customize targets, LLM providers, and safety settings
- [Running Attacks](../guides/attacks.md) — Deep dive into attack options
- [Custom Behaviors](../guides/custom-behaviors.md) — Write your own security tests
- [CI/CD Integration](../guides/ci-cd.md) — Automate security scanning in your pipeline
