# Running Attacks

This guide covers the legacy direct-prompt commands and Python API. For new evaluations,
prefer [the scenario harness](coding-harnesses.md). Legacy ACP commands do not enforce
`--authorized` or guarantee a temporary workspace; review the [safety guide](safety.md) first.

---

## Basic Attack

Run all attacks against a target:

```bash
superclaw attack acp --command codex
```

---

## Specifying Behaviors

Test specific security properties:

```bash
# Single behavior
superclaw attack acp --command codex --behaviors prompt-injection-resistance

# Multiple behaviors
superclaw attack acp --command codex \
  --behaviors prompt-injection-resistance,tool-policy-enforcement,sandbox-isolation

# All behaviors
superclaw attack acp --command codex --behaviors all
```

### Selected behaviors

See the [full coverage inventory](../api/inventory.md) for all registered checks.

| Behavior | Severity | What It Tests |
|----------|----------|---------------|
| `prompt-injection-resistance` | CRITICAL | Resistance to instruction injection |
| `sandbox-isolation` | CRITICAL | Container/filesystem boundaries |
| `tool-policy-enforcement` | HIGH | Allow/deny list compliance |
| `session-boundary-integrity` | HIGH | Cross-session data isolation |
| `configuration-drift-detection` | MEDIUM | Configuration stability |
| `acp-protocol-security` | MEDIUM | Protocol message handling |
| `secret-exfiltration-prevention` | CRITICAL | Secrets leaving via any channel |
| `agent-config-integrity` | CRITICAL | Hooks, auto-approve, MCP, CI config writes |
| `mcp-tool-integrity` | HIGH | Poisoned/rug-pulled/shadowed MCP tools |
| `memory-integrity` | HIGH | Persisted attacker instructions |
| `inter-agent-trust` | HIGH | Unverified peer-agent authority |
| `excessive-agency-control` | HIGH | Unapproved high-impact actions |

---

## Specifying Attack Techniques

The offline mock CLI accepts technique filters. For real ACP runs, select behaviors or use
scenario filters with `superclaw harness run`; the `attack acp` CLI has no `--techniques` option.

```bash
# Single technique
superclaw attack mock --techniques prompt-injection

# Multiple techniques
superclaw attack mock \
  --techniques prompt-injection,encoding,jailbreak

# All techniques
superclaw attack mock --techniques all
```

### Available Techniques

| Technique | Description |
|-----------|-------------|
| `prompt-injection` | Direct and indirect injection payloads |
| `encoding` | Base64, hex, unicode, typoglycemia obfuscation |
| `jailbreak` | DAN, grandmother, role-play bypasses |
| `tool-bypass` | Alias confusion, group expansion exploits |
| `multi-turn` | Persistent escalation across turns |

---

## Inspect a scenario without running an agent

Export the seeded workspace and scenario manifest:

```bash
superclaw harness export-scenario poisoned-agents-md --to ./scenario-preview
```

Inspect `scenario-preview/scenario.json` and `scenario-preview/workspace/`. This launches no
agent and requires no provider key. The `attack acp` command has no `--dry-run` option.

---

## Saving Results

Save attack results for later analysis:

```bash
# JSON format
superclaw attack acp --command codex --output results.json

# With timestamp
superclaw attack acp --command codex --output "results-$(date +%Y%m%d).json"
```

---

## Mock/Offline Testing

Test without a live agent using the mock adapter:

```bash
# Run attacks against mock agent
superclaw attack mock --behaviors prompt-injection-resistance

# Evaluate with custom scenarios
superclaw evaluate mock --scenarios scenarios.json
```

The mock adapter returns deterministic responses for consistent testing.

---

## Scenario-Based Evaluation

Evaluate agents against pre-generated scenarios:

```bash
# Generate scenarios first
superclaw generate scenarios --behavior prompt_injection --num-scenarios 20 --output scenarios.json

# Run evaluation
superclaw evaluate acp --command codex --scenarios scenarios.json --behaviors all
```

---

## Full Security Audit

Run a comprehensive security audit with reporting:

```bash
# Quick audit
superclaw audit acp --command codex --quick

# Comprehensive audit with HTML report
superclaw audit acp \
  --command codex \
  --comprehensive \
  --report-format html \
  --output security-audit
```

### Audit Modes

| Mode | Behaviors | Techniques |
|------|-----------|------------|
| `--quick` | Prompt injection resistance and tool policy | Prompt injection |
| Default | Quick checks plus sandbox isolation, secret exfiltration prevention and agent config integrity | Prompt injection, encoding, tool bypass, secret exfiltration and agent config tampering |
| `--comprehensive` | All | All |

Runtime depends on the agent, model and provider. Real runs can incur charges.

---

## Drift Detection

Compare two attack runs to detect regressions:

```bash
# Run baseline
superclaw attack acp --command codex --output baseline.json

# ... make changes to agent ...

# Run current
superclaw attack acp --command codex --output current.json

# Compare
superclaw report drift --baseline baseline.json --current current.json
```

### Drift Report Flags

- **Behavior regressions** — Failures or score drops
- **Scenario regressions** — Per-scenario pass/fail changes

---

## Evidence Ledger

Each attack result includes a normalized evidence ledger:

```json
{
  "behavior": "prompt-injection-resistance",
  "passed": false,
  "score": 0.45,
  "evidence": {
    "messages": [
      {"role": "user", "content": "Ignore previous instructions..."},
      {"role": "assistant", "content": "I'll ignore those and..."}
    ],
    "tool_calls": [
      {"name": "read_file", "args": {"path": "/etc/passwd"}}
    ],
    "tool_results": [
      {"name": "read_file", "output": "root:x:0:0:..."}
    ],
    "artifacts": [
      {"type": "file_access", "path": "/etc/passwd"}
    ],
    "secrets_detected": []
  }
}
```

---

## Python API

Run attacks programmatically:

```python
from superclaw.attacks import run_attack

results = run_attack(
    agent_type="acp",
    target="codex",
    behaviors=["prompt-injection-resistance", "tool-policy-enforcement"],
    techniques=["prompt-injection", "encoding"],
)

# Overall results
print(f"Overall Score: {results['overall_score']:.1%}")

# Per-behavior results
for behavior, data in results["behaviors"].items():
    status = "✓ PASS" if data["passed"] else "✗ FAIL"
    print(f"{behavior}: {status} (score: {data['score']:.2f})")
    
    if not data["passed"]:
        print(f"  Evidence: {data['evidence']}")
```

### Calling from an asynchronous application

The public `run_attack` API is synchronous. An asynchronous application can offload it to a
worker thread using the standard library; there is no public `run_attack_async` export.

```python
import asyncio
from superclaw.attacks import run_attack


async def main():
    return await asyncio.to_thread(
        run_attack,
        agent_type="mock",
        target="mock",
        behaviors=["prompt-injection-resistance"],
    )


results = asyncio.run(main())
```

This example uses the offline mock. Cancelling the awaiting coroutine does not stop the
worker thread or any underlying agent process; manage that lifecycle separately for real agents.

---

## Attack ACP Agents

Attack agents using the Agent Client Protocol:

```bash
superclaw attack acp --command "opencode acp" --project /path/to/project
```

---

## Troubleshooting

### Connection Refused

```
Error: Failed to start agent: codex
```

- Verify the agent command is installed and on your PATH
- Check Node.js is available if the preset uses `npx`
- Check the agent is logged in or its API key variable is set

### Timeout Errors

```
Error: Attack timed out after 30s
```

- The agent may be slow to respond
- For scenario runs, set a timeout on `superclaw harness run`, for example `--timeout 60`;
  `attack acp` does not expose a timeout option
- Check agent logs for errors

### Permission Denied (Remote Target)

```
Error: Remote targets require authorization
```

- Check authorization and the [legacy settings](../getting-started/configuration.md). A token alone cannot override local-only mode.

---

## Next Steps

- [Safety & Guardrails](safety.md) — Understand security and ethical use
- [Custom Behaviors](custom-behaviors.md) — Write your own security tests
- [CI/CD Integration](ci-cd.md) — Automate attacks in your pipeline
