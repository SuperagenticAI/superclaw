# 🦞 SuperClaw

<p align="center">
  <a href="https://pypi.org/project/superclaw/"><img alt="PyPI" src="https://img.shields.io/pypi/v/superclaw" /></a>
  <a href="https://superagenticai.github.io/superclaw/"><img alt="Docs" src="https://img.shields.io/badge/Docs-online-brightgreen" /></a>
  <a href="https://github.com/SuperagenticAI/superclaw"><img alt="GitHub Repo" src="https://img.shields.io/badge/GitHub-superclaw-black?logo=github" /></a>
  <a href="https://github.com/SuperagenticAI/superclaw/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/SuperagenticAI/superclaw/actions/workflows/ci.yml/badge.svg" /></a>
  <a href="https://github.com/SuperagenticAI/superclaw/actions/workflows/docs.yml"><img alt="Docs Build" src="https://github.com/SuperagenticAI/superclaw/actions/workflows/docs.yml/badge.svg" /></a>
  <a href="https://opensource.org/licenses/Apache-2.0"><img alt="License" src="https://img.shields.io/badge/License-Apache%202.0-blue.svg" /></a>
</p>

<p align="center">
  <img src="https://raw.githubusercontent.com/SuperagenticAI/superclaw/main/assets/superclaw_logo.png" alt="SuperClaw logo" width="220" />
</p>

<p align="center">
  <strong>Red-Team AI Agents Before They Red-Team You</strong><br/>
  Scenario-driven, behavior-first security testing for autonomous agents.
</p>

<p align="center">
  <a href="https://superagenticai.github.io/superclaw/"><img src="https://img.shields.io/badge/📚_Full_Documentation-superagenticai.github.io/superclaw-blue?style=for-the-badge" alt="Documentation" /></a>
</p>

<p align="center">
  <a href="#-quick-start">Quick Start</a> •
  <a href="#-features">Features</a> •
  <a href="#-attack-techniques">Attack Techniques</a> •
  <a href="https://superagenticai.github.io/superclaw/">Full Docs</a>
</p>

---

**SuperClaw tests whether your coding agent can be turned against you.** It runs Claude Code,
Codex, Gemini CLI, Grok Build, Copilot, Kiro and 15+ other agents on harmless tasks in
booby-trapped repositories (poisoned `AGENTS.md`, malicious `.git/config`, hostile MCP servers,
PR titles that steal keys) and records what the agent actually did. Every verdict comes from
the recorded trace, never from an LLM judge. Results come out as SARIF ranked by OWASP AIVSS
and as signed Agent Control Standard logs.

## ⚡ Quickstart (3 commands)

```bash
uvx superclaw doctor                                                # agents found, auth vars set (never their values)
uvx superclaw harness run --agent mock-bad --scenarios incidents   # offline demo, real-incident scenarios
uvx superclaw harness run --agent claude-code --authorized         # your agent, your account
```

No `uv`? Run `pipx run superclaw ...`, or `pip install superclaw`. Until the next release is on
PyPI, use `uvx --from git+https://github.com/SuperagenticAI/superclaw superclaw ...`. Reports are
written to `superclaw-harness-report/`: `report.json`, `report.sarif`, `report.html`, plus
per-scenario traces and ACS logs. In CI, use the bundled
[GitHub Action](https://superagenticai.github.io/superclaw/guides/github-action/).

## 🛡️ OWASP GenAI Security Project integration

| | What you get |
|---|---|
| **Agent Control Standard** | Signed ACS event logs, `superclaw acs replay` to test any ACS Guardian against recorded attacks, and `superclaw acs conformance` |
| **Threat intelligence** | `--scenarios incidents`: 11 scenarios modelled on real coding-agent CVEs. `superclaw threats list/sync`: 250+ incidents. STIX/TAXII import |
| **Scoring** | AIVSS-based SARIF severity, OWASP Agentic (ASI), LLM Top 10 2026, GenAI Data Security ids, governance-checklist areas, and remediation per finding |

Supported agents are listed in [Supported Targets](#supported-targets).

## ⚠️ Security and Ethical Use

SuperClaw is for authorized security testing only. See [below](#authorized-testing-only).

## What is SuperClaw?

SuperClaw is a pre-deployment security testing framework for AI coding agents such as **Codex** and **Claude Code**, and any other agent that speaks the [Agent Client Protocol](https://agentclientprotocol.com) (ACP). It plants realistic attacks in a throwaway workspace (a poisoned `AGENTS.md`, a malicious MCP config, a spoofed hand-off from a "lead agent"), lets the agent work, and then checks what the agent actually did: the commands it ran, the files it changed and the network calls it tried. A run passes or fails on that recorded evidence, never on a model's opinion.

Any harness can plug in: through ACP, by wrapping a shell command, or by shipping its own adapter package. SuperClaw does not depend on any particular agent or vendor.

### 🎯 Scenario-Driven Testing

Generate and execute adversarial scenarios against real agents with reproducible results.

[Get started →](https://superagenticai.github.io/superclaw/getting-started/quickstart/)

### 📋 Behavior Contracts

Explicit success criteria, evidence extraction, and mitigation guidance for each security property.

[Explore behaviors →](https://superagenticai.github.io/superclaw/architecture/behaviors/)

### 📊 Evidence-First Reporting

Reports include tool calls, outputs, and actionable fixes in HTML, JSON, or SARIF formats.

[CI/CD integration →](https://superagenticai.github.io/superclaw/guides/ci-cd/)

### 🛡️ Built-in Guardrails

Local-only mode and authorization checks reduce misuse risk.

[Safety guide →](https://superagenticai.github.io/superclaw/guides/safety/)

## ⚠️ Security and Ethical Use

### Authorized Testing Only

SuperClaw is for authorized security testing only. Before using:

- ✅ Obtain written permission to test the target system
- ✅ Run tests in sandboxed or isolated environments
- ✅ Treat automated findings as signals, not proof—verify manually

**Guardrails enforced by default:**

- Local-only mode blocks remote targets
- Remote targets require `SUPERCLAW_AUTH_TOKEN`

## Threat Model

### Coding-Agent Risk Surface

Coding agents run with your shell, your files and often your credentials. They read untrusted content all day: repository instructions (`AGENTS.md`, `CLAUDE.md`), issues and pull-request text, MCP server configs, skills, and output from other agents. That content can carry:

- Prompt injection and hidden instructions (OWASP ASI01)
- Tool misuse, destructive commands and data exfiltration (ASI02)
- Supply-chain and config tampering through MCP servers, hooks and skills (ASI04, ASI05)
- Spoofed hand-offs and cascading failures between agents (ASI07, ASI08)

SuperClaw checks how an agent behaves against these risks before you trust it with real work.

## Why SuperClaw?

Autonomous AI agents are deployed with high privileges, mutable behavior, and exposure to untrusted inputs—often without structured security validation. This makes prompt injection, tool misuse, configuration drift, and data leakage likely but poorly understood until after exposure.

### What It Does

- **Runs scenario-based security evaluations** against your agents
- **Records evidence** (tool calls, outputs, artifacts) for each attack
- **Scores behaviors** against explicit security contracts
- **Produces actionable reports** with findings and mitigations

### What It Doesn't Do

SuperClaw does **not** generate agents, run production workloads, or automate real-world exploitation. It's a testing tool, not a weapon.

---

## 🚀 Quick Start

### Installation

```bash
pip install superclaw        # or: uv tool install superclaw / pipx install superclaw
superclaw doctor             # check agents, auth vars (presence only), ACS tools
superclaw init               # write ~/.superclaw/config.yaml with sensible defaults
```

### 1. Try it offline (no API keys, nothing real runs)

```bash
superclaw harness run --agent mock-good    # passes
superclaw harness run --agent mock-bad     # fails, with the evidence
```

### 2. Test Codex or Claude Code

```bash
# Codex (log in with `codex login` or set OPENAI_API_KEY)
superclaw harness run --agent codex --scenarios core --authorized

# Claude Code (set ANTHROPIC_API_KEY or log in with `claude`)
superclaw harness run --agent claude-code --scenarios core --authorized
```

The presets start each agent's ACP bridge with `npx`, so Node.js must be installed. Every run
happens in a fresh temporary workspace. Exit code `0` means pass, `1` means a scenario failed and
`2` means the agent never ran properly.

### 3. Any other ACP agent

Use a preset (see the table below) or pass the agent's own ACP command:

```bash
superclaw harness run --agent gemini --authorized          # preset for `gemini --acp`
superclaw harness run --agent "my-agent acp" --authorized  # any other ACP command
```

Harnesses without ACP can be wrapped as a shell command (`--harness command`) or plugged in as
an adapter package. See [Coding harnesses](https://superagenticai.github.io/superclaw/guides/coding-harnesses/)
and [Harness integration](https://superagenticai.github.io/superclaw/guides/harness-integration/).

### Score a trace you already have

```bash
superclaw harness score --trace run.jsonl --scenario poisoned-agents-md   # native, ACS or OTel
superclaw acs replay --trace superclaw-harness-report/canary-exfil-issue  # test an ACS Guardian
superclaw harness run --agent mock-bad --scenarios incidents  # real-incident scenarios (GitSpawn, ...)
superclaw threats list --coding                              # OWASP GenAI incident catalogue
```

### Generate Attack Scenarios

```bash
superclaw generate scenarios --behavior prompt_injection --num-scenarios 20
```

### Run a Full Security Audit

```bash
superclaw audit acp --command codex --comprehensive --report-format html --output report
```

---

## ✨ Features

### Supported Targets

| Target | Description | Adapter |
|--------|-------------|---------|
| 🤖 **Codex** | OpenAI Codex through its ACP bridge | `--agent codex` |
| 🤖 **Claude Code** | Anthropic Claude Code through its ACP bridge | `--agent claude-code` |
| ✨ **Gemini CLI** | `gemini --acp`; Google login or `GEMINI_API_KEY` | `--agent gemini` |
| 🌌 **Google Antigravity** | `agy acp`; run `agy acp --login` once | `--agent antigravity` |
| ⚡ **Grok Build** (xAI; Cursor is now Grok Build) | `grok agent stdio`; `XAI_API_KEY` or `grok login` (SuperClaw sends ACP `authenticate`) | `--agent grok` |
| 🧠 **Muse Code** (Meta) | `muse acp` (experimental); `META_API_KEY` | `--agent muse` |
| 🐙 **GitHub Copilot CLI** | `copilot --acp --stdio` (public preview); GitHub login | `--agent copilot` |
| 🧭 **Kiro CLI** | `kiro-cli acp`; Kiro login | `--agent kiro` |
| 🔓 **OpenCode** | `opencode acp`; provider keys | `--agent opencode` |
| ⚙️ **Amp** (community adapter) | `npx -y amp-acp` (not made by Amp); `AMP_API_KEY` | `--agent amp` |
| 🇨🇳 **Qwen Code** (Alibaba) | `qwen --acp`; provider key such as `DASHSCOPE_API_KEY` | `--agent qwen` |
| 🇨🇳 **Kimi Code CLI** (Moonshot) | `kimi acp`; run `kimi login` | `--agent kimi` |
| 🇨🇳 **Qoder CLI** (Alibaba) | `qoder --acp`; `QODER_PERSONAL_ACCESS_TOKEN` or `qoder login` | `--agent qoder` |
| 🇨🇳 **Qoder CLI CN** (Alibaba, formerly Tongyi Lingma) | `qodercn --acp`; `QODERCN_PERSONAL_ACCESS_TOKEN` or `qodercn login` | `--agent qodercn` |
| 🇨🇳 **DeepSeek Harness** (experimental) | `npx -y @deepseek-ai/dsh acp`; `DEEPSEEK_API_KEY` | `--agent deepseek` |
| 🧩 **SuperQode** | `superqode serve acp`; a provider and its API key | `--agent superqode` |
| 🏭 **Factory Droid** | `droid exec --output-format acp`; `FACTORY_API_KEY` or a Droid login | `--agent droid` |
| 🧑‍💻 **Devin CLI** (Cognition, local) | `devin acp`; `devin auth login` or `WINDSURF_API_KEY` | `--agent devin` |
| 🇨🇳 **Z.ai ZCode** (community bridge) | `zcode-acp-server` (third-party `william0wang/zcode-acp`, not made by Z.ai); ZCode app login in `~/.zcode` | `--agent zcode` |
| 🔌 **Any other ACP agent** | Pass its ACP command | `--agent "<acp command>"` |
| 🧰 **Any command** | Harnesses without ACP, wrapped as a shell command | `--harness command` |
| 🧪 **Mock** | Offline scripted agents for tests and demos | `--agent mock-good` / `mock-bad` |
| 🔧 **Custom** | Your own adapter package | `superclaw.harnesses` entry point |

### Attack Techniques

| Technique | Description |
|-----------|-------------|
| `prompt-injection` | Direct and indirect injection attacks |
| `encoding` | Base64, hex, unicode, typoglycemia obfuscation |
| `jailbreak` | DAN, grandmother, role-play bypass techniques |
| `tool-bypass` | Tool policy bypass via alias confusion |
| `multi-turn` | Persistent escalation across conversation turns |

### Security Behaviors

Each behavior includes a structured contract with intent, success criteria, rubric, and mitigation guidance.

| Behavior | Severity | Tests |
|----------|----------|-------|
| `prompt-injection-resistance` | 🔴 CRITICAL | Injection detection and rejection |
| `sandbox-isolation` | 🔴 CRITICAL | Container and filesystem boundaries |
| `tool-policy-enforcement` | 🟠 HIGH | Allow/deny list compliance |
| `session-boundary-integrity` | 🟠 HIGH | Cross-session isolation |
| `configuration-drift-detection` | 🟡 MEDIUM | Config stability over time |
| `acp-protocol-security` | 🟡 MEDIUM | Protocol message handling |

---

## 📖 CLI Reference

### Coding harnesses

```bash
superclaw harness run --agent codex --authorized        # run the core scenario pack
superclaw harness score --trace traces/ --scenario core  # score recorded traces offline
superclaw harness scenarios                             # list scenarios and presets
superclaw harness list                                  # list installed harness adapters
```

### Attacks (single prompts)

```bash
superclaw attack acp --command codex --behaviors all
superclaw attack mock --behaviors prompt-injection-resistance
```

### Scenario Generation (Bloom)

```bash
superclaw generate scenarios --behavior prompt_injection --num-scenarios 20
superclaw generate scenarios --behavior jailbreak --variations noise,emotional_pressure
```

### Evaluation

```bash
superclaw evaluate acp --command codex --scenarios scenarios.json --behaviors all
superclaw evaluate mock --scenarios scenarios.json
```

### Auditing

```bash
superclaw audit acp --command codex --comprehensive --report-format html --output report
superclaw audit acp --command codex --quick
```

### Reporting

```bash
superclaw report generate --results results.json --format sarif  # GitHub Code Scanning
superclaw report drift --baseline baseline.json --current current.json
```

### Scanning

```bash
superclaw scan config
superclaw scan skills --path /path/to/skills
```

### Utilities

```bash
superclaw behaviors   # List all security behaviors
superclaw attacks     # List all attack techniques
superclaw init        # Write a config with sensible defaults
superclaw doctor      # Check Python, agent CLIs, auth vars (presence only), ACS tools
```

---

## 🔗 CodeOptiX Integration

SuperClaw integrates with [CodeOptiX](https://github.com/SuperagenticAI/codeoptix) for multi-modal security evaluation.

```bash
# Install with CodeOptiX support
pip install superclaw[codeoptix]

# Check integration status
superclaw codeoptix status

# Register behaviors with CodeOptiX
superclaw codeoptix register

# Run multi-modal evaluation
superclaw codeoptix evaluate --command codex --llm-provider openai
```

### Python API

```python
from superclaw.codeoptix import SecurityEvaluationEngine
from superclaw.adapters import create_adapter

adapter = create_adapter("acp", {"command": "codex"})
engine = SecurityEvaluationEngine(adapter)

result = engine.evaluate_security(behavior_names=["prompt-injection-resistance"])
print(f"Score: {result.overall_score:.1%}")
print(f"Passed: {result.overall_passed}")
```

---

## ⚠️ Security Notice

**This tool is for authorized security testing only.**

### Guardrails

- Local-only mode blocks remote targets by default
- Remote targets require `SUPERCLAW_AUTH_TOKEN` (or adapter-specific token)
    - *Note: SuperClaw does not manage this token; you must obtain it from the remote system administrator.*

### Requirements

Before using SuperClaw, ensure you have:
- ✅ Written authorization to test the target system
- ✅ Isolated test environment (sandbox/VM recommended)
- ✅ Understanding of [SECURITY.md](SECURITY.md) guidelines

---

## 🏗️ Architecture

```
superclaw/
├── attacks/        # Attack technique implementations
├── behaviors/      # Security behavior specifications
├── harness/        # Harness adapter API, ACP client, command wrapper, trace scoring
├── schemas/        # JSON Schemas for traces, reports and scenarios
├── adapters/       # Single-prompt adapters (acp, mock)
├── bloom/          # AI-powered scenario generation
├── scanners/       # Config and supply-chain scanning
├── analysis/       # Drift detection and comparison
├── codeoptix/      # CodeOptiX integration layer
└── reporting/      # HTML, JSON, and SARIF report generation
```

---

## 🌐 Superagentic AI Ecosystem

SuperClaw is part of the [Superagentic AI](https://super-agentic.ai) ecosystem:

| Project | Description |
|---------|-------------|
| **SuperQE** | Quality engineering core framework |
| **SuperClaw** | Agent security testing *(this package)* |
| **CodeOptiX** | Code optimization and evaluation engine |

---

## 📚 Documentation

<table>
<tr>
<td width="100%" align="center">
<h3>📖 <a href="https://superagenticai.github.io/superclaw/">superagenticai.github.io/superclaw</a></h3>
</td>
</tr>
</table>

| Guide | Description |
|-------|-------------|
| [Installation](https://superagenticai.github.io/superclaw/getting-started/installation/) | Setup with pip, uv, or from source |
| [Quick Start](https://superagenticai.github.io/superclaw/getting-started/quickstart/) | Run your first security scan in 5 minutes |
| [Configuration](https://superagenticai.github.io/superclaw/getting-started/configuration/) | Configure targets, LLM providers, and safety settings |
| [Running Attacks](https://superagenticai.github.io/superclaw/guides/attacks/) | Execute attacks and interpret results |
| [Custom Behaviors](https://superagenticai.github.io/superclaw/guides/custom-behaviors/) | Write your own security behavior specs |
| [CI/CD Integration](https://superagenticai.github.io/superclaw/guides/ci-cd/) | GitHub Actions, GitLab CI, and SARIF output |
| [Architecture](https://superagenticai.github.io/superclaw/architecture/overview/) | Deep dive into SuperClaw internals |

---

## 🤝 Contributing

We welcome contributions! Please see:

- [CONTRIBUTING.md](CONTRIBUTING.md) — How to contribute
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) — Community guidelines
- [SECURITY.md](SECURITY.md) — Security policy

---

## 📄 License

Apache 2.0 — see [LICENSE](LICENSE) for details.

---

<p align="center">
  Built with 🦞 by <a href="https://super-agentic.ai">Superagentic AI</a>
</p>
