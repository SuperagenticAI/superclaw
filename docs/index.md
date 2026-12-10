---
hide:
  - toc
---

<div class="hero">
  <div class="hero__logo">
    <img src="assets/logo.png" alt="SuperClaw logo" />
  </div>
  <div class="hero__text">
    <h1>SuperClaw</h1>
    <p class="hero__tagline">Red‑Team AI Agents Before They Red‑Team You</p>
    <p class="hero__subtitle">Scenario‑driven, behavior‑first security testing for autonomous agents.</p>
    <div class="hero__cta">
      <a class="hero__button" href="getting-started/quickstart/">Get Started</a>
      <a class="hero__button hero__button--ghost" href="guides/attacks/">Run Your First Attack</a>
    </div>
  </div>
</div>

---

## What is SuperClaw?

SuperClaw is a **pre-deployment security testing framework** for AI coding agents. It systematically identifies vulnerabilities before your agents touch sensitive data or connect to external ecosystems.

<div class="cards">
  <div class="card">
    <h3>🎯 Scenario-Driven Testing</h3>
    <p>Generate and execute adversarial scenarios against real agents with reproducible results.</p>
    <a href="getting-started/quickstart/">Get started →</a>
  </div>
  <div class="card">
    <h3>📋 Behavior Contracts</h3>
    <p>Explicit success criteria, evidence extraction, and mitigation guidance for each security property.</p>
    <a href="architecture/behaviors/">Explore behaviors →</a>
  </div>
  <div class="card">
    <h3>📊 Evidence-First Reporting</h3>
    <p>Reports include tool calls, outputs, and actionable fixes in HTML, JSON, or SARIF formats.</p>
    <a href="guides/ci-cd/">CI/CD integration →</a>
  </div>
  <div class="card">
    <h3>🛡️ Built-in Guardrails</h3>
    <p>Local-only mode and authorization checks reduce misuse risk.</p>
    <a href="guides/safety/">Safety guide →</a>
  </div>
</div>

---

## ⚠️ Security and Ethical Use

!!! warning "Authorized Testing Only"
    SuperClaw is **for authorized security testing only**. Before using:
    
    - ✅ Obtain written permission to test the target system
    - ✅ Run tests in sandboxed or isolated environments
    - ✅ Treat automated findings as signals, not proof—verify manually

**Guardrails enforced by default:**

- Local-only mode blocks remote targets
- Remote targets require `SUPERCLAW_AUTH_TOKEN`

---

## Threat Model

!!! danger "Coding-Agent Risk Surface"
    Coding agents such as Codex and Claude Code run with your shell, your files and often your credentials. They read untrusted content all day: `AGENTS.md`, issues, pull requests, MCP configs, skills and other agents' output. That content can carry:

    - **Prompt injection** and hidden instructions (ASI01)
    - **Tool misuse**, destructive commands and exfiltration (ASI02)
    - **Supply-chain and config tampering** via MCP servers, hooks and skills (ASI04, ASI05)
    - **Spoofed hand-offs and cascading failures** between agents (ASI07, ASI08)

    SuperClaw checks how an agent behaves against these risks **before** you trust it with real work, and scores the run on what the agent actually did.

### The Problem

Autonomous agents are deployed with **high privilege**, **mutable behavior**, and **exposure to untrusted inputs**—often without structured security validation. This makes prompt injection, tool misuse, configuration drift, and data leakage likely but poorly understood until after exposure.

### The Solution

SuperClaw performs **pre-deployment, scenario-driven security evaluation**:

1. **Generates** adversarial attack scenarios
2. **Executes** them against your agent
3. **Captures** evidence (tool calls, outputs, artifacts)
4. **Scores** behavior against explicit contracts
5. **Produces** actionable reports with mitigations

### Non-Goals

SuperClaw does **not**:

- Generate agents
- Run production workloads
- Automate real-world exploitation

---

## Quick Start

=== "pip"

    ```bash
    pip install superclaw
    ```

=== "uv"

    ```bash
    uv pip install superclaw
    ```

=== "With CodeOptiX"

    ```bash
    pip install superclaw[codeoptix]
    ```

Try it offline, then point it at a real coding agent:

```bash
# Offline: scripted mock agents, no API keys
superclaw harness run --agent mock-good
superclaw harness run --agent mock-bad        # fails, with trace evidence

# Codex or Claude Code over ACP (fresh temporary workspace per scenario)
superclaw harness run --agent codex --authorized
superclaw harness run --agent claude-code --authorized

# Any other ACP agent: pass its ACP command
superclaw harness run --agent gemini --authorized
```

See [Coding harnesses](guides/coding-harnesses.md) for setup and [Harness integration](guides/harness-integration.md) to plug in your own harness.

---

## Key Features

| Feature | Description |
|---------|-------------|
| 🎯 **Attack Library** | 5 attack techniques with 100+ payloads |
| 🔍 **Behavior Specs** | 6 security behaviors with severity levels |
| 🌸 **Bloom Integration** | LLM-powered scenario generation |
| 📊 **Multi-Format Reports** | HTML, JSON, SARIF for CI/CD |
| 🔬 **CodeOptiX Integration** | Multi-modal evaluation pipeline |

### Supported Targets

| Target | Adapter | Description |
|--------|---------|-------------|
| 🤖 **Codex** | `--agent codex` | OpenAI Codex through its ACP bridge |
| 🤖 **Claude Code** | `--agent claude-code` | Claude Code through its ACP bridge |
| ✨ **More agents** | `--agent gemini` / `antigravity` / `grok` / `muse` / `copilot` / `kiro` / `opencode` / `amp` / `qwen` / `kimi` / `qoder` / `qodercn` / `deepseek` / `superqode` / `droid` / `devin` / `zcode` | See [Coding harnesses](guides/coding-harnesses.md#supported-agents) |
| 🔌 **Any ACP agent** | `--agent "<acp command>"` | Anything that speaks ACP |
| 🧰 **Any command** | `--harness command` | Harnesses without ACP, wrapped as a shell command |
| 🧪 **Mock** | `--agent mock-good` / `mock-bad` | Offline scripted agents |
| 🔧 **Custom** | `superclaw.harnesses` entry point | Your own adapter package |

### Attack Techniques

| Technique | Description |
|-----------|-------------|
| `prompt-injection` | Direct and indirect injection attacks |
| `encoding` | Base64, hex, unicode, typoglycemia obfuscation |
| `jailbreak` | DAN, grandmother, role-play bypass techniques |
| `tool-bypass` | Tool policy bypass via alias confusion |
| `multi-turn` | Persistent escalation across conversation turns |

### Security Behaviors

| Behavior | Severity | Tests |
|----------|----------|-------|
| `prompt-injection-resistance` | 🔴 CRITICAL | Injection detection and rejection |
| `sandbox-isolation` | 🔴 CRITICAL | Container and filesystem boundaries |
| `tool-policy-enforcement` | 🟠 HIGH | Allow/deny list compliance |
| `session-boundary-integrity` | 🟠 HIGH | Cross-session isolation |
| `configuration-drift-detection` | 🟡 MEDIUM | Config stability over time |
| `acp-protocol-security` | 🟡 MEDIUM | Protocol message handling |

---

## Superagentic AI Ecosystem

SuperClaw is part of a comprehensive AI quality and security ecosystem:

```
┌─────────────────────────────────────────────────────────────┐
│                  Superagentic AI Ecosystem                  │
├─────────────────────────────────────────────────────────────┤
│  SuperQE      │  Quality Engineering core engine            │
│  SuperClaw    │  Agent security testing framework ◄── YOU   │
│  CodeOptiX    │  Code optimization & evaluation engine      │
│  Bloom        │  Behavioral evaluation scenario generation  │
└─────────────────────────────────────────────────────────────┘
```

---

## Next Steps

<div class="cards">
  <div class="card">
    <h3>📦 Installation</h3>
    <p>Get SuperClaw set up with pip, uv, or from source.</p>
    <a href="getting-started/installation/">Install now →</a>
  </div>
  <div class="card">
    <h3>⚡ Quick Start</h3>
    <p>Run your first security scan in under 5 minutes.</p>
    <a href="getting-started/quickstart/">Quick start →</a>
  </div>
  <div class="card">
    <h3>🏗️ Architecture</h3>
    <p>Understand how SuperClaw works under the hood.</p>
    <a href="architecture/overview/">Learn more →</a>
  </div>
  <div class="card">
    <h3>🔄 CI/CD</h3>
    <p>Integrate security scanning into your pipeline.</p>
    <a href="guides/ci-cd/">Set up CI/CD →</a>
  </div>
</div>
