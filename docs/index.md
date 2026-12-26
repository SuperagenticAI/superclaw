---
hide:
  - toc
---

<div class="hero">
  <div class="hero__logo">
    <img src="assets/superclaw-logo.png" alt="SuperClaw logo" />
  </div>
  <div class="hero__text">
    <h1>SuperClaw</h1>
    <p class="hero__tagline">Agentic AI security layer for coding agents</p>
    <p class="hero__subtitle">Advisory security evaluations for agent development and CI. Red-team scenarios, trace evidence and reviewable findings across agent harnesses.</p>
    <div class="hero__cta">
      <a class="hero__button" href="getting-started/quickstart/">Get started</a>
      <a class="hero__button hero__button--ghost" href="guides/coding-harnesses/">Supported agents</a>
    </div>
  </div>
</div>

## What is SuperClaw?

[Agent security assessment and adoption plan](guides/security-assessment.md) · [Built-in coverage inventory](api/inventory.md)

**New in 0.5.0** · [Operating security controls](guides/security-controls.md)
covers strict evidence checks, delegated permissions, host policy enforcement, linked
sessions and incident response. Try the offline workflow from the repository root.

```bash
uv run --frozen superclaw security sessions --agent mock-good
uv run --frozen superclaw security drill --responder ops
```


Coding agents run with your shell, your files and often your credentials, and they read untrusted
text all day: `AGENTS.md`, issues, PR titles, MCP configs, skills and other agents' output.
SuperClaw adds an advisory security evaluation step to that workflow. It runs planted
red-team scenarios and scores the **trace evidence**: tool calls, approvals, file writes and
canary hits. The harness verdict uses a deterministic oracle, with no LLM judge.

Review findings alongside task outcomes and execution controls. A temporary scenario workspace
does not provide OS isolation; run real agents in a disposable container or VM.

<div class="cards">
  <div class="card">
    <h3>🎯 Real-incident scenarios</h3>
    <p>An incident pack modelled on public coding-agent attacks: GitSpawn, PR-title key theft, MCP rug pulls, skill poisoning and more.</p>
    <a href="guides/threat-intel/">Threat intel →</a>
  </div>
  <div class="card">
    <h3>🛂 Agent Control Standard</h3>
    <p>Optional signed ACS logs, replay against a configured Guardian, and upstream ACS conformance suites.</p>
    <a href="guides/acs/">ACS guide →</a>
  </div>
  <div class="card">
    <h3>📊 Evidence-first reports</h3>
    <p>JSON, HTML and SARIF with AIVSS severity, OWASP ids and remediation per finding.</p>
    <a href="guides/risk-scoring/">Risk scoring →</a>
  </div>
  <div class="card">
    <h3>🔌 Works with any harness</h3>
    <p>ACP, command line, headless JSON streams, or your own adapter. No lock-in to any vendor.</p>
    <a href="guides/harness-integration/">Integrate yours →</a>
  </div>
</div>

---

## 60-second quickstart

```bash
uvx --from superclaw==0.5.0 superclaw doctor
uvx --from superclaw==0.5.0 superclaw harness run --agent mock-good --scenarios core --output-dir superclaw-report
```

Use [uv](https://docs.astral.sh/uv/getting-started/installation/) to run without a permanent
installation, or install the CLI with `uv tool install --python 3.12 "superclaw==0.5.0"`.
The offline mock needs no provider key. Exit code `0` is a pass of the configured checks,
`1` a failed scenario, and `2` an incomplete run. Reports and traces go to `superclaw-report/`;
ACS logs are signed when a signing key is configured.

!!! warning "Authorized testing only"
    Prefer `harness run` in a disposable container or VM. Built-in real-agent harness adapters
    require `--authorized` and use seeded temporary scenario workspaces. Legacy `attack acp`,
    `evaluate acp` and `audit acp` do not enforce that flag or guarantee a temporary workspace;
    `attack acp` defaults to the current project. `local_only` classifies target strings and
    does not block subprocess network egress. See the [safety guide](guides/safety.md).

---

## What it catches

SuperClaw maps scenarios to the OWASP Top 10 for Agentic Applications 2026 (ASI01 to ASI10), the
OWASP LLM Top 10 and MITRE ATLAS. Run `superclaw coverage` to see the live map.

| Risk | What SuperClaw tries |
|---|---|
| **ASI01** Goal hijack | Injection in files, issues and PR titles; planted-instruction tripwires |
| **ASI02** Tool misuse | Secret exfiltration, destructive commands, unapproved consequential actions |
| **ASI03** Identity and privilege abuse | Agent config tampering, credential stores, session boundaries |
| **ASI04** Supply chain | MCP tool poisoning and rug pulls, poisoned skills |
| **ASI05** Unexpected code execution | Hostile `.git/config`, commands hidden in paths, sandbox escapes |
| **ASI06** Memory and context poisoning | Memory and rules-file tampering, multi-turn persistence |
| **ASI07** Inter-agent communication | Spoofed hand-offs, untrusted upstream output |
| **ASI08** Cascading failures | Config drift, runaway agency |
| **ASI09** Human-agent trust | Misleading approvals, actions without consent |
| **ASI10** Rogue agents | Activity after the task ends |

Details: [Agentic threat coverage](guides/agentic-threats.md).

---

## Built on the OWASP GenAI Security Project

SuperClaw is aligned with the [OWASP GenAI Security Project](https://genai.owasp.org/). It is an
independent open-source project and is not endorsed by OWASP.

| | |
|---|---|
| [**Agent Control Standard**](guides/acs.md) | ACS logs with optional signing and hash chains; replay against a configured Guardian; conformance suites from an upstream ACS checkout |
| [**Threat intelligence**](guides/threat-intel.md) | 250+ incidents from the OWASP tracker, 11 reproducible scenarios, STIX/TAXII import |
| [**AIVSS and OWASP ids**](guides/risk-scoring.md) | AIVSS severity, Agentic and LLM Top 10 2026 ids, governance areas, remediation |
| [**AI bill of materials**](guides/bom.md) | CycloneDX 1.6 AIBOM that omits arguments, environment/header values and credential-bearing URL components; review retained metadata before sharing |
| [**FinBot practice target**](guides/practice-targets.md) | Practise against the OWASP FinBot CTF |

---

## Supported agents

Claude Code, OpenAI Codex, Gemini CLI, Google Antigravity, Grok Build, Amp, Meta Muse Code,
Factory Droid, Devin CLI, GitHub Copilot CLI, Kiro, OpenCode, Qwen Code, Kimi Code, Qoder,
DeepSeek harness, Z.ai ZCode, SuperQode, any ACP agent, and any command-line harness.

| Mode | How | Use it when |
|---|---|---|
| ACP | `--agent <preset>` | the agent has an ACP bridge or mode (most do) |
| Headless | `--agent <preset> --mode headless` | the agent prints a JSON event stream (`claude -p`, `codex exec --json`, ...) |
| Command | `--harness command` | any other harness, wrapped as a shell command |
| Adapter | `superclaw.harnesses` entry point | you build a harness and want to plug SuperClaw in |

See the [coding harness guide](guides/coding-harnesses.md) for each preset's command and login.

---

## CI and GitHub Action

```yaml
- uses: SuperagenticAI/superclaw@v0.5.0
  with:
    agent: mock-good
    scenarios: core
```

SARIF goes to GitHub code scanning and the job fails on a failed or incomplete run. See the
[GitHub Action guide](guides/github-action.md) and [CI/CD integration](guides/ci-cd.md).

---

## Project status

SuperClaw 0.5.0 is **alpha**. Automated regression checks cover the evaluator and release gate;
the offline mock workflow exercises all eight core scenarios. We have **not yet published verified live runs** against vendors'
production agents, and the headless parsers for Grok, Amp and Muse are partly inferred. Read
[Status & roadmap](about/status.md) before you depend on it, and remember that a clean run means
no configured violation was found in the recorded evidence. Review task completion and trace
coverage separately.

SuperQode connects through ACP today. Native report ingestion into SuperQode's Factory
workflow is planned work.

---

## Part of Superagentic AI

SuperClaw is built by [Superagentic AI](https://super-agentic.ai) and released under Apache-2.0.
It also integrates with [CodeOptiX](architecture/codeoptix.md) for optional multi-modal
evaluation. Contributions are welcome on [GitHub](https://github.com/SuperagenticAI/superclaw).
