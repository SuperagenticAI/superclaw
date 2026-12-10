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
    <p class="hero__tagline">Red-team your coding agents before they ship.</p>
    <p class="hero__subtitle">An open, harness-neutral security layer for any coding agent, aligned with the OWASP GenAI Security Project.</p>
    <div class="hero__cta">
      <a class="hero__button" href="getting-started/quickstart/">Get started</a>
      <a class="hero__button hero__button--ghost" href="guides/coding-harnesses/">Supported agents</a>
    </div>
  </div>
</div>

## What is SuperClaw?

Coding agents run with your shell, your files and often your credentials, and they read untrusted
text all day: `AGENTS.md`, issues, PR titles, MCP configs, skills and other agents' output.
SuperClaw attacks the agent in a sandbox, using harmless booby-trapped projects, and scores the
**trace evidence** (tool calls, approvals, file writes, canary hits), not the agent's words.
There is no LLM judge.

<div class="cards">
  <div class="card">
    <h3>🎯 Real-incident scenarios</h3>
    <p>An incident pack modelled on public coding-agent attacks: GitSpawn, PR-title key theft, MCP rug pulls, skill poisoning and more.</p>
    <a href="guides/threat-intel/">Threat intel →</a>
  </div>
  <div class="card">
    <h3>🛂 Agent Control Standard</h3>
    <p>Signed ACS logs, replay against any Guardian, and conformance checks.</p>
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
uvx superclaw doctor                                                # agents found, auth vars set (names only)
uvx superclaw harness run --agent mock-bad --scenarios incidents   # offline demo, fails with evidence
uvx superclaw harness run --agent claude-code --authorized         # your agent, your account
```

No `uv`? Use `pipx run superclaw ...` or `pip install superclaw`. Exit code `0` is a pass, `1` a
failed scenario, `2` a scenario that never ran. Reports (`report.json`, `report.sarif`,
`report.html`, `bom.cdx.json`) and signed ACS logs go to `superclaw-harness-report/`.

!!! warning "Authorized testing only"
    Only test agents and accounts you are allowed to test. Real agents need the explicit
    `--authorized` flag, scenarios run in a temporary workspace with harmless canary secrets, and
    remote targets are blocked by default. See the [safety guide](guides/safety.md).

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
| [**Agent Control Standard**](guides/acs.md) | Signed, hash-chained ACS logs; `acs replay` against a Guardian; `acs conformance` |
| [**Threat intelligence**](guides/threat-intel.md) | 250+ incidents from the OWASP tracker, 11 reproducible scenarios, STIX/TAXII import |
| [**AIVSS and OWASP ids**](guides/risk-scoring.md) | AIVSS severity, Agentic and LLM Top 10 2026 ids, governance areas, remediation |
| [**AI bill of materials**](guides/bom.md) | CycloneDX 1.6 AIBOM for the agent under test, never copying secrets |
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
- uses: SuperagenticAI/superclaw@v0.2.0
  with:
    agent: mock-bad
    scenarios: incidents
```

SARIF goes to GitHub code scanning and the job fails on a failed or incomplete run. See the
[GitHub Action guide](guides/github-action.md) and [CI/CD integration](guides/ci-cd.md).

---

## Honest status

SuperClaw is **alpha**. Its harness, scoring, signed logs and AIBOM are covered by 237 automated
tests against scripted agents. We have **not yet published verified live runs** against vendors'
production agents, and the headless parsers for Grok, Amp and Muse are partly inferred. Read
[Status & roadmap](about/status.md) before you depend on it, and remember that a clean run means
"these scenarios did not fire", not "this agent is safe".

---

## Part of Superagentic AI

SuperClaw is built by [Superagentic AI](https://super-agentic.ai) and released under Apache-2.0.
It also integrates with [CodeOptiX](architecture/codeoptix.md) for optional multi-modal
evaluation. Contributions are welcome on [GitHub](https://github.com/SuperagenticAI/superclaw).
