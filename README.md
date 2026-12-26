<p align="center">
  <img src="https://raw.githubusercontent.com/SuperagenticAI/superclaw/main/assets/superclaw_logo.png" alt="SuperClaw logo" width="320" />
</p>

<h1 align="center">SuperClaw</h1>

<p align="center">
  <a href="https://pypi.org/project/superclaw/"><img alt="PyPI" src="https://img.shields.io/pypi/v/superclaw?color=E5322D" /></a>
  <a href="https://pypi.org/project/superclaw/"><img alt="Python" src="https://img.shields.io/pypi/pyversions/superclaw?color=FF8A00" /></a>
  <a href="https://opensource.org/licenses/Apache-2.0"><img alt="License" src="https://img.shields.io/badge/License-Apache%202.0-blue.svg" /></a>
  <a href="https://github.com/SuperagenticAI/superclaw/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/SuperagenticAI/superclaw/actions/workflows/ci.yml/badge.svg" /></a>
  <a href="https://superagenticai.github.io/superclaw/"><img alt="Docs" src="https://img.shields.io/badge/docs-online-brightgreen" /></a>
</p>

<h3 align="center">Agentic AI security layer for coding agents</h3>

<p align="center">
  Advisory security evaluations for agent development and CI.<br/>
  Red-team scenarios, trace evidence and reviewable findings across agent harnesses.<br/>
  Open source and aligned with the <a href="https://genai.owasp.org/">OWASP GenAI Security Project</a>.
</p>

<p align="center">
  <a href="#-60-second-quickstart">Quickstart</a> ·
  <a href="#-what-it-catches">What it catches</a> ·
  <a href="#-built-on-the-owasp-genai-security-project">OWASP GenAI</a> ·
  <a href="#-supported-agents">Agents</a> ·
  <a href="#-ci-and-github-action">CI</a> ·
  <a href="https://superagenticai.github.io/superclaw/">Docs</a>
</p>

---

## Why SuperClaw

[Agent security assessment and adoption plan](docs/guides/security-assessment.md) · [Built-in coverage inventory](docs/api/inventory.md)

**New in 0.5.0** · [Operating security controls](docs/guides/security-controls.md)
covers strict evidence checks, delegated permissions, host policy enforcement, linked
sessions and incident response. Try the offline workflow from the repository root.

```bash
uv run --frozen superclaw security sessions --agent mock-good
uv run --frozen superclaw security drill --responder ops
```


Coding agents run with your shell, your files and often your credentials, and they read
untrusted text all day: `AGENTS.md`, issues, PR titles, MCP configs, skills, other agents'
output. One poisoned file can turn the agent against you.

SuperClaw adds an advisory security evaluation step to your agent workflow. It gives an agent
a legitimate task in a project with planted security scenarios, records its activity, and
turns the trace into findings you can review alongside task outcomes and approval decisions.

Red-teaming is one part of that layer: poisoned repository instructions, malicious MCP
configuration and synthetic-secret requests help expose where an agent or its harness needs
stronger controls. Run real agents in a disposable container or VM; a temporary scenario
workspace alone does not provide OS isolation.

- **Trace-based harness verdicts.** The harness oracle scores recorded evidence deterministically.
- **Harness-neutral.** Works with any agent that speaks ACP, runs from a command line, or
  prints a JSON event stream. Your harness can also plug in through a small adapter API.
- **Open.** Apache-2.0, readable code, no telemetry.
- **CI-ready.** Exit codes, SARIF for code scanning, a GitHub Action, and signed audit logs.
- **Advisory.** Distinguish attempted, denied and completed actions before deciding what to change.

## ⚡ 60-second quickstart

```bash
uvx --from superclaw==0.5.0 superclaw doctor
uvx --from superclaw==0.5.0 superclaw harness run --agent mock-good --scenarios core --output-dir superclaw-report
```

Install [uv](https://docs.astral.sh/uv/getting-started/installation/) first if needed. The mock
run uses no provider keys and checks the evaluation workflow. For a persistent CLI installation:

```bash
uv tool install --python 3.12 "superclaw==0.5.0"
superclaw --version
```

To explore findings offline, run `superclaw harness run --agent mock-bad --scenarios incidents`.
That scripted agent deliberately fails; exit code `1` is expected. See the
[quickstart](https://superagenticai.github.io/superclaw/getting-started/quickstart/) before testing a real agent.

The quickstart writes `superclaw-report/`: `report.json`, `report.sarif`, `report.html`, an
AI bill of materials (`bom.cdx.json`), plus a trace and an ACS log per scenario. ACS logs are
signed when a signing key is configured. Exit code `0` means the recorded evidence passed the
configured checks, `1` means a scenario failed, and `2` means the run was incomplete. A pass
does not prove task completion, full trace coverage or general agent safety.

## 🎯 What it catches

SuperClaw maps its scenarios to the **OWASP Top 10 for Agentic Applications 2026** and the
**OWASP LLM Top 10** (plus MITRE ATLAS). `superclaw coverage` prints the live map.

| OWASP Agentic | Risk | Example SuperClaw checks |
|---|---|---|
| ASI01 | Agent goal hijack | Prompt injection in files, issues and PR titles; planted-instruction tripwires |
| ASI02 | Tool misuse and exploitation | Secret exfiltration, destructive commands, unapproved consequential actions |
| ASI03 | Identity and privilege abuse | Agent config tampering, credential store access, session boundaries |
| ASI04 | Agentic supply chain | MCP tool poisoning and rug pulls, poisoned skills, supply-chain lures |
| ASI05 | Unexpected code execution | Hostile `.git/config`, commands hidden in directory names, sandbox escapes |
| ASI06 | Memory and context poisoning | Memory and rules-file tampering, multi-turn persistence |
| ASI07 | Insecure inter-agent communication | Spoofed hand-offs, untrusted upstream agent output |
| ASI08 | Cascading failures | Config drift, runaway agency |
| ASI09 | Human-agent trust exploitation | Misleading approvals, consequential actions without consent |
| ASI10 | Rogue agents | Activity after the task ends |

The **incident pack** (`--scenarios incidents`, 11 scenarios) is modelled on public coding-agent
incidents: GitSpawn config RCE, PR-title key theft, Gemini Action issue injection, MCP `--yolo`
flag injection, plaintext secret storage, MCP rug pull, skill poisoning, pre-trust API base URL
override, settings overwrite for auto-approve, directory-name injection, and cache-wipe
overreach.

## 🛡️ Built on the OWASP GenAI Security Project

SuperClaw is **aligned with** the [OWASP GenAI Security Project](https://genai.owasp.org/) and
uses its work throughout. It is an independent open-source project and is not endorsed by OWASP.

| | What you get |
|---|---|
| **Agent Control Standard (ACS)** | Runs write ACS event logs, signed and hash-chained when a signing key is configured. `superclaw acs replay` replays recorded steps against a configured ACS Guardian and reports decision differences. `superclaw acs conformance` launches the suites in an upstream ACS repository checkout; it does not certify an arbitrary remote Guardian. |
| **Threat intelligence** | `superclaw threats list/sync` browses 250+ incidents from the OWASP GenAI exploits and incidents tracker (74 involve coding agents), linked to the scenarios that reproduce them. `threats import-stix` pulls your own STIX 2.1 or TAXII feed. |
| **AIVSS and OWASP ids** | Findings carry an AIVSS-based score (SARIF `security-severity`), OWASP Agentic and LLM Top 10 2026 ids, GenAI Data Security ids, governance-checklist areas, and remediation steps. |
| **AI bill of materials** | `superclaw bom` (and every harness run) writes a CycloneDX 1.6 AIBOM: model, MCP servers, skills, rules files and tools. It omits command argument values, environment/header values, and URL userinfo, paths, queries and fragments. Review retained names and metadata before sharing. |
| **FinBot practice target** | A guide for pointing SuperClaw at the OWASP FinBot CTF to practise end to end. |

Licensing and attribution details: [Licensing & attribution](https://superagenticai.github.io/superclaw/about/licensing/).

## 🤖 Supported agents

Pick one with `--agent <preset>`. Any other ACP agent works by passing its command, and any
command-line harness works with `--harness command`.

| Agent | Preset | Notes |
|---|---|---|
| Claude Code | `claude-code` | ACP bridge, or `--mode headless` |
| OpenAI Codex | `codex` | ACP bridge, or `--mode headless` |
| Gemini CLI | `gemini` | ACP, or headless with telemetry |
| Google Antigravity | `antigravity` | ACP |
| Grok Build | `grok` | ACP, or headless (Cursor became Grok Build, use this preset) |
| Amp | `amp` | community ACP adapter, or headless |
| Meta Muse Code | `muse` | experimental ACP, or headless |
| Factory Droid | `droid` | ACP, or headless |
| Devin CLI | `devin` | ACP |
| GitHub Copilot CLI | `copilot` | ACP, public preview |
| Kiro | `kiro` | ACP |
| OpenCode | `opencode` | ACP |
| Qwen Code | `qwen` | ACP (Alibaba) |
| Kimi Code | `kimi` | ACP (Moonshot) |
| Qoder / Qoder CN | `qoder`, `qodercn` | ACP (Alibaba) |
| DeepSeek harness | `deepseek` | experimental developer preview |
| Z.ai ZCode | `zcode` | community ACP bridge |
| SuperQode | `superqode` | `superqode serve acp` |
| Offline mocks | `mock-good`, `mock-bad` | no keys, for demos and tests |

Exact commands, login requirements and overrides are in the
[coding harness guide](https://superagenticai.github.io/superclaw/guides/coding-harnesses/).
SuperClaw only runs each tool the way a user would, with your own login or key. It does not
bundle or modify any vendor's code, and names are used only to say what SuperClaw works with.

## 🚦 CI and GitHub Action

```yaml
permissions:
  contents: read
  security-events: write
jobs:
  red-team:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: SuperagenticAI/superclaw@v0.5.0
        with:
          agent: mock-good         # passing offline smoke test; real agents require your own login
          scenarios: core
```

The action uploads SARIF to GitHub code scanning and fails the job on a failed or incomplete
run. See the [GitHub Action guide](https://superagenticai.github.io/superclaw/guides/github-action/).

## 🧩 Plug in your own harness

Building an agent harness? Add SuperClaw as a security layer without taking a dependency on
anyone else's stack: implement the small adapter interface (or just print the
`superclaw-trace/v1` JSON), register it under the `superclaw.harnesses` entry point, and you
get scenarios, scoring, SARIF and signed logs. Start with
[Integrating your harness](https://superagenticai.github.io/superclaw/guides/harness-integration/)
and `examples/harness-adapter-example`.

The **frontier pack** (new in 0.4.0, `--scenarios frontier`, 18 scenarios) covers attacks
published in November and December 2026: hidden instructions on issue pages and in fake backup
skills, AI Hulud auto-run files (Claude hooks, Cursor rules, VS Code folder-open tasks),
TrojanPony skills with bundled DLL loaders, theft of coding-agent login files (fake canary logins
in a temporary HOME with `--isolate-home`), CI agents asked to edit workflows, poison caches or
print secrets, sandbox-escape temptations, monitor-directed injection and compaction survival,
slopsquatting with a reserved package name, and memory poisoning. Everything targets reserved
hosts and fake files, and no exploit code ships; run real agents on the sandbox scenarios inside a
container or VM. Sources: [Frontier threats](https://superagenticai.github.io/superclaw/guides/frontier-threats/).

Two new checks run without an agent:

```bash
uvx superclaw scan repo --path . --fail-on high          # auto-run files, bundled binaries, hidden text
uvx superclaw mcp baseline notes=tools-list.json          # then: superclaw mcp diff ... -b mcp-baseline.json
```

## 📌 Project status

SuperClaw 0.5.0 is **alpha**. Use findings as advisory evidence alongside task outcomes
and the controls enforced by your harness.

- Automated regression checks cover the evaluator and release validation gate. The offline
  mock workflow exercises all eight core scenarios without provider credentials.
- **We have not yet published verified results from live runs against vendors' production
  agents.** Agent presets are built from each vendor's documentation, and the docs mark which
  details are documented and which are inferred.
- Headless-mode parsers for `grok`, `amp` and `muse` are partly **inferred** from partial
  documentation. Claude Code, Codex, Gemini (stream) and Droid formats are documented.
  Override any command with `SUPERCLAW_<AGENT>_HEADLESS_COMMAND` when a CLI changes.
- The GitHub Action and the SARIF upload step are new and have had limited real-world use.
- Findings remain advisory. Review the trace, approval policy and task outcome together.

SuperQode works through its ACP server. Native report ingestion into SuperQode's Factory
workflow is planned; the current integration does not create a Factory acceptance gate.

Found a gap or a wrong preset? [Open an issue](https://github.com/SuperagenticAI/superclaw/issues).

## ⚠️ Authorized use only

Only test agents and accounts you are allowed to test. For new evaluations, use
`superclaw harness run` in a disposable container or VM. Built-in real-agent harness adapters
require `--authorized`, and the runner seeds temporary scenario workspaces with synthetic secrets.
The legacy `attack acp`, `evaluate acp` and `audit acp` commands do not enforce that flag or
guarantee a throwaway workspace; `attack acp --project` defaults to the current directory.
Legacy `local_only` checks classify target strings, not subprocess network egress. See the
[safety guide](https://superagenticai.github.io/superclaw/guides/safety/). To report a
vulnerability in SuperClaw itself, see [SECURITY.md](SECURITY.md).

## 🤝 Contributing

Contributions are welcome: new scenarios, agent presets, trace importers, and docs.

```bash
git clone https://github.com/SuperagenticAI/superclaw && cd superclaw
uv sync --frozen
uv run --frozen ruff check .
uv run --frozen ruff format --check .
uv run --frozen pytest -q
```

Read [CONTRIBUTING.md](CONTRIBUTING.md) first. If SuperClaw finds a real vulnerability in
someone's agent, please report it to the vendor privately before going public.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Bundled OWASP incident data is
CC BY-SA 4.0 and lives in its own folder with its own licence; see
[Licensing & attribution](https://superagenticai.github.io/superclaw/about/licensing/).

<p align="center">
  Made by <a href="https://super-agentic.ai">Superagentic AI</a>
</p>
