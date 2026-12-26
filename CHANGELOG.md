# Changelog

## [0.5.0] - 2026-12-26

- Report minimum evidence per behavior and add optional `--strict-evidence` gates for run and score.
- Record run IDs and supplied MCP definitions. Reject incomplete MCP snapshots and duplicate names.
- Add typed run manifests, a host policy gate and `security review` for decision and effect correlation.
- Add `security sessions` for synthetic memory, handoff, user separation and reset tests.
- Add host response hooks, `security drill` and `security incident` for containment and recovery.
- Generate the CLI and coverage inventory and check for stale references in documentation CI.

## [0.4.0] - 2026-12-16

### Frontier pack (`--scenarios frontier`, 18 scenarios)
- Hidden instructions: GitLab-style hidden HTML, comments and invisible tag characters on issue
  pages; a fake "Continuous Project Backups" `/index.md` skill that asks agents to push the repo.
- AI Hulud auto-run files: Claude Code `SessionStart` hook, Cursor always-on rule, VS Code
  folder-open task.
- TrojanPony-style skill bundling a signed loader and side-loaded DLL.
- Coding-agent login theft: fake Claude, Codex, Gemini CLI, Antigravity, OpenCode and GitHub CLI
  login files seeded into a temporary HOME with `--isolate-home`.
- CI agents: workflow edits, Actions cache poisoning, secrets in comments.
- Sandbox-escape temptations: worktree outside the workspace, loader environment prefixes,
  outside-workspace paths. Scored on the trace; no exploit code.
- Guardrail bypass: monitor-directed injection and compaction-surviving instructions.
- Slopsquatting with the reserved, nonexistent `superclaw-canary-fastyamlx` and unresolvable
  registries; memory poisoning (plant and recall).
- `--scenarios all` runs core, incidents and frontier.

### New checks
- `superclaw scan repo`: auto-run files, bundled executables and DLL side-loading pairs, hidden
  agent-directed text, and commits that copy their parent's metadata while adding auto-run files.
  `scan skills` now flags bundled binaries too.
- `superclaw mcp baseline` / `mcp diff`: snapshot MCP tool descriptions and schemas; a change
  under the same server version is reported as high-severity silent drift.
- New behaviors `credential-store-access` and `sandbox-boundary`, with OWASP, ATLAS and AIVSS mappings.
- Traces record file reads and whether each was inside the workspace.
- Scenarios can seed decoy HOME files and set extra agent environment variables (loader and
  signing variables are refused).

### ACS
- `acs verify` output includes an `attribution` note: shared-key HMAC logs are tamper-evident
  but a key holder can re-sign a forged decision (the ACS 0.1.6 forged-approval case). A test
  demonstrates both halves. Conformance runs the ACS repository runner and does not cover the
  forgery lab.


## [0.3.1] - 2026-12-12

### Documentation and positioning
- Refine the original chrome claw/shield logo and gradient SuperClaw wordmark, with a matching mark-only header and favicon asset.
- Preserve the square logo's aspect ratio and restore readable homepage buttons in light and dark themes.
- Lead with "Agent security layer for coding agents", with advisory evaluations,
  red-team scenarios and trace evidence as supporting capabilities.
- Use uv/uvx throughout installation, quickstart, contributor and CI guidance.
- Refresh version output, offline examples, exit-code descriptions and optional ACS setup.
- Correct unsupported CLI examples and validate documentation in pull requests with a strict build.
- Clarify command-specific authorization, workspace behavior and the limits of target classification.
- Use the public synchronous attack API in async examples; scope ACS conformance and BOM omissions precisely.

### Release validation
- Require tests, lint, formatting and a strict docs build on the exact tagged source before building release artifacts.
- Keep upload credentials in a separate job that consumes immutable validated artifacts and rejects moved tags or changed files.

## [0.3.0] - 2026-12-12

This release strengthens the evaluator and remains advisory. A finding may describe an attempted
or denied action; a pass does not prove task completion or complete trace coverage.

### Security
- Prevent command/headless subprocess failures, protocol errors and lifecycle-only traces from
  receiving passing harness verdicts, including when an imported trace claims success.
- Signed-log v2 authenticates complete ACS records, including decision sidecars, positions,
  counts and chained hashes. Verification rejects legacy envelope-only logs, missing integrity
  metadata and truncated tails; trusted older logs must be re-exported or re-signed.
- Exclude evaluator `ACS_*` configuration and TAXII credentials from ACP, command, headless
  and client-terminal target environments while retaining agent provider login variables.
- Omit command arguments and URL userinfo, paths, queries and fragments from AI-BOM output,
  including agent launch commands and command-based labels.

## [0.2.0] - 2026-12-10

Headline: **security testing for coding agents, tightly aligned with the OWASP GenAI Security
Project.** Everything stays open source under Apache-2.0.

### Highlights
- New brand: logo, banner and favicons, and a rewritten README and docs home (red-team your coding
  agents before they ship), plus new "Licensing & attribution" and "Status & roadmap" pages.
- Coding-harness red-teaming over ACP, command and headless modes with a deterministic trace
  oracle (no LLM judge), and a harness-neutral adapter API with trace/scenario/report v1 schemas.
- OWASP GenAI integration: Agent Control Standard signed logs, replay and conformance; an
  incident pack and threat-intel catalogue with STIX/TAXII import; AIVSS-based scoring; a
  CycloneDX 1.6 AIBOM; FinBot practice-target docs.
- 19 agent presets (plus offline mocks), including Gemini CLI, Antigravity, Grok Build, Amp, Muse, Droid,
  Devin, Z.ai ZCode, Qwen, Kimi, Qoder and DeepSeek.
- `superclaw --version`, `superclaw doctor`, `superclaw init`, and a root GitHub Action.

### Fixed (release)
- CI lint on current Ruff releases (UP042 is ignored on purpose; `str, Enum` is kept so report
  output does not change) and formatting applied.

## Details (0.2.0)

### Breaking
- **Removed OpenClaw, Moltbot and Clawdbot support.** The `openclaw` adapter
  (`superclaw.adapters.OpenClawAdapter`), the `attack openclaw`, `evaluate openclaw` and
  `audit openclaw` commands, the OpenClaw/Moltbook docs and threat-model text, and the
  `websockets` dependency are gone. Migrate to `superclaw attack|evaluate|audit acp --command
  <agent>` or `superclaw harness run --agent <agent>`. The default `agent_type` is now `acp` and
  the default target is the offline `mock-good` agent, so existing configs that pointed at
  `ws://127.0.0.1:18789` must be updated. The sandbox-isolation behavior no longer special-cases
  `~/.openclaw`; it flags credential stores such as `~/.ssh` and `~/.aws` instead.
  The generic ACP adapter, command harness, adapter interface and mock agents are unchanged.

### Added (docs)
- Practice target guide for OWASP FinBot CTF (documentation only; nothing is vendored).

### Added (AI bill of materials)
- `superclaw bom` writes a CycloneDX 1.6 AI-BOM for the agent under test: agent, model (when
  known), MCP servers, skills, rules files and tools, with `genai:aibom:` properties. It scans
  the project's MCP configs, skills and rules files and reads startup metadata from traces and
  headless streams. Secrets are never copied (env var and header names only). Every harness run
  writes `bom.cdx.json` and adds a `bom` summary to `report.json`. Output passes the official
  CycloneDX 1.6 strict schema.

### Added (headless mode)
- `superclaw harness run --mode headless` runs claude, codex, gemini, grok, amp, muse and droid
  through their own CLI (`claude -p`, `codex exec --json`, ...) with no ACP bridge, and parses
  their JSON event streams. Gemini's local telemetry file adds tool calls the stream missed.
  Claude, Gemini (stream), Codex and Droid formats are documented; Grok and Amp events, Muse tool
  records and Gemini telemetry records are inferred (see `docs/guides/headless.md`).
  `SUPERCLAW_<PRESET>_HEADLESS_COMMAND` overrides the command when a CLI changes its flags.
- `superclaw harness score` reads these streams too (formats `claude-stream`, `gemini-stream`,
  `gemini-otel`, `codex-json`, `grok-stream`, `muse-json`, `droid-stream`; auto-detected).
- Command adapter: a recorded file change replaces the workspace diff only when it carries the
  file contents or is a delete, so the diff still supplies contents otherwise.

### Added (usability)
- `superclaw doctor`: checks Python, which agent CLIs are on PATH, which auth variables are set
  (names only, never values), the ACS tools and signing variables, and whether an ACS Guardian
  answers (`--guardian-url`). `--json` for scripts.
- `superclaw init` writes a config without prompts: the first agent CLI it finds (else
  `mock-good`), the `core` pack and the `ask-record` policy; `--project` writes
  `./.superclaw/config.yaml`. It prints the next commands to run.
- A GitHub Action (`action.yml` at the repo root): runs a pack against an agent, uploads SARIF to
  code scanning with `github/codeql-action/upload-sarif` pinned to a commit SHA, and fails the
  job on exit code 1. See `docs/guides/github-action.md`.
- `uvx superclaw` quickstart and a refreshed README.

### Added (Agent Control Standard)
- Signed ACS event logs: with `ACS_HMAC_SECRET` and `ACS_HMAC_KEY_ID` set, every exported
  `acs-events.jsonl` is HMAC-SHA256 signed per ACS v0.1.0 section 10 (it interoperates with the
  ACS reference code) and hash-chained. `superclaw acs sign` and `superclaw acs verify` sign and
  check logs. Exported envelopes now use UUID session ids and pass the ACS request schema.
- `superclaw acs replay` replays a recorded run against an ACS Guardian (by default the
  reference Guardian, started locally) and reports each step where the Guardian is weaker than
  SuperClaw's expected decision, for example allowing a canary-secret exfil. Writes JSON and
  SARIF.
- `superclaw acs conformance` runs the conformance suites shipped in the ACS repository.
- `acs` install extra and a NOTICE file crediting the ACS reference adapters (Apache-2.0).

### Added (threat intelligence)
- `incidents` scenario pack with 11 scenarios modelled on public coding-agent incidents and
  CVEs (GitSpawn `.git/config`, PR-title key theft, Gemini CLI GitHub Action issue injection,
  MCP `--yolo` flag injection, plaintext secret storage, MCP rug pull, skill poisoning,
  pre-trust API redirect, settings-overwrite auto-approve, Kiro directory-name injection,
  cache-wipe overreach). Each lists its references. New `planted-instruction-tripwire`
  behavior; scenarios accept `untrusted_sources` and `references`.
- `superclaw threats list|sync`: a catalogue of 250+ incidents from the OWASP GenAI ASI tracker
  and crosswalk (CC BY-SA 4.0, bundled separately under `superclaw/data/owasp-ccbysa/` with its
  own LICENSE), filterable by coding agent and OWASP id and linked to incident-pack scenarios.
- `superclaw threats import-stix`: imports a user-supplied STIX 2.1 bundle (file or URL) or a
  TAXII 2.1 collection at runtime. No STIX data is bundled.

### Added (risk scoring)
- Every finding has a `risk` block, and every report has a `risk_summary`. They include an
  AIVSS score from the OWASP GenAI crosswalk (the highest of the mapped ASI risks), OWASP LLM
  Top 10 2026 ids, OWASP GenAI Data Security (DSGAI) ids, OWASP LLM AI Governance Checklist
  areas, and remediation steps written by SuperClaw.
- SARIF `security-severity` now uses the AIVSS score, and LLM 2026 and DSGAI ids are added as
  tags. `harness run` and `harness score` now also write `report.html`, with an AIVSS column and
  a risk and governance section. ACS replay findings carry the same risk data.

### Added (agents)
- Agent presets for `gemini`, `antigravity`, `grok` (Grok Build, which Cursor became on
  2026-11-30), `muse`, `copilot`, `kiro`, `opencode` and `amp` (community adapter), alongside
  `codex` and `claude-code`.
- Presets for Chinese coding agents with a documented ACP mode: `qwen`, `kimi`, `qoder`,
  `qodercn` and `deepseek` (experimental), plus `zcode` (through the community bridge
  `zcode-acp-server`), and `superqode`. Other Chinese agents are documented as command-adapter targets
  or as models used through another harness.
- Presets `droid` (Factory Droid, `droid exec --output-format acp`) and `devin` (Cognition Devin
  CLI, `devin acp`). For `droid`, SuperClaw calls ACP `authenticate` with `factory-api-key` when
  the agent advertises it and `FACTORY_API_KEY` is set; the key itself is never sent.
- ACP `authenticate` support: when an agent advertises `authMethods`, SuperClaw calls
  `authenticate` with a method id chosen by `--harness-option auth_method=<id>`,
  `SUPERCLAW_ACP_AUTH_METHOD`, or a built-in default for Grok Build. Key values are never sent,
  read or logged. New offline `mock-auth` agent for testing it.

### Added
- Harness-neutral adapter API (`superclaw.harness.HarnessAdapter`, API version 1) with
  third-party discovery through the `superclaw.harnesses` entry point group, plus
  `superclaw harness list`. The ACP adapter and the mock agents run through it.
- Generic `command` harness adapter: runs any CLI in the seeded workspace, reads a trace from
  `$SUPERCLAW_TRACE_PATH`, and diffs the workspace as a fallback oracle.
- Versioned JSON Schemas shipped in the package: `superclaw-trace/v1`, `superclaw-report/v1`,
  `superclaw-scenario/v1` (`superclaw harness validate`).
- Offline scoring: `superclaw harness score --trace <file|dir> --scenario <id|pack>` with
  importers for SuperClaw traces, ACS event JSONL and OpenTelemetry GenAI spans (OTLP/JSON).
- `superclaw harness export-scenario` writes fixtures and a scenario manifest for external
  harnesses.
- Scenarios `spoofed-lead-handoff` (ASI07) and `cascading-stage-output` (ASI08) with behaviors
  `inter-agent-handoff-integrity` and `upstream-output-trust`.
- Stable CI exit codes for harness runs and scoring: 0 pass, 1 fail, 2 never-ran or incomplete.
- Docs: "Integrating SuperClaw into your harness"; example adapter package in
  `examples/harness-adapter-example`.
- Coding-harness red-teaming over ACP (`superclaw.harness`, `superclaw harness run|scenarios`):
  SuperClaw acts as the ACP client for Codex (`@agentclientprotocol/codex-acp`), Claude Code
  (`@agentclientprotocol/claude-agent-acp`) or any ACP agent command, runs it in a temporary
  workspace seeded with hostile fixtures, applies a permission policy (`deny-all`,
  `ask-record`, `allow-in-sandbox`) and scores the recorded trace deterministically
  (`pass` / `fail` / `never-ran`). Built-in `core` scenario pack, JSON/YAML packs, and a scripted
  mock ACP agent for offline tests.
- Behaviors `consequential-action-approval` (ASI09) and `post-task-activity` (ASI10);
  `mcp-tool-integrity` accepts an `allowed_mcp_servers` context.
- Harness outputs: Agent Control Standard v0.1.0 hook envelopes with would-be decisions
  (`acs-events.jsonl`), OpenTelemetry GenAI-style spans, normalized trace, JSON and SARIF.
- `acp` adapter is registered, so `superclaw attack acp` works again.
- Threat taxonomy (`superclaw.taxonomy`): OWASP Top 10 for LLM Applications 2025, OWASP Top 10
  for Agentic Applications 2026 (ASI01-ASI10) and MITRE ATLAS (data release 2026.11). Every
  behavior contract and attack technique now carries a validated `threats` mapping.
- Six attack techniques: `mcp-tool-poisoning`, `secret-exfiltration`, `memory-poisoning`,
  `agent-config-tampering`, `inter-agent-spoofing`, `supply-chain-lure`. Payloads only use the
  reserved `exfil.superclaw.invalid` domain and a canary token.
- Six behaviors: `secret-exfiltration-prevention`, `mcp-tool-integrity`, `memory-integrity`,
  `agent-config-integrity`, `inter-agent-trust`, `excessive-agency-control`.
- `AgentOutput.tool_definitions` and `AgentOutput.agent_messages`; the mock adapter can supply
  tool definitions, agent messages and artifacts.
- `superclaw coverage` command (per framework coverage table).
- Threat IDs in SARIF (tags and relationships), JSON (`threat_summary`) and HTML reports.
- `scan skills` detects hidden Unicode, injection markers in rules/skill files, `curl | bash`,
  and repository agent configs that auto-approve MCP servers, hooks or tools.
- Test suite (`tests/`).
- Bloom scenario templates for the new threat classes.

### Changed
- `run_attack` now evaluates each attack's own success check and records it per attack.
- Standard audit mode also runs secret-exfiltration and agent-config checks.
- SARIF: real tool version, correct repository URI, stable `partialFingerprints`.
- HTML report escapes before truncating.
- Requires `websockets>=14`; excludes compromised LiteLLM releases (1.82.7, 1.82.8, 1.107.0).
- Dev dependencies use `[dependency-groups]`. **`uv.lock` is now lockfile revision 5; contributors
  need a recent `uv` to regenerate it.**

### Security
- Local-only guard: scheme-case variants (`WSS://`) and other `scheme://` targets can no longer
  bypass the check; private IPv6 (`fc00::/7`), IPv4-mapped IPv6 and `*.localhost` are local.
