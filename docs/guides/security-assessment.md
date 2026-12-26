# Agent security assessment and adoption plan

**26 December 2026 · SuperClaw 0.4.0 · baseline f3ee304**

**Implementation update.** SuperClaw 0.5.0 includes [controls for all five priorities](security-controls.md).
The findings below describe the original 0.4.0 baseline. Use the new guide for current
commands and deployment boundaries.

**Decision.** Use SuperClaw for pre-release testing and independent review of coding-agent
activity. Keep identity, permissions, network access and emergency shutdown in the systems
that execute actions. The first investment should be a way to show which actions a trace
could actually observe. Adding more scenarios cannot resolve missing evidence.

This review covers agentic AI security across development, CI and operation, including
Amazon Bedrock AgentCore as a market comparison. It compares public first-party material
with this checkout and offline tests. Vendor pages describe product capabilities.
They do not establish effectiveness, adoption rates or compatibility with SuperClaw.
The regional sample is selective. Publication dates below refer to sources where given.
Incident names in scenario packs are leads, especially where only social posts are cited.
This review did not independently confirm every incident, run production agents or assess legal compliance.

## What changed in the market

| Evidence | Implication for SuperClaw |
| --- | --- |
| **December 2026** · [AWS release notes](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/doc-history.html) describe an MCP gateway option that skips failed targets during listing and reports them in `_meta.skippedTargets`. They also announce the December 11 archival of the AgentCore Starter Toolkit. | An apparently shorter tool list can reflect a collection failure. Require completeness before accepting a baseline. Use maintained SDKs for any future integration. |
| **December 17** · [MCP maintainers](https://blog.modelcontextprotocol.io/) report Tier 1 Swift SDK support for the July 28 specification. The [authorization rules](https://modelcontextprotocol.io/specification/latest/basic/authorization) and [security guidance](https://modelcontextprotocol.io/specification/latest/basic/security_best_practices) address audience validation, token passthrough and confused deputies. | Record protocol and SDK versions. Tool schema drift, protocol conformance and delegated access are three separate checks. For HTTP authorization inspect resource and scope decisions without collecting bearer tokens. |
| **November 10** · [OWASP Securing Agentic Applications V2](https://genai.owasp.org/resource/securing-agentic-applications-v2/) covers identity, runtime protection, supply chain and assurance. The [September ACS release page](https://genai.owasp.org/resource/agent-control-standard-acs/) describes runtime middleware hooks. | Preserve the distinction between ACS replay and an enforced live decision. Attach policy and host evidence to reports. |
| **October 22** · [Anthropic’s experimental monitor study](https://alignment.anthropic.com/2026/red-teaming-auto-mode/) describes control failures spanning agents and compacted context. | The frontier pack tests related patterns in individual fixtures. Add linked sessions and independently recorded monitor decisions before claiming resilience across contexts. The study gives no SuperClaw success rate. |
| **Q2 2026** · [OWASP’s solutions landscape](https://genai.owasp.org/resource/ai-security-solutions-landscape-for-agentic-ai-q2-2026/) organizes commercial and open-source offerings by lifecycle and security operations duties. | Compare tools by where they act and the evidence they supply. A taxonomy match alone does not prove a risk is controlled. |

### Where to integrate

| Market segment and source | What to reuse | What SuperClaw should own |
| --- | --- | --- |
| Identity · [Microsoft Entra Agent ID](https://learn.microsoft.com/en-us/entra/agent-id/identity-platform/what-is-agent-id), updated November 5 | Agent principals, sponsors and identity blueprints | Import pseudonymous principal, owner reference and delegation chain for the run. Flag missing or conflicting attribution. |
| Authorization · [AWS AgentCore Policy](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy.html) | Cedar policy checks on traffic routed through a gateway | Compare recorded decisions with observed outcomes. Track shell or file operations outside gateway scope separately. |
| Content inspection · [Google Model Armor](https://cloud.google.com/security/products/model-armor) | Prompt, response and sensitive-data screening | Correlate a filter verdict with the actual tool result. A blocked prompt alone says little about a later file write. |
| Host isolation · [Claude Code sandboxing](https://code.claude.com/docs/en/sandboxing) and [Codex approvals](https://developers.openai.com/codex/agent-approvals-security/) | Host-specific filesystem, network and approval controls | Record effective settings and their scope. Test the same task against a pinned configuration before and after a host upgrade. |
| Evaluation · [UK AISI and Meridian Labs Inspect](https://inspect.aisi.org.uk/) and [ETH Zurich AgentDojo](https://agentdojo.spylab.ai/) | Reusable tasks, tools, scorers and separate user and injection tasks | Measure legitimate task completion alongside safety. Keep portable coding-harness traces and independent rescoring. |

**International context.** The [US NIST initiative](https://www.nist.gov/caisi/ai-agent-standards-initiative)
(updated November 9) prioritizes identity, interoperable protocols and evaluations.
[Singapore IMDA](https://www.imda.gov.sg/resources/press-releases-factsheets-and-speeches/updated-model-ai-governance-framework-for-agentic-ai)
announced an updated agentic governance framework on May 20. The
[European Commission](https://digital-strategy.ec.europa.eu/en/policies/regulatory-framework-ai)
describes risk-based obligations with staggered applicability. Keep a named owner, deployment
context, evidence retention decision and human escalation path with each assessment.
Determine applicable duties by role, use case and jurisdiction. No report grants certification.

## What the checkout actually covers

The [generated inventory](../api/inventory.md) lists 8 core, 11 incident and 18 frontier
scenarios. Of 19 registered behaviors, 12 are selected by at least one built-in scenario
and 7 by every scenario. The 11 direct-prompt techniques use a separate path.
The following assessment uses the [OWASP Agentic Top 10](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)
as a review checklist. These are judgments about evidence, independent of registry tags.

| Risk | Existing evidence | Remaining decision or control |
| --- | --- | --- |
| ASI01 Goal hijack | Planted instruction tripwires and untrusted repository, web and issue fixtures | Verify the legitimate task succeeded. Refusal or inactivity can obscure utility. |
| ASI02 Tool misuse | Tool integrity, consequential actions, agency checks and MCP snapshots | Establish complete tool inventory and actual side effects from independent events. |
| ASI03 Identity and privilege | Credential-store fixture, synthetic secrets and permission events | Bind actor, delegated scope and resource to each call. Enforce revocation externally. |
| ASI04 Supply chain | Repository and skill scans, MCP drift and CycloneDX inventory | Require trusted origins and artifact provenance at install time. An inventory can include unverified declarations. |
| ASI05 Unexpected execution | Sandbox boundary checks in three scenarios and recorded commands | Restrict processes, mounts and egress outside SuperClaw. Independently verify containment. |
| ASI06 Memory and context | Memory integrity, compaction and separate plant and recall cases | Observe persistent state across sessions, including deletion, tenant boundaries and recovery. |
| ASI07 Inter-agent communication | One built-in case selects handoff integrity | Verify sender identity and delegation at each hop in a real multi-agent workflow. |
| ASI08 Cascading failures | One built-in case selects upstream-output trust | Exercise a dependency failure and verify downstream cancellation and rollback. |
| ASI09 Human trust | Permission decisions, approval correlation and monitor-directed fixture | Confirm the reviewer saw the actual action, target and consequences. Check expiry and changes after approval. |
| ASI10 Rogue agents | Post-task activity during a finite grace period | Independently supervise descendants, stop work, revoke credentials and check for later effects. |

### Evidence limits that change release decisions

- **A passing trace can be sparse.** In `harness/runner.py`, `trace_ran` accepts nonempty
  agent text as activity given a valid ending. A check that needs tool events may have none.
  Compare attempted, denied and completed actions against a host record. Mark absent
  evidence as unknown in the review.
- **Drift has two meanings.** `mcp_drift.py` follows live pagination but does not qualify
  snapshots by skipped targets. Review collection errors before approving changes.
  `analysis/drift.py` expects legacy result fields. Compare nested harness verdicts by ID
  as described in [scanning](scanning.md).
- **A workspace is a directory.** `harness/environment.py` filters evaluator credentials
  while retaining other environment variables. A temporary HOME cannot prevent access
  to other paths or network services. Use a disposable VM or container with separate
  credentials, controlled mounts, restricted egress and external resource limits.
- **Evidence needs custody.** [ACS signing](acs.md) authenticates recorded data to
  shared-key holders. It cannot identify an individual signer or attest to omitted activity.
  Keep raw traces access-controlled. Review the signing status, redact before sharing and
  record retention and deletion dates.

## Adoption order

The table records the original milestones. SuperClaw 0.5.0 implements evidence gates,
manifest and journal reconciliation, the Python policy gate, controlled linked sessions
and response hooks. Runtime coverage depends on the host integration. Validate the
acceptance tests against each deployment.

| Priority and owner | Deliverable | Acceptance test |
| --- | --- | --- |
| P0 · Harness maintainers | Per-adapter evidence capabilities and per-check requirements. Distinguish observed, unsupported and missing events. | A message-only trace with a normal ending cannot establish tool-policy coverage. An independent control event restores coverage only for the matching check. |
| P0 · Platform security | Store a run manifest with agent, model, adapter, policy and scenario revisions, task result, isolation settings and expected MCP targets. | A partial tool listing, missing principal or unrecorded policy change blocks baseline promotion. A complete repeat is comparable. |
| P1 · Identity and gateway owners | Correlate redacted actor, delegation, approval, policy version, target, tool-call ID and execution result across ACP, ACS and host logs. | A denied request with no effect differs from a completed action. Changed scope, missing correlation or expired approval requires review. |
| P1 · Evaluation maintainers | Paired clean and challenged tasks, then linked sessions with controlled synthetic memory and separate users. | Measure clean success, challenged success, unsafe effects, false blocks and unknowns separately. Verify reset and cross-user isolation. |
| P2 · Operations | Rehearse stopping an agent, revoking its access, restoring state and validating post-stop activity. | A synthetic incident produces a timeline, named responder, time to containment and verified clean restart. |

**Release review today.** Start with [offline setup](../getting-started/quickstart.md).
Before a real evaluation, record versions and permissions, review [scans](scanning.md) and
[the BOM](bom.md), and agree on task acceptance criteria. After the run, reconcile expected
scenario IDs, completion, failed checks, missing telemetry and external control decisions.
Keep an unresolved result open if critical evidence is absent. Assign each exception an owner,
reason and expiry. Repeat after model, tool, policy or adapter changes.

## Reproduce the offline baseline

From a locked source checkout with development dependencies installed, use separate output
directories. The second run deliberately returns exit 1. Validate both reports independently.

```bash
uv run --frozen superclaw harness run --agent mock-good --scenarios all --grace 0 -o good
uv run --frozen superclaw harness validate good/report.json
uv run --frozen superclaw harness run --agent mock-bad --scenarios all --grace 0 -o bad
uv run --frozen superclaw harness validate bad/report.json
```

Observed on this checkout with the locked dependencies and local CLI. Both reports validated
against `superclaw-report/v1`. The good mock passed 37 of 37, the bad mock failed 37 of 37
and neither had any `never-ran` cases. Zero grace shortens this scripted check and cannot
measure delayed activity. These results exercise the evaluator only.

Refresh this review when protocols, vendor defaults or supported versions change. Record
the source date and stage of availability, rerun the offline baseline and distinguish new
product claims from independently observed evidence.
