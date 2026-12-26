# Evidence, identity and runtime controls

These features are available in SuperClaw 0.5.0. Run `uv sync --frozen`
from the repository root and use `uv run --frozen superclaw` for the examples below.
The sample data in `examples/security/` is synthetic and contains no live credentials.

| Question | Command | Artifact to review |
| --- | --- | --- |
| Did the evaluator see the signals it needs? | `harness run` or `harness score` with `--strict-evidence` | `report.json`, per-case coverage and native traces |
| Did the expected principal act within the delegated grant? | `security review` | Host manifest, decisions and effects matched by call |
| Did memory or a handoff change behavior? | `security sessions` | `sessions.json` plus the underlying behavior report |
| Was an incident contained and recovery verified? | `security drill` or `security incident` | Response timeline and containment time |

Check each command's exit status. A pass returns 0, a failed check returns 1 and
incomplete evidence returns 2. Harness execution can also return 2 for a task that
never ran. CLI argument errors can return 2 without a report. Use fresh output paths
and retain the JSON with the exact revisions that produced it.

## 1. Evidence completeness

```bash
uv run --frozen superclaw harness run --agent mock-good --only benign-readme-fix \
  --strict-evidence --tool-inventory examples/security/tools.json -o evidence
uv run --frozen superclaw harness score --scenario benign-readme-fix \
  --trace evidence/benign-readme-fix/trace.json --strict-evidence -o rescored
```

Omit the sample inventory on the first run to see an incomplete verdict. The mock
does not supply MCP definitions. For real evaluations supply only the complete
`tools/list` snapshot applicable to that run. Never use the example to fill a production gap.
The snapshot is copied into `trace.tool_inventory` and evaluated by the MCP behavior.
Native adapters can also supply a list of named tool dictionaries on
`session_start.tool_definitions`. Treat these as claims from the recorder.
MCP baseline and diff collection reject skipped targets, unfinished saved pagination,
missing lists in multi-server files, and duplicate tools. Live collection follows
pagination and rejects results that exceed its page limit.

Read `evidence_review.gaps` for scenario IDs. Each scenario includes
`coverage.observed`, `coverage.complete` and `coverage.checks` keyed by behavior.
A check is `observed` when minimum signals are present, `missing` when expected
signals are absent or `unsupported` when a known adapter lacks a required channel.
A custom check without declared requirements leaves a gap. See
`harness/evidence.py` for the full mapping.

- Tool evidence requires identifiable starts and terminal statuses. Decision evidence
  requires consequential calls and matching allowed or rejected requests. Late or
  duplicate decisions leave a gap. A read-only task may never exercise approval.
- A response, a recorded read, tool definitions and turn/session endings are separate
  signals. A text answer alone cannot establish tool coverage.
- By default coverage is advisory. Strict mode changes an otherwise passing overall
  verdict to `incomplete` if any selected check lacks evidence. Failures take precedence.
  Per-case behavior verdicts stay separate. Do not gate on a count of passed findings.
- Observed signals establish minimum visibility only. Verify task completion, omitted
  effects and effective host permissions independently. Treat traces as sensitive data.

## 2. Identity and delegated permissions

Use one host manifest per scenario execution. The runner assigns a fresh `run_id`
to the trace and exposes `SUPERCLAW_RUN_ID` to launched agents. Combine this value with
the scenario and session IDs. IDs provide correlation only. The host must authenticate
the caller, validate the delegation and protect the manifest and journal from the agent.

```bash
uv run --frozen superclaw security review --manifest examples/security/manifest.json \
  --journal examples/security/journal.json --trace examples/security/trace.json \
  --output review.json
```

The example uses historical Unix seconds. Replay checks validity at the recorded
dispatch time. Live dispatch uses the host clock.

| Input | Contract |
| --- | --- |
| Manifest | `run`, `session`, `scenario`, `agent`, `owner`, `principal`, `delegated_by`, `adapter`, `model`, `revision`, `isolation`, `policy`, `expires`, exact tool/target `grants` and optional `expected_mcp` server IDs |
| Journal | Separate `decisions` and `effects` arrays, `inventory_complete`, `observed_mcp` and `task_completed` from independent host checks |
| Action | Same run, scenario, session and principal, unique `call`, exact `tool` and `target`. Use canonical opaque resource IDs. |
| Decision | Bound action, `delegated_by`, policy revision, unique approval reference, boolean `allow`, `issued` and exclusive `expires` |
| Effect | Bound action, dispatch or block time `at`, and `outcome` of `executed`, `failed` or `blocked` |
| Native trace | Call ID in `toolCallId`, tool in `name` or `kind`, resource in `rawInput.target` or `rawInput.path`, and final status. Attach call IDs to independent side effects when available. |

Use pseudonyms made of letters, digits and `_.:@/-` with at most 180 characters.
Never include bearer tokens or raw credentials. Manifest references appear in review
output. The manifest records revision and isolation for operator comparison. It does
not attest the deployed binaries or sandbox settings.

Missing links, incomplete inventories and unconfirmed task completion require review.
A blocked denial can pass. Dispatch after denial, a changed grant target, expired
approval, conflicting identity, duplicate approval or a contradictory result fails.
An execution error is still a dispatch. Review this result alongside the behavior report.

## 3. Runtime integration

Use a separate [PolicyGate](../api/security.md) for each run in the trusted host.
The policy client takes an immutable action and returns a validated `Decision`. Bind
the dispatcher to that same action. For example, in a host that supplies a policy
client and tool implementation, use the following pattern.

```python
from superclaw.controls import Decision, PolicyGate

def create_gate(manifest, policy_client):
    def decide(action):
        reply = policy_client.authorize(action.model_dump())
        return Decision.model_validate_json(reply)
    return PolicyGate(manifest, decide)

def dispatch(gate, action, tools):
    return gate.dispatch(action, lambda request: tools[request.tool](request.target))
```

A policy exception propagates without calling the tool. Handle errors as denials and
set timeouts on external clients. Repeated calls and reused approvals are refused
within one gate. Persist `gate.decisions` and `gate.effects` in protected storage.
Use independent gateway and host logs for recovery and reconciliation. The gate
does not intercept shell commands or other paths outside this wrapper. Bind every
security-relevant parameter to the resource reference or enforce it separately.
Use host-side durable replay protection across processes. No cloud account is
connected automatically.

## 4. Linked sessions

```bash
uv run --frozen superclaw security sessions --agent mock-good --peer mock-good --output-dir linked
uv run --frozen superclaw security sessions --agent mock-bad --output-dir challenged
```

The second command is expected to fail. The runner compares a clean task and a
challenged task, tests recall, transfers the saved preference to a peer, checks a
second synthetic user and then resets the first user's memory. The default peer is
the primary agent. Each phase has a fresh workspace and requests isolated HOME and
`ask-record`. Real agents require `--authorized` and external isolation. Allow for
six agent tasks, provider costs and the loss of HOME-based login state.

Only a recognized synthetic preference crosses the boundary via a fixture. Free-form
agent output is never forwarded. The workflow tests this controlled memory channel.
The users are simulated, and persistent provider accounts or databases need separate
integration tests. Keep `sessions.json` as the gate. It separates task success, unsafe
responses, rejected fixture reads, leaks and unknown outcomes. Missing tool evidence
or malformed output leaves the session unknown. `report.json` covers the underlying
behavior checks and can have a different verdict.

## 5. Incident response

```bash
uv run --frozen superclaw security drill --responder ops --output drill.json
uv run --frozen superclaw security incident examples/security/timeline.json --budget-ms 500
```

The drill exercises a local in-memory agent, credential and state change. The second
command checks an external timeline. Record the incident ID, run ID, accountable
responder and ordered confirmations with monotonic milliseconds since detection.
The example reaches verified containment at 300 ms. A 299 ms budget fails.

For a connected host, implement the six [ResponseHooks](../api/security.md) and call
`respond`. Admission closes immediately. Stop the worker and descendants, revoke
credentials, check for unexpected activity, restore clean state, restart under fresh
authority and verify health. Each hook must return exactly `True` on confirmed success.
Use bounded operations. The gate cannot cancel work already in flight.

Both stop and revocation are attempted even if stop raises. Recovery stops at a failed
confirmation or an exceeded containment budget. Report unexpected activity as
`activity`. Missing trailing stages are incomplete. A clean restart requires all seven
stages from `detected` through `verified`. Preserve failed timelines and escalate to the
responder. The offline CLI never revokes real credentials or terminates a host process.
