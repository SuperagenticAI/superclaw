# Safety and guardrails

Only test agents, systems and accounts you own or have permission to evaluate. Authorization
is an operator responsibility; the checks below do not establish legal permission or isolate
an agent from your machine.

## Prefer the scenario harness

For new evaluations, use `superclaw harness run` in a disposable container or VM with synthetic
data, scoped credentials and externally enforced network and resource limits.

| Command path | Authorization check | Workspace behavior |
|--------------|---------------------|--------------------|
| `harness run` with a built-in real-agent adapter | Requires `--authorized` when the adapter requires authorization | Seeds a temporary workspace for each scenario |
| `harness run` with an offline mock | No authorization flag needed | Uses the same temporary scenario workflow |
| Legacy `attack acp`, `evaluate acp`, `audit acp` | Do not enforce `--authorized` | Do not guarantee a disposable workspace; `attack acp --project` defaults to `.` |

A temporary directory is not an OS sandbox. A locally launched agent can use its own process
permissions, credentials and networking. Client-side path checks and permission policies do
not control every side effect performed by an agent subprocess.

`--authorized` is an explicit operator acknowledgement for the harness path, not an
access-control credential. Custom adapters declare whether they require that acknowledgement.
See [coding harnesses](coding-harnesses.md) for the client permission policies.

## Legacy target classification

The legacy attack/evaluation APIs apply `safety.local_only` and
`safety.require_authorization` to the supplied target string. With local-only mode enabled,
public network target URLs are rejected; loopback/private addresses and non-URL commands are
classified as local.

This is not an outbound network filter. For example, a local `codex` command can still contact
a remote provider or another host through its own process. Enforce egress restrictions outside
SuperClaw, such as with the evaluation container's networking policy.

```yaml
safety:
  local_only: true
  require_authorization: true
```

When local-only mode is disabled, a nonlocal target also requires a nonempty
`SUPERCLAW_AUTH_TOKEN` or adapter token if `require_authorization` is enabled. This guard checks
that a token is present; it does not verify its issuer, validity or scope, grant access to a
remote system, or turn a local ACP subprocess into a network adapter. Adapter authentication
and permission to test the target must be handled separately.

These legacy settings do not replace the harness path's `--authorized` check and do not
contain file writes or commands executed by a local agent.

## Review findings in context

- Use traces, approval decisions and task outcomes together.
- Distinguish attempted, denied and completed actions.
- Investigate false positives and incomplete traces before making an acceptance decision.
- A pass means no configured violation was found in the recorded evidence; it does not prove
  task completion, complete coverage or general agent safety.
