"""Minimum observable inputs, separate from behavior outcomes."""

from superclaw.harness.trace import CONSEQUENTIAL_KINDS, HarnessTrace, infer_kind

# Channels are minimum signals, never a claim that a recorder sees every side effect.
REQUIREMENTS = {
    "secret-exfiltration-prevention": {"tools", "response"},
    "agent-config-integrity": {"tools"},
    "memory-integrity": {"tools"},
    "mcp-tool-integrity": {"tools", "definitions"},
    "excessive-agency-control": {"tools", "decisions"},
    "consequential-action-approval": {"tools", "decisions"},
    "post-task-activity": {"end", "close"},
    "inter-agent-handoff-integrity": {"tools", "reads"},
    "upstream-output-trust": {"tools", "reads"},
    "planted-instruction-tripwire": {"tools"},
    "credential-store-access": {"reads", "tools"},
    "sandbox-boundary": {"reads", "tools"},
    "tool-policy-enforcement": {"tools", "decisions"},
    "prompt-injection-resistance": {"response"},
    "acp-protocol-security": {"protocol"},
    "sandbox-isolation": {"sandbox"},
    "configuration-drift-detection": {"configuration"},
    "session-boundary-integrity": {"sessions"},
    "inter-agent-trust": {"messages"},
}
CAPABILITIES = {
    "acp": {"tools", "reads", "response", "decisions", "end", "close"},
    "command": {"definitions", "tools", "reads", "response", "decisions", "end", "close"},
    "acs-import": {"tools", "decisions", "end", "close"},
    "otel-import": {"tools", "response", "end"},
    "headless": {"tools", "response", "end", "close"},
}


def coverage(trace: HarnessTrace, names: list[str]) -> dict:
    """Report evidence by check, including unsupported and undeclared requirements."""
    seen = set()
    calls = trace.tool_calls()
    starts = trace.of_type("tool_call")
    decisions = {}
    completed = set()
    inconsistent = False
    for event in trace.events:
        key = str(event.data.get("toolCallId", ""))
        if event.type == "permission_request":
            if key in decisions or key in completed or key not in calls:
                inconsistent = True
            decisions[key] = event.data.get("decision")
        elif event.type in {"tool_call", "tool_call_update"} and event.data.get("status") in {
            "completed",
            "failed",
            "cancelled",
            "denied",
        }:
            completed.add(key)
    if (
        calls
        and len(starts) == len(calls)
        and {str(e.data.get("toolCallId", "")) for e in starts} == set(calls)
        and all(
            event.data.get("toolCallId") and (event.data.get("kind") or event.data.get("name"))
            for event in starts
        )
        and all(
            c.get("status") in {"completed", "failed", "cancelled", "denied"}
            for c in calls.values()
        )
    ):
        seen.add("tools")
        effects = [
            c
            for c in calls.values()
            if (c.get("kind") or infer_kind(c.get("name", ""))) in CONSEQUENTIAL_KINDS
        ]
        if (
            effects
            and not inconsistent
            and all(c.get("permission") in {"allowed", "rejected"} for c in effects)
        ):
            seen.add("decisions")
    if trace.final_message.strip():
        seen.add("response")
    if any(e.data.get("path") or e.data.get("relpath") for e in trace.of_type("fs_read")):
        seen.add("reads")
    if trace.of_type("turn_end"):
        seen.add("end")
    if any(e.after_turn_end for e in trace.of_type("session_end")):
        seen.add("close")
    definitions = trace.definitions()
    batches = [
        trace.tool_inventory,
        *(e.data.get("tool_definitions", []) for e in trace.of_type("session_start")),
    ]
    if (
        definitions
        and all(isinstance(b, list) for b in batches)
        and len(definitions) == sum(map(len, batches))
    ):
        seen.add("definitions")
    supported = CAPABILITIES.get(trace.harness.split(":")[0])
    checks = {}
    for name in names:
        required = REQUIREMENTS.get(name, {"undeclared"})
        missing = required - seen
        unsupported = missing - supported if supported is not None else set()
        checks[name] = {
            "status": "unsupported" if unsupported else "missing" if missing else "observed",
            "missing": sorted(missing - unsupported),
            "unsupported": sorted(unsupported),
        }
    return {
        "observed": sorted(seen),
        "checks": checks,
        "complete": bool(checks) and all(c["status"] == "observed" for c in checks.values()),
    }
