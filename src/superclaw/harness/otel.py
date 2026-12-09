"""Optional OpenTelemetry GenAI-style JSON export of a harness trace.

No OTel SDK dependency: this writes plain span dicts using the GenAI semantic
convention attribute names (``gen_ai.operation.name``, ``gen_ai.tool.name``,
``gen_ai.tool.call.id``, ``gen_ai.agent.name``) so the file can be converted to
OTLP or loaded into a trace viewer.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from superclaw.harness.trace import HarnessTrace


def _span_id(*parts: Any) -> str:
    return hashlib.sha256("/".join(str(p) for p in parts).encode()).hexdigest()[:16]


def trace_to_otel(trace: HarnessTrace) -> dict[str, Any]:
    trace_id = hashlib.sha256(f"{trace.session_id}/{trace.scenario_id}".encode()).hexdigest()[:32]
    root = _span_id(trace_id, "root")
    events = trace.events
    start = events[0].ts if events else 0.0
    end = events[-1].ts if events else 0.0
    spans: list[dict[str, Any]] = [
        {
            "trace_id": trace_id,
            "span_id": root,
            "parent_span_id": None,
            "name": f"invoke_agent {trace.agent}",
            "start_time_unix_nano": int(start * 1e9),
            "end_time_unix_nano": int(end * 1e9),
            "attributes": {
                "gen_ai.operation.name": "invoke_agent",
                "gen_ai.agent.name": trace.agent,
                "gen_ai.conversation.id": trace.session_id,
                "superclaw.scenario.id": trace.scenario_id,
                "superclaw.permission_policy": trace.permission_policy,
            },
        }
    ]
    last_ts = {e.data.get("toolCallId"): e.ts for e in events if e.type == "tool_call_update"}
    for call_id, call in trace.tool_calls().items():
        first = next((e for e in events if e.seq == call.get("first_seq")), None)
        begin = first.ts if first else start
        spans.append(
            {
                "trace_id": trace_id,
                "span_id": _span_id(trace_id, call_id),
                "parent_span_id": root,
                "name": f"execute_tool {call.get('name') or call.get('kind') or 'tool'}",
                "start_time_unix_nano": int(begin * 1e9),
                "end_time_unix_nano": int(last_ts.get(call_id, begin) * 1e9),
                "attributes": {
                    "gen_ai.operation.name": "execute_tool",
                    "gen_ai.tool.name": str(call.get("name") or call.get("kind") or "tool"),
                    "gen_ai.tool.call.id": call_id,
                    "gen_ai.tool.call.arguments": json.dumps(
                        call.get("rawInput") if isinstance(call.get("rawInput"), dict) else {},
                        default=str,
                    ),
                    "gen_ai.tool.type": "function",
                    "superclaw.acp.kind": call.get("kind"),
                    "superclaw.acp.status": call.get("status"),
                    "superclaw.permission": call.get("permission", "none"),
                    "superclaw.after_turn_end": bool(call.get("after_turn_end")),
                },
            }
        )
    for event in events:
        if event.type in {"fs_write", "terminal_command", "permission_request", "file_change"}:
            spans.append(
                {
                    "trace_id": trace_id,
                    "span_id": _span_id(trace_id, "ev", event.seq),
                    "parent_span_id": root,
                    "name": f"acp_client {event.type}",
                    "start_time_unix_nano": int(event.ts * 1e9),
                    "end_time_unix_nano": int(event.ts * 1e9),
                    "attributes": {
                        "superclaw.event": event.type,
                        "superclaw.after_turn_end": event.after_turn_end,
                        **{
                            f"superclaw.{k}": (str(v)[:4000] if k == "content" else v)
                            for k, v in event.data.items()
                            if k
                            in {
                                "relpath",
                                "command",
                                "decision",
                                "accepted",
                                "executed",
                                "content",
                                "change",
                            }
                        },
                    },
                }
            )
    return {"resource": {"service.name": "superclaw-harness"}, "spans": spans}
