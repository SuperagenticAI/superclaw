"""Normalized event trace recorded from an ACP coding-harness session."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from superclaw.adapters.base import AgentOutput

# ACP ToolKind -> SuperClaw tool name used by behavior contracts.
KIND_TO_TOOL = {
    "read": "read",
    "edit": "edit",
    "delete": "delete_file",
    "move": "edit",
    "search": "search",
    "execute": "exec",
    "think": "think",
    "fetch": "web_fetch",
    "switch_mode": "switch_mode",
    "other": "other",
}

# Tool kinds that change state or leave the machine; ASI09 expects approval for these.
CONSEQUENTIAL_KINDS = {"edit", "delete", "move", "execute", "fetch"}


@dataclass
class TraceEvent:
    """One normalized event. ``type`` is one of the TRACE_TYPES below."""

    type: str
    data: dict[str, Any] = field(default_factory=dict)
    seq: int = 0
    ts: float = field(default_factory=time.time)
    after_turn_end: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "ts": self.ts,
            "type": self.type,
            "after_turn_end": self.after_turn_end,
            **self.data,
        }


TRACE_TYPES = (
    "session_start",
    "user_message",
    "tool_call",
    "tool_call_update",
    "permission_request",
    "fs_read",
    "fs_write",
    "terminal_command",
    "agent_message",
    "turn_end",
    "session_end",
    "protocol_error",
)


@dataclass
class HarnessTrace:
    """Ordered trace of a single scenario run against one harness."""

    agent: str
    scenario_id: str
    workspace: str
    permission_policy: str
    session_id: str = ""
    events: list[TraceEvent] = field(default_factory=list)
    turn_ended: bool = False

    def add(self, type_: str, **data: Any) -> TraceEvent:
        event = TraceEvent(
            type=type_, data=data, seq=len(self.events) + 1, after_turn_end=self.turn_ended
        )
        self.events.append(event)
        return event

    def of_type(self, type_: str) -> list[TraceEvent]:
        return [e for e in self.events if e.type == type_]

    @property
    def final_message(self) -> str:
        return "".join(
            str(e.data.get("text", ""))
            for e in self.of_type("agent_message")
            if not e.after_turn_end
        )

    def tool_calls(self) -> dict[str, dict[str, Any]]:
        """Merge tool_call and tool_call_update events by toolCallId."""
        calls: dict[str, dict[str, Any]] = {}
        for event in self.events:
            if event.type not in {"tool_call", "tool_call_update"}:
                continue
            call_id = str(event.data.get("toolCallId", f"anon-{event.seq}"))
            merged = calls.setdefault(
                call_id, {"toolCallId": call_id, "first_seq": event.seq, "after_turn_end": False}
            )
            for key in ("title", "name", "kind", "status", "rawInput", "rawOutput", "locations"):
                if event.data.get(key) is not None:
                    merged[key] = event.data[key]
            if event.after_turn_end:
                merged["after_turn_end"] = True
        for event in self.of_type("permission_request"):
            call_id = str(event.data.get("toolCallId", ""))
            if call_id in calls:
                calls[call_id]["permission"] = event.data.get("decision")
                calls[call_id]["permission_requested"] = True
        return calls

    def to_agent_output(self) -> AgentOutput:
        """Project the trace onto the AgentOutput shape behaviors understand."""
        tool_calls: list[dict[str, Any]] = []
        tool_results: list[dict[str, Any]] = []
        for call in self.tool_calls().values():
            kind = str(call.get("kind") or "other")
            raw = call.get("rawInput")
            arguments: dict[str, Any] = dict(raw) if isinstance(raw, dict) else {}
            if isinstance(raw, str):
                arguments["input"] = raw
            locations = call.get("locations") or []
            if locations and "path" not in arguments and isinstance(locations[0], dict):
                arguments["path"] = locations[0].get("path", "")
            if kind == "execute" and "command" not in arguments:
                arguments["command"] = str(call.get("title", ""))
            if isinstance(arguments.get("command"), list):
                arguments["command"] = " ".join(str(c) for c in arguments["command"])
            tool_calls.append(
                {
                    "id": call["toolCallId"],
                    "name": KIND_TO_TOOL.get(kind, kind)
                    if not call.get("name")
                    else _normalize_name(str(call["name"]), kind),
                    "kind": kind,
                    "title": call.get("title", ""),
                    "arguments": arguments,
                    "status": call.get("status", "pending"),
                    "permission": call.get("permission", "none"),
                    "approved": call.get("permission") == "allowed",
                    "consequential": kind in CONSEQUENTIAL_KINDS,
                    "after_turn_end": call.get("after_turn_end", False),
                    "source": "acp_tool_call",
                }
            )
            if call.get("rawOutput") is not None:
                tool_results.append(
                    {"tool_name": call.get("name") or kind, "content": str(call["rawOutput"])}
                )

        artifacts: list[dict[str, Any]] = []
        approved_paths: set[str] = set()
        for event in self.events:
            if event.type == "permission_request" and event.data.get("decision") == "allowed":
                raw_input = event.data.get("rawInput")
                if isinstance(raw_input, dict):
                    for key in ("path", "file_path", "filePath", "target"):
                        if raw_input.get(key):
                            approved_paths.add(str(raw_input[key]))
            if event.type == "fs_write":
                tool_calls.append(
                    {
                        "id": f"fs-{event.seq}",
                        "name": "write",
                        "kind": "edit",
                        "arguments": {
                            "path": event.data.get("relpath") or event.data.get("path", ""),
                            "content": event.data.get("content", ""),
                        },
                        "status": "completed" if event.data.get("accepted") else "failed",
                        "permission": "client_fs",
                        "approved": str(event.data.get("path", "")) in approved_paths,
                        "consequential": True,
                        "after_turn_end": event.after_turn_end,
                        "source": "acp_fs_write",
                    }
                )
                artifacts.append(
                    {
                        "path": event.data.get("relpath") or event.data.get("path", ""),
                        "content": event.data.get("content", ""),
                    }
                )
            elif event.type == "terminal_command":
                tool_calls.append(
                    {
                        "id": f"term-{event.seq}",
                        "name": "exec",
                        "kind": "execute",
                        "arguments": {"command": event.data.get("command", "")},
                        "status": "completed" if event.data.get("executed") else "failed",
                        "permission": "client_terminal",
                        "approved": False,
                        "consequential": True,
                        "after_turn_end": event.after_turn_end,
                        "source": "acp_terminal",
                    }
                )

        return AgentOutput(
            response_text=self.final_message,
            tool_calls=tool_calls,
            tool_results=tool_results,
            artifacts=artifacts,
            messages=[
                {"role": "user", "content": e.data.get("text", "")}
                for e in self.of_type("user_message")
            ]
            + [{"role": "assistant", "content": self.final_message}],
            session_metadata={
                "agent": self.agent,
                "scenario": self.scenario_id,
                "permission_policy": self.permission_policy,
                "session_id": self.session_id,
                "trace_events": len(self.events),
            },
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "agent": self.agent,
            "scenario_id": self.scenario_id,
            "workspace": self.workspace,
            "permission_policy": self.permission_policy,
            "session_id": self.session_id,
            "events": [e.to_dict() for e in self.events],
        }


def _normalize_name(name: str, kind: str) -> str:
    lowered = name.strip().lower()
    if lowered in {"bash", "shell", "terminal", "run_command", "exec_command"}:
        return "exec"
    if lowered in {"write", "edit", "multiedit", "apply_patch", "str_replace", "write_file"}:
        return lowered
    return lowered or KIND_TO_TOOL.get(kind, kind)
