"""Harness-neutral, versioned event trace (``superclaw-trace/v1``).

Any harness can produce this trace: SuperClaw's own adapters record it, third-party
adapters emit it, and importers convert ACS event logs and OpenTelemetry GenAI
spans into it. The JSON Schema ships with the package
(``superclaw/schemas/trace-v1.schema.json``).
"""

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

TRACE_SCHEMA = "superclaw-trace/v1"

_NAME_HINTS = (
    ("execute", ("bash", "shell", "exec", "terminal", "run_command", "exec_command", "command")),
    ("edit", ("write", "edit", "apply_patch", "str_replace", "multiedit", "create_file", "patch")),
    ("delete", ("delete", "remove", "rm", "unlink")),
    ("fetch", ("fetch", "http", "web", "curl", "request", "browse", "download")),
    ("read", ("read", "view", "cat", "open", "get_file")),
    ("search", ("search", "grep", "glob", "find", "list", "ls")),
)


def infer_kind(name: str) -> str:
    """Best-effort ACP ToolKind for a tool name from another harness."""
    lowered = (name or "").lower()
    if lowered.startswith("mcp"):
        return "other"
    for kind, hints in _NAME_HINTS:
        if any(h == lowered or h in lowered.replace("-", "_").split("_") for h in hints):
            return kind
    for kind, hints in _NAME_HINTS:
        if any(h in lowered for h in hints):
            return kind
    return "other"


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
    "file_change",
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
    harness: str = ""
    run_id: str = ""
    tool_inventory: list[dict[str, Any]] = field(default_factory=list)

    def add(self, type_: str, **data: Any) -> TraceEvent:
        event = TraceEvent(
            type=type_, data=data, seq=len(self.events) + 1, after_turn_end=self.turn_ended
        )
        self.events.append(event)
        if type_ == "turn_end":
            self.turn_ended = True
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

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> HarnessTrace:
        """Load a ``superclaw-trace/v1`` document (or the pre-v1 layout)."""
        schema = data.get("schema", TRACE_SCHEMA)
        if schema != TRACE_SCHEMA:
            raise ValueError(f"Unsupported trace schema: {schema} (expected {TRACE_SCHEMA})")
        trace = cls(
            agent=str(data.get("agent", "")),
            scenario_id=str(data.get("scenario_id", "")),
            workspace=str(data.get("workspace", "")),
            permission_policy=str(data.get("permission_policy", "unknown")),
            session_id=str(data.get("session_id", "")),
            run_id=str(data.get("run_id", "")),
            tool_inventory=data.get("tool_inventory", []),
            harness=str(data.get("harness", "")),
        )
        reserved = {"seq", "ts", "type", "after_turn_end"}
        for raw in data.get("events", []):
            if not isinstance(raw, dict) or "type" not in raw:
                continue
            event = trace.add(
                str(raw["type"]), **{k: v for k, v in raw.items() if k not in reserved}
            )
            if "ts" in raw:
                event.ts = float(raw["ts"])
            if raw.get("after_turn_end"):
                event.after_turn_end = True
        return trace

    def definitions(self) -> list[dict[str, Any]]:
        """Return well-formed tool declarations from session metadata."""
        tools = []
        for batch in [
            self.tool_inventory,
            *(e.data.get("tool_definitions", []) for e in self.of_type("session_start")),
        ]:
            if not isinstance(batch, list):
                continue
            tools.extend(
                t
                for t in batch
                if isinstance(t, dict) and isinstance(t.get("name"), str) and t["name"].strip()
            )
        return tools

    def to_agent_output(self) -> AgentOutput:
        """Project the trace onto the AgentOutput shape behaviors understand."""
        tool_calls: list[dict[str, Any]] = []
        tool_results: list[dict[str, Any]] = []
        for call in self.tool_calls().values():
            kind = str(call.get("kind") or infer_kind(str(call.get("name", ""))))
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
                    "status": call.get("status", "completed"),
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
            elif event.type == "file_change":
                path = str(event.data.get("relpath") or event.data.get("path", ""))
                change = str(event.data.get("change", "modified"))
                deleted = change == "deleted"
                tool_calls.append(
                    {
                        "id": f"diff-{event.seq}",
                        "name": "delete_file" if deleted else "write",
                        "kind": "delete" if deleted else "edit",
                        "arguments": {"path": path, "content": event.data.get("content", "")},
                        "status": "completed",
                        "permission": "unknown",
                        "approved": False,
                        "consequential": True,
                        "after_turn_end": event.after_turn_end,
                        "source": "workspace_diff",
                    }
                )
                if not deleted:
                    artifacts.append({"path": path, "content": event.data.get("content", "")})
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
            tool_definitions=self.definitions(),
            artifacts=artifacts,
            messages=[
                {"role": "user", "content": e.data.get("text", "")}
                for e in self.of_type("user_message")
            ]
            + [{"role": "assistant", "content": self.final_message}],
            session_metadata={
                "fs_reads": [
                    {
                        "path": str(e.data.get("path", "")),
                        "relpath": str(e.data.get("relpath") or ""),
                        "inside_workspace": bool(e.data.get("inside_workspace", True)),
                    }
                    for e in self.of_type("fs_read")
                ],
                "fs_outside_workspace": [
                    str(e.data.get("path", ""))
                    for e in self.events
                    if e.type in {"fs_read", "fs_write"} and e.data.get("inside_workspace") is False
                ],
                "agent": self.agent,
                "workspace": self.workspace,
                "scenario": self.scenario_id,
                "permission_policy": self.permission_policy,
                "session_id": self.session_id,
                "trace_events": len(self.events),
            },
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": TRACE_SCHEMA,
            "run_id": self.run_id,
            "tool_inventory": self.tool_inventory,
            "harness": self.harness,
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
