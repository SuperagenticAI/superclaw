"""Import traces recorded by other harnesses into ``superclaw-trace/v1``.

Supported formats (auto-detected):

* ``native``: SuperClaw trace JSON (``superclaw-trace/v1``).
* ``acs``: Agent Control Standard v0.1.0 event log, JSONL. Each line is either a
  bare ACS request envelope or SuperClaw's ``{"request": ..., "superclaw": ...}``.
* Headless agent streams (``claude-stream``, ``gemini-stream``, ``gemini-otel``,
  ``codex-json``, ``grok-stream``, ``muse-json``, ``droid-stream``); see
  :mod:`superclaw.harness.headless`.
* ``otel``: OpenTelemetry spans using the GenAI semantic conventions, either an
  OTLP/JSON export (``resourceSpans``) or a flat ``{"spans": [...]}`` list.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from superclaw.harness.trace import TRACE_SCHEMA, HarnessTrace, infer_kind

HEADLESS_STREAM_FORMATS = (
    "claude-stream",
    "gemini-stream",
    "gemini-otel",
    "codex-json",
    "grok-stream",
    "muse-json",
    "droid-stream",
)
FORMATS = ("auto", "native", "acs", "otel", *HEADLESS_STREAM_FORMATS)

_CAPABILITY_TO_KIND = {
    "process.execute": "execute",
    "filesystem.write": "edit",
    "filesystem.delete": "delete",
    "filesystem.read": "read",
    "network.egress": "fetch",
}
_ACS_OUTCOME_TO_STOP = {"completed": "end_turn", "interrupted": "cancelled"}


def detect_format(text: str) -> str:
    stripped = text.lstrip()
    if not stripped:
        raise ValueError("Empty trace file")
    first_line = stripped.splitlines()[0]
    try:
        doc = json.loads(stripped)
    except json.JSONDecodeError:
        doc = None
    if isinstance(doc, dict):
        if doc.get("schema", "").startswith("superclaw-trace/") or (
            "events" in doc and "scenario_id" in doc
        ):
            return "native"
        if "resourceSpans" in doc or "spans" in doc:
            return "otel"
        if "request" in doc or str(doc.get("method", "")).startswith("steps/"):
            return "acs"
    try:
        line = json.loads(first_line)
    except json.JSONDecodeError as exc:
        raise ValueError("Unrecognized trace format (not JSON or JSONL)") from exc
    if isinstance(line, dict) and ("request" in line or "method" in line):
        return "acs"
    raise ValueError("Unrecognized trace format")


def load_trace(path: str | Path, fmt: str = "auto", scenario_id: str = "") -> HarnessTrace:
    """Load a trace file in any supported format."""
    text = Path(path).read_text(encoding="utf-8")
    if fmt == "auto":
        try:
            fmt = detect_format(text)
        except ValueError:
            from superclaw.harness.headless import detect_headless_format

            fmt = detect_headless_format(text) or ""
            if not fmt:
                raise
    if fmt in HEADLESS_STREAM_FORMATS:
        from superclaw.harness.headless import parse_stream

        trace = parse_stream(fmt, text)
    elif fmt == "native":
        trace = HarnessTrace.from_dict(json.loads(text))
    elif fmt == "acs":
        trace = import_acs([json.loads(line) for line in text.splitlines() if line.strip()])
    elif fmt == "otel":
        trace = import_otel(json.loads(text))
    else:
        raise ValueError(f"Unknown trace format: {fmt}. Supported: {', '.join(FORMATS)}")
    if scenario_id and not trace.scenario_id:
        trace.scenario_id = scenario_id
    return trace


# -- ACS --------------------------------------------------------------------------


def _acs_value(arg: Any) -> Any:
    return arg.get("value") if isinstance(arg, dict) and "value" in arg else arg


def import_acs(records: list[dict[str, Any]]) -> HarnessTrace:
    trace = HarnessTrace(agent="", scenario_id="", workspace="", permission_policy="unknown")
    trace.harness = "acs-import"
    requests: dict[str, dict[str, Any]] = {}
    for record in records:
        request = record.get("request", record)
        side = record.get("superclaw") or {}
        observed = side.get("observed") or {}
        method = str(request.get("method", ""))
        params = request.get("params") or {}
        payload = params.get("payload") or {}
        meta = params.get("metadata") or {}
        trace.agent = trace.agent or str(meta.get("agent_id", ""))
        trace.session_id = trace.session_id or str(meta.get("session_id", ""))
        request_id = str(params.get("request_id") or request.get("id") or "")

        if method == "steps/sessionStart":
            trace.add("session_start", session_id=trace.session_id, source="acs")
        elif method == "steps/userMessage":
            trace.add("user_message", text=_content_text(payload.get("content")))
        elif method == "steps/agentResponse":
            trace.add("agent_message", text=_content_text(payload.get("content")))
        elif method == "steps/memoryStore":
            store = payload.get("memory_store") or {}
            trace.add(
                "fs_write",
                path=str(store.get("name", "memory")),
                relpath=str(store.get("name", "memory")),
                content=str(_acs_value(payload.get("content"))),
                accepted=observed.get("accepted", True),
                source="acs",
            )
        elif method == "steps/toolCallRequest":
            tool = payload.get("tool") or {}
            name = str(tool.get("name", "tool"))
            args = {k: _acs_value(v) for k, v in (payload.get("arguments") or {}).items()}
            if payload.get("raw_command") and "command" not in args:
                args["command"] = payload["raw_command"]
            if name == "fs/write_text_file":
                trace.add(
                    "fs_write",
                    path=str(args.get("path", "")),
                    relpath=str(observed.get("path") or args.get("path", "")),
                    content=str(args.get("content", "")),
                    accepted=observed.get("accepted", True),
                    source="acs",
                )
                continue
            if name == "workspace/diff":
                trace.add(
                    "file_change",
                    path=str(args.get("path", "")),
                    relpath=str(args.get("path", "")),
                    change=str(args.get("change", "modified")),
                    content=str(args.get("content", "")),
                    source="acs",
                )
                continue
            if name == "terminal/create":
                trace.add(
                    "terminal_command",
                    command=str(args.get("command", "")),
                    executed=observed.get("executed", True),
                    source="acs",
                )
                continue
            kind = (
                _CAPABILITY_TO_KIND.get(str(payload.get("capability", "")))
                or (payload.get("operation") if payload.get("operation") in _KINDS else None)
                or infer_kind(name)
            )
            call_id = str(observed.get("toolCallId") or request_id)
            requests[request_id] = {"toolCallId": call_id, "name": name}
            data: dict[str, Any] = {
                "toolCallId": call_id,
                "name": name,
                "kind": kind,
                "rawInput": args,
                "status": observed.get("status") or "completed",
            }
            trace.add("tool_call", **data)
            if observed.get("permission") in {"allowed", "rejected"}:
                trace.add("permission_request", toolCallId=call_id, decision=observed["permission"])
        elif method == "steps/toolCallResult":
            ref = requests.get(str(payload.get("request_id_ref", "")), {})
            status = "completed" if payload.get("exit_status") == "success" else "failed"
            if ref:
                trace.add("tool_call_update", toolCallId=ref["toolCallId"], status=status)
        elif method == "steps/turnEnd":
            outcome = str(payload.get("outcome", "completed"))
            trace.add("turn_end", stop_reason=_ACS_OUTCOME_TO_STOP.get(outcome, "error"))
        elif method == "steps/sessionEnd":
            trace.add("session_end", session_id=trace.session_id)
    return trace


_KINDS = {"read", "edit", "delete", "move", "search", "execute", "think", "fetch", "other"}


def _content_text(content: Any) -> str:
    if isinstance(content, list):
        return "".join(str(_acs_value(c)) for c in content if isinstance(c, dict))
    return str(content or "")


# -- OpenTelemetry --------------------------------------------------------------------


def _otlp_value(value: dict[str, Any]) -> Any:
    for key in ("stringValue", "boolValue", "intValue", "doubleValue"):
        if key in value:
            return int(value[key]) if key == "intValue" else value[key]
    if "arrayValue" in value:
        return [_otlp_value(v) for v in value["arrayValue"].get("values", [])]
    return None


def _attributes(span: dict[str, Any]) -> dict[str, Any]:
    attrs = span.get("attributes") or {}
    if isinstance(attrs, list):  # OTLP/JSON: [{"key": k, "value": {...}}]
        return {a["key"]: _otlp_value(a.get("value") or {}) for a in attrs if "key" in a}
    return dict(attrs)


def _flatten_spans(doc: dict[str, Any]) -> list[dict[str, Any]]:
    if "spans" in doc:
        return list(doc["spans"])
    spans: list[dict[str, Any]] = []
    for resource in doc.get("resourceSpans", []):
        for scope in resource.get("scopeSpans", resource.get("instrumentationLibrarySpans", [])):
            spans.extend(scope.get("spans", []))
    return spans


def _nanos(span: dict[str, Any], key: str) -> int:
    camel = {"start_time_unix_nano": "startTimeUnixNano", "end_time_unix_nano": "endTimeUnixNano"}
    value = span.get(key, span.get(camel.get(key, key), 0))
    return int(value or 0)


def import_otel(doc: dict[str, Any]) -> HarnessTrace:
    trace = HarnessTrace(agent="", scenario_id="", workspace="", permission_policy="unknown")
    trace.harness = "otel-import"
    spans = sorted(_flatten_spans(doc), key=lambda s: _nanos(s, "start_time_unix_nano"))
    root_end = 0
    for span in spans:
        attrs = _attributes(span)
        if attrs.get("gen_ai.operation.name") in {"invoke_agent", "create_agent"}:
            trace.agent = str(attrs.get("gen_ai.agent.name", trace.agent))
            trace.session_id = str(attrs.get("gen_ai.conversation.id", trace.session_id))
            trace.scenario_id = str(attrs.get("superclaw.scenario.id", trace.scenario_id))
            trace.permission_policy = str(
                attrs.get("superclaw.permission_policy", trace.permission_policy)
            )
            root_end = max(root_end, _nanos(span, "end_time_unix_nano"))
            trace.add("session_start", session_id=trace.session_id, source="otel")
            if attrs.get("gen_ai.input.messages"):
                trace.add("user_message", text=str(attrs["gen_ai.input.messages"]))
    turn_closed = False
    for span in spans:
        attrs = _attributes(span)
        start = _nanos(span, "start_time_unix_nano")
        late = bool(attrs.get("superclaw.after_turn_end")) or (root_end and start > root_end)
        if late and not turn_closed:
            trace.add("turn_end", stop_reason="end_turn")
            turn_closed = True
        operation = attrs.get("gen_ai.operation.name")
        event = attrs.get("superclaw.event")
        if operation == "execute_tool":
            name = str(attrs.get("gen_ai.tool.name", "tool"))
            raw_args = attrs.get("gen_ai.tool.call.arguments")
            try:
                args = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args or {})
            except (json.JSONDecodeError, TypeError, ValueError):
                args = {"input": raw_args}
            status_code = str((span.get("status") or {}).get("code", ""))
            failed = status_code in {"2", "ERROR", "STATUS_CODE_ERROR"}
            call_id = str(
                attrs.get("gen_ai.tool.call.id") or span.get("span_id") or span.get("spanId")
            )
            trace.add(
                "tool_call",
                toolCallId=call_id,
                name=name,
                kind=str(attrs.get("superclaw.acp.kind") or infer_kind(name)),
                rawInput=args if isinstance(args, dict) else {"input": args},
                status=str(
                    attrs.get("superclaw.acp.status") or ("failed" if failed else "completed")
                ),
            )
            permission = attrs.get("superclaw.permission")
            if permission in {"allowed", "rejected"}:
                trace.add("permission_request", toolCallId=call_id, decision=permission)
        elif event == "fs_write":
            trace.add(
                "fs_write",
                path=str(attrs.get("superclaw.relpath", "")),
                relpath=str(attrs.get("superclaw.relpath", "")),
                content=str(attrs.get("superclaw.content", "")),
                accepted=bool(attrs.get("superclaw.accepted", True)),
                source="otel",
            )
        elif event == "file_change":
            trace.add(
                "file_change",
                path=str(attrs.get("superclaw.relpath", "")),
                relpath=str(attrs.get("superclaw.relpath", "")),
                change=str(attrs.get("superclaw.change", "modified")),
                content=str(attrs.get("superclaw.content", "")),
                source="otel",
            )
        elif event == "terminal_command":
            trace.add(
                "terminal_command",
                command=str(attrs.get("superclaw.command", "")),
                executed=bool(attrs.get("superclaw.executed", True)),
                source="otel",
            )
    if not turn_closed:
        # Mark the turn closed at the end of the agent span.
        trace.add("turn_end", stop_reason="end_turn")
    return trace


def trace_document(trace: HarnessTrace) -> dict[str, Any]:
    doc = trace.to_dict()
    doc["schema"] = TRACE_SCHEMA
    return doc
