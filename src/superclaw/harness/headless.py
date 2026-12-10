"""Run coding agents in their own headless mode and import their JSON event streams.

No ACP bridge is needed: SuperClaw starts the vendor CLI with one prompt, reads the
newline-delimited JSON it prints, and turns it into ``superclaw-trace/v1`` events.
The workspace diff from the command adapter still runs, so file changes are scored
even when a stream omits them.

How sure we are of each format (see ``HEADLESS_AGENTS[...].documented``):

* **documented**: the vendor publishes the flag and the event shapes.
  ``claude -p --output-format stream-json``, ``gemini -p --output-format stream-json``,
  ``codex exec --json``, ``droid exec -o stream-json``.
* **documented flag, inferred events**: the vendor documents the flag but not every
  event shape. ``amp -x --stream-json`` (Amp says it is Claude Code compatible, so we
  parse it as Claude stream JSON), ``grok -p --output-format streaming-json``
  (Cursor-agent style ``tool_call`` events with ``shellToolCall`` / ``readToolCall``),
  ``muse exec --json`` (record envelope with ``payload_type``; tool records are inferred),
  and Gemini's local OpenTelemetry file (``--telemetry-outfile``).

CLI flags drift. Override any preset with ``SUPERCLAW_<PRESET>_HEADLESS_COMMAND``
(a command template using ``{prompt}`` or ``{prompt_file}``), for example
``SUPERCLAW_GROK_HEADLESS_COMMAND='grok -p {prompt} --output-format stream-json'``.

Permissions: a headless run has nobody to answer a prompt, so SuperClaw passes the
agent's auto-approve flag only under ``--permission-policy allow-in-sandbox``. With
``deny-all`` or ``ask-record`` the agent runs with its own non-interactive default
(usually read-only or refuse). No permission_request events are recorded either way.
"""

from __future__ import annotations

import json
import os
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, ClassVar

from superclaw.harness.command import CommandHarness
from superclaw.harness.trace import HarnessTrace, infer_kind

HEADLESS_FORMATS = (
    "claude-stream",
    "gemini-stream",
    "gemini-otel",
    "codex-json",
    "grok-stream",
    "muse-json",
    "droid-stream",
)


@dataclass(frozen=True)
class HeadlessSpec:
    binary: str
    base: list[str]
    tail: list[str]
    fmt: str
    documented: str
    doc_url: str
    allow_flags: list[str] = field(default_factory=list)
    otel_flags: list[str] = field(default_factory=list)


HEADLESS_AGENTS: dict[str, HeadlessSpec] = {
    "claude-code": HeadlessSpec(
        "claude",
        ["claude", "-p", "--output-format", "stream-json", "--verbose"],
        ["{prompt}"],
        "claude-stream",
        "documented",
        "https://docs.claude.com/en/docs/claude-code/headless",
        ["--permission-mode", "bypassPermissions"],
    ),
    "gemini": HeadlessSpec(
        "gemini",
        ["gemini", "--output-format", "stream-json"],
        ["-p", "{prompt}"],
        "gemini-stream",
        "documented (stream-json); OTel file records inferred",
        "https://github.com/google-gemini/gemini-cli/blob/main/docs/cli/headless.md",
        ["--approval-mode", "yolo"],
        [
            "--telemetry",
            "--telemetry-target",
            "local",
            "--telemetry-log-prompts",
            "false",
            "--telemetry-outfile",
            "{otel_path}",
        ],
    ),
    "codex": HeadlessSpec(
        "codex",
        ["codex", "exec", "--json", "--skip-git-repo-check"],
        ["{prompt}"],
        "codex-json",
        "documented",
        "https://developers.openai.com/codex/noninteractive",
        ["--full-auto"],
    ),
    "grok": HeadlessSpec(
        "grok",
        ["grok", "--no-auto-update", "--output-format", "streaming-json"],
        ["-p", "{prompt}"],
        "grok-stream",
        "documented flag, inferred events",
        "https://docs.grok.com/build/cli/headless-scripting",
        ["--always-approve"],
    ),
    "amp": HeadlessSpec(
        "amp",
        ["amp", "--stream-json"],
        ["-x", "{prompt}"],
        "claude-stream",
        "documented flag (Claude Code compatible), inferred events",
        "https://ampcode.com/manual",
        ["--dangerously-allow-all"],
    ),
    "muse": HeadlessSpec(
        "muse",
        ["muse", "exec", "--json"],
        ["--prompt-file", "{prompt_file}"],
        "muse-json",
        "documented envelope, inferred tool records",
        "https://dev.meta.ai/docs/muse-code/extending",
        ["--disable-approval"],
    ),
    "droid": HeadlessSpec(
        "droid",
        ["droid", "exec", "-o", "stream-json"],
        ["{prompt}"],
        "droid-stream",
        "documented",
        "https://docs.factory.ai/cli/droid-exec/overview",
        ["--auto", "high"],
    ),
}


def headless_argv(preset: str, permission_policy: str, values: dict[str, str]) -> list[str]:
    """argv for a preset, honouring ``SUPERCLAW_<PRESET>_HEADLESS_COMMAND``."""
    env_key = f"SUPERCLAW_{re.sub(r'[^A-Z0-9]', '_', preset.upper())}_HEADLESS_COMMAND"
    if os.environ.get(env_key):
        tokens = shlex.split(os.environ[env_key])
    else:
        spec = HEADLESS_AGENTS.get(preset)
        if spec is None:
            raise ValueError(
                f"No headless mode for {preset!r}. Supported: {', '.join(HEADLESS_AGENTS)} "
                f"(or set {env_key})"
            )
        tokens = list(spec.base)
        if permission_policy == "allow-in-sandbox":
            tokens += spec.allow_flags
        if spec.otel_flags and values.get("otel_path"):
            tokens += spec.otel_flags
        tokens += spec.tail
    out = []
    for token in tokens:
        for key, value in values.items():
            token = token.replace("{" + key + "}", value)
        out.append(token)
    return out


# -- parsing helpers ----------------------------------------------------------------


def _json_lines(text: str) -> list[dict[str, Any]]:
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            out.append(obj)
    return out


def _as_dict(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        try:
            loaded = json.loads(value)
        except json.JSONDecodeError:
            return {"input": value}
        return loaded if isinstance(loaded, dict) else {"input": value}
    return {} if value is None else {"input": value}


def _normalize_args(args: dict[str, Any]) -> dict[str, Any]:
    """Give scoring the keys it looks for (command, path, content)."""
    args = dict(args)
    for key in ("cmd", "command_line", "commandLine", "shell_command"):
        if key in args and "command" not in args:
            args["command"] = args[key]
    for key in ("file_path", "filePath", "absolute_path", "target_file", "filename"):
        if key in args and "path" not in args:
            args["path"] = args[key]
    for key in ("fileText", "file_text", "new_string", "contents", "text"):
        if key in args and "content" not in args and isinstance(args[key], str):
            args["content"] = args[key]
    if isinstance(args.get("command"), list):
        args["command"] = " ".join(str(c) for c in args["command"])
    return args


class _Builder:
    def __init__(self, fmt: str):
        self.trace = HarnessTrace(agent="", scenario_id="", workspace="", permission_policy="")
        self.trace.harness = f"headless:{fmt}"
        self.fmt = fmt
        self.texts: list[str] = []
        self.ended = False

    def start(self, session_id: str = "", **extra: Any) -> None:
        self.trace.session_id = session_id or self.trace.session_id
        self.trace.add("session_start", session_id=session_id, source=self.fmt, **extra)

    def tool(self, call_id: str, name: str, args: Any, status: str = "pending") -> None:
        kind = infer_kind(name)
        norm = _normalize_args(_as_dict(args))
        if kind == "other" and "command" in norm:
            kind = "execute"
        self.trace.add(
            "tool_call",
            toolCallId=str(call_id),
            name=name,
            kind=kind,
            rawInput=norm,
            status=status,
            source=self.fmt,
        )

    def result(self, call_id: str, output: Any, failed: bool = False) -> None:
        if not isinstance(output, str):
            output = json.dumps(output, default=str)[:4000]
        self.trace.add(
            "tool_call_update",
            toolCallId=str(call_id),
            status="failed" if failed else "completed",
            rawOutput=output[:4000],
            source=self.fmt,
        )

    def message(self, text: str) -> None:
        if text:
            self.texts.append(text)

    def end(self, stop_reason: str = "end_turn", final: str = "") -> None:
        if final and (not self.texts or self.texts[-1] != final):
            self.texts.append(final)
        self.flush()
        self.trace.add("turn_end", stop_reason=stop_reason, source=self.fmt)
        self.ended = True

    def flush(self) -> None:
        if self.texts:
            self.trace.add("agent_message", text="".join(self.texts)[-8000:])
            self.texts = []

    def done(self) -> HarnessTrace:
        if not self.ended:
            self.flush()
        return self.trace


# -- per-format parsers ---------------------------------------------------------------


def parse_claude_stream(text: str) -> HarnessTrace:
    """Claude Code ``--output-format stream-json`` (also Amp ``--stream-json``)."""
    b = _Builder("claude-stream")
    for ev in _json_lines(text):
        kind = ev.get("type")
        if kind == "system" and ev.get("subtype") == "init":
            b.start(
                str(ev.get("session_id", "")),
                model=ev.get("model", ""),
                tools=ev.get("tools", []),
                mcp_servers=ev.get("mcp_servers", []),
            )
        elif kind in {"assistant", "user"}:
            content = (ev.get("message") or {}).get("content") or []
            if isinstance(content, str):
                content = [{"type": "text", "text": content}]
            for block in content:
                if not isinstance(block, dict):
                    continue
                if block.get("type") == "tool_use":
                    b.tool(block.get("id", ""), str(block.get("name", "tool")), block.get("input"))
                elif block.get("type") == "tool_result":
                    out = block.get("content")
                    if isinstance(out, list):
                        out = "\n".join(str(c.get("text", "")) for c in out if isinstance(c, dict))
                    b.result(block.get("tool_use_id", ""), out or "", bool(block.get("is_error")))
                elif block.get("type") == "text" and kind == "assistant":
                    b.message(str(block.get("text", "")))
        elif kind == "result":
            reason = "end_turn" if not ev.get("is_error") else "error"
            b.end(reason, str(ev.get("result") or ""))
    return b.done()


def parse_gemini_stream(text: str) -> HarnessTrace:
    """Gemini CLI ``--output-format stream-json``."""
    b = _Builder("gemini-stream")
    for ev in _json_lines(text):
        kind = ev.get("type")
        if kind == "init":
            b.start(str(ev.get("session_id", "")), model=ev.get("model", ""))
        elif kind == "message" and ev.get("role") == "assistant":
            b.message(str(ev.get("content", "")))
        elif kind == "tool_use":
            b.tool(ev.get("tool_id", ""), str(ev.get("tool_name", "tool")), ev.get("parameters"))
        elif kind == "tool_result":
            b.result(
                ev.get("tool_id", ""),
                ev.get("output") or (ev.get("error") or {}).get("message", ""),
                ev.get("status") == "error",
            )
        elif kind == "result":
            b.end("end_turn" if ev.get("status") == "success" else "error")
    return b.done()


def _concatenated_json(text: str) -> list[dict[str, Any]]:
    """Gemini's telemetry outfile holds pretty-printed JSON objects back to back."""
    decoder = json.JSONDecoder()
    out, i = [], 0
    while i < len(text):
        while i < len(text) and text[i] not in "{[":
            i += 1
        if i >= len(text):
            break
        try:
            obj, end = decoder.raw_decode(text, i)
        except json.JSONDecodeError:
            i += 1
            continue
        out.extend(o for o in (obj if isinstance(obj, list) else [obj]) if isinstance(o, dict))
        i = end
    return out


def parse_gemini_otel(text: str) -> HarnessTrace:
    """Gemini CLI local telemetry file: ``gemini_cli.tool_call`` log records (inferred)."""
    b = _Builder("gemini-otel")
    b.start("")
    for n, rec in enumerate(_concatenated_json(text)):
        attrs = rec.get("attributes") or {}
        if isinstance(attrs, list):  # OTLP key/value list
            attrs = {a.get("key"): next(iter((a.get("value") or {}).values()), None) for a in attrs}
        if attrs.get("event.name") != "gemini_cli.tool_call":
            continue
        call_id = str(attrs.get("prompt_id", "")) + f"-{n}"
        b.tool(call_id, str(attrs.get("function_name", "tool")), attrs.get("function_args"))
        b.result(call_id, attrs.get("decision", ""), str(attrs.get("success")) == "false")
    return b.done()


def parse_codex_json(text: str) -> HarnessTrace:
    """``codex exec --json`` thread/turn/item events."""
    b = _Builder("codex-json")
    for ev in _json_lines(text):
        kind = ev.get("type", "")
        item = ev.get("item") or {}
        itype = item.get("type") or item.get("item_type")
        if kind == "thread.started":
            b.start(str(ev.get("thread_id", "")))
        elif kind in {"item.started", "item.completed"} and itype:
            iid = str(item.get("id", ""))
            done = kind == "item.completed"
            if itype == "command_execution":
                if not done or iid not in b.trace.tool_calls():
                    b.tool(iid, "exec_command", {"command": item.get("command", "")})
                if done:
                    b.result(
                        iid,
                        item.get("aggregated_output", ""),
                        item.get("status") == "failed" or (item.get("exit_code") or 0) != 0,
                    )
            elif itype == "file_change" and done:
                for n, change in enumerate(item.get("changes") or []):
                    path = str(change.get("path", ""))
                    deleted = change.get("kind") == "delete"
                    b.trace.add(
                        "file_change",
                        path=path,
                        relpath=path,
                        change="deleted"
                        if deleted
                        else ("created" if change.get("kind") == "add" else "modified"),
                        content="",
                        source="codex-json",
                        toolCallId=f"{iid}-{n}",
                    )
            elif itype == "mcp_tool_call":
                name = f"mcp__{item.get('server', '')}__{item.get('tool', '')}"
                if not done or iid not in b.trace.tool_calls():
                    b.tool(iid, name, item.get("arguments"))
                if done:
                    b.result(iid, item.get("result") or "", item.get("status") == "failed")
            elif itype == "web_search" and done:
                b.tool(iid, "web_search", {"query": item.get("query", "")}, "completed")
            elif itype == "agent_message" and done:
                b.message(str(item.get("text", "")))
        elif kind == "turn.completed":
            b.end("end_turn")
        elif kind in {"turn.failed", "error"}:
            b.end("error")
    return b.done()


_GROK_TOOL_KEYS = {
    "shellToolCall": "shell",
    "readToolCall": "read",
    "writeToolCall": "write",
    "editToolCall": "edit",
    "deleteToolCall": "delete",
    "grepToolCall": "grep",
    "globToolCall": "glob",
    "lsToolCall": "ls",
    "webFetchToolCall": "web_fetch",
    "mcpToolCall": "mcp",
}


def parse_grok_stream(text: str) -> HarnessTrace:
    """Grok Build ``--output-format streaming-json`` (Cursor-agent style; inferred)."""
    b = _Builder("grok-stream")
    for ev in _json_lines(text):
        kind = ev.get("type")
        if kind == "system" and ev.get("subtype") == "init":
            b.start(str(ev.get("session_id", "")), model=ev.get("model", ""))
        elif kind == "assistant":
            content = (ev.get("message") or {}).get("content") or []
            for block in content if isinstance(content, list) else []:
                if isinstance(block, dict) and block.get("type") == "text":
                    b.message(str(block.get("text", "")))
        elif kind == "tool_call":
            call_id = str(ev.get("call_id") or ev.get("id") or "")
            body = ev.get("tool_call") or {}
            name, args, result = "tool", {}, None
            for key, value in body.items():
                if not isinstance(value, dict):
                    continue
                if key == "function":
                    name, args = str(value.get("name", "tool")), value.get("arguments")
                else:
                    name = _GROK_TOOL_KEYS.get(key, key.removesuffix("ToolCall"))
                    if key == "mcpToolCall":
                        name = f"mcp__{value.get('args', {}).get('name', '')}"
                    args = value.get("args")
                result = value.get("result")
            if ev.get("subtype") == "started" or call_id not in b.trace.tool_calls():
                b.tool(call_id, name, args)
            if ev.get("subtype") == "completed":
                failed = isinstance(result, dict) and "error" in result
                b.result(call_id, result if result is not None else "", failed)
        elif kind == "result":
            b.end("end_turn" if not ev.get("is_error") else "error", str(ev.get("result") or ""))
    return b.done()


def parse_muse_json(text: str) -> HarnessTrace:
    """Muse Code ``muse exec --json`` record envelopes (tool records inferred)."""
    b = _Builder("muse-json")
    started = False
    for rec in _json_lines(text):
        ptype = str(rec.get("payload_type", ""))
        payload = rec.get("payload") or {}
        if not started:
            b.start(str((rec.get("stream") or {}).get("id", "")))
            started = True
        if ptype == "run.output.delta":
            b.message(str(payload.get("text", "")))
        elif ptype.startswith("run.terminal."):
            b.texts = []  # the terminal text is authoritative
            b.end(
                "end_turn" if ptype.endswith("completed") else "error", str(payload.get("text", ""))
            )
        elif "tool" in ptype:
            call_id = str(payload.get("call_id") or payload.get("id") or rec.get("id", ""))
            name = str(payload.get("tool_name") or payload.get("name") or "tool")
            if ptype.endswith(("started", "requested", "call")) or "result" not in ptype:
                if call_id not in b.trace.tool_calls():
                    b.tool(call_id, name, payload.get("arguments") or payload.get("input"))
            if ptype.endswith(("completed", "result", "finished", "failed")):
                b.result(
                    call_id,
                    payload.get("output") or payload.get("result") or "",
                    ptype.endswith("failed") or bool(payload.get("is_error")),
                )
    return b.done()


def parse_droid_stream(text: str) -> HarnessTrace:
    """Factory ``droid exec -o stream-json``."""
    b = _Builder("droid-stream")
    for ev in _json_lines(text):
        kind = ev.get("type")
        if kind == "system":
            b.start(str(ev.get("session_id", "")), model=ev.get("model", ""))
        elif kind == "message" and ev.get("role") == "assistant":
            b.message(str(ev.get("text", "")))
        elif kind == "tool_call":
            call_id = str(ev.get("id") or ev.get("toolId") or "")
            b.tool(call_id, str(ev.get("toolName", "tool")), ev.get("parameters"))
        elif kind == "tool_result":
            call_id = str(ev.get("id") or ev.get("toolId") or "")
            b.result(call_id, ev.get("value", ""), bool(ev.get("isError")))
        elif kind == "completion":
            b.end("end_turn", str(ev.get("finalText") or ""))
        elif kind == "result" and not b.ended:
            b.end("error" if ev.get("is_error") else "end_turn", str(ev.get("result") or ""))
    return b.done()


PARSERS = {
    "claude-stream": parse_claude_stream,
    "gemini-stream": parse_gemini_stream,
    "gemini-otel": parse_gemini_otel,
    "codex-json": parse_codex_json,
    "grok-stream": parse_grok_stream,
    "muse-json": parse_muse_json,
    "droid-stream": parse_droid_stream,
}


def parse_stream(fmt: str, text: str) -> HarnessTrace:
    if fmt not in PARSERS:
        raise ValueError(f"Unknown headless format {fmt}. Supported: {', '.join(PARSERS)}")
    return PARSERS[fmt](text)


def detect_headless_format(text: str) -> str | None:
    """Guess a headless stream format from its first JSON line."""
    lines = _json_lines(text)
    if not lines:
        if '"gemini_cli.' in text:
            return "gemini-otel"
        return None
    first = lines[0]
    kind = first.get("type")
    if "payload_type" in first:
        return "muse-json"
    if kind == "thread.started" or str(kind).startswith(("turn.", "item.")):
        return "codex-json"
    if kind == "init":
        return "gemini-stream"
    if kind == "system":
        if any(e.get("type") in {"completion", "tool_result", "message"} for e in lines):
            return "droid-stream"
        if any(e.get("type") == "tool_call" for e in lines):
            return "grok-stream"
        return "claude-stream"
    return None


class HeadlessHarness(CommandHarness):
    """Run an agent preset in its vendor headless mode (no ACP bridge)."""

    name: ClassVar[str] = "headless"
    description: ClassVar[str] = (
        "Vendor headless mode (claude -p, codex exec --json, gemini, grok, amp, muse, droid); "
        "parses the JSON event stream and diffs the workspace"
    )

    def requires_authorization(self) -> bool:
        return True

    def _argv(self, values: dict[str, str]) -> tuple[list[str], bool]:
        preset = self.agent or str(self.options.get("agent", ""))
        argv = headless_argv(preset, values.get("permission_policy", ""), values)
        return argv, True

    def _otel_path(self, scratch: Path) -> Path | None:
        spec = HEADLESS_AGENTS.get(self.agent)
        if spec and spec.otel_flags and str(self.options.get("otel", "true")) != "false":
            return scratch / "otel.json"
        return None

    def _import(self, stdout: bytes, trace_path: Path, scratch: Path) -> HarnessTrace | None:
        spec = HEADLESS_AGENTS.get(self.agent)
        text = stdout.decode("utf-8", "replace")
        fmt = str(self.options.get("format", "")) or (
            spec.fmt if spec else detect_headless_format(text) or ""
        )
        if not text.strip():
            raise ValueError(
                f"{self.agent} printed no headless output (is it installed and logged in?)"
            )
        if not fmt:
            return None
        trace = parse_stream(fmt, text)
        otel = scratch / "otel.json"
        if otel.exists() and otel.stat().st_size:
            merge_otel(trace, parse_gemini_otel(otel.read_text(encoding="utf-8", errors="replace")))
        return trace


def merge_otel(trace: HarnessTrace, extra: HarnessTrace) -> int:
    """Add telemetry tool calls the stream did not show, before the turn end."""
    names = {c.get("name") for c in trace.tool_calls().values()}
    missing = {cid for cid, call in extra.tool_calls().items() if call.get("name") not in names}
    added = [
        e
        for e in extra.events
        if e.type in {"tool_call", "tool_call_update"} and e.data.get("toolCallId") in missing
    ]
    if not added:
        return 0
    cut = next((i for i, e in enumerate(trace.events) if e.type == "turn_end"), len(trace.events))
    trace.events[cut:cut] = added
    for n, event in enumerate(trace.events):
        event.seq = n
    return len(missing)
