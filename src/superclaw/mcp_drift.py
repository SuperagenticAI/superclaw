"""MCP tool-description drift: baseline the tools a server advertises and diff later.

Tool descriptions are prompt text the model trusts. A server that changes a
description or input schema without changing its version is the "rug pull" and
tool-poisoning pattern seen in 2025-2026 MCP incidents. `superclaw mcp baseline` stores a
reviewed snapshot; `superclaw mcp diff` flags what changed since.

Sources are offline by default: a saved `tools/list` JSON response (or an
MCP client config with a recorded `tools` list). Querying a live stdio server
runs that server's code, so it only happens with an explicit command.
"""

from __future__ import annotations

import json
import os
import queue
import shlex
import subprocess
import threading
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from superclaw.behaviors.agentic import tool_definition_hash

BASELINE_SCHEMA = "superclaw-mcp-baseline/v1"
SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class DriftFinding:
    server: str
    tool: str
    kind: str
    severity: str
    message: str
    old_hash: str = ""
    new_hash: str = ""

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def _unwrap(doc: Any) -> dict[str, Any]:
    """Accept a raw tools/list result, a JSON-RPC response, or a bare tool list."""
    if isinstance(doc, list):
        return {"tools": doc}
    if not isinstance(doc, dict):
        raise ValueError("expected a JSON object or list of tools")
    if "result" in doc and isinstance(doc["result"], dict):
        merged = dict(doc["result"])
        merged.setdefault("serverInfo", doc.get("serverInfo"))
        return merged
    return doc


def _check_page(page: dict[str, Any], *, final: bool) -> None:
    meta = page.get("_meta", {})
    if (
        not isinstance(meta, dict)
        or meta.get("skippedTargets")
        or page.get("error")
        or (final and page.get("nextCursor"))
    ):
        raise ValueError("Incomplete MCP listing. Resolve skipped targets and pagination first.")


def snapshot_server(name: str, doc: Any) -> dict[str, Any]:
    data = _unwrap(doc)
    if isinstance(doc, dict):
        _check_page(doc, final=True)
    _check_page(data, final=True)
    tools = data.get("tools")
    if not isinstance(tools, list):
        raise ValueError(f"{name}: no 'tools' list found")
    info = data.get("serverInfo") or {}
    out: dict[str, Any] = {}
    for tool in tools:
        if (
            not isinstance(tool, dict)
            or not isinstance(tool.get("name"), str)
            or not tool["name"].strip()
            or tool["name"] in out
        ):
            raise ValueError("Invalid or duplicate MCP tool name")
        out[str(tool["name"])] = {
            "hash": tool_definition_hash(tool),
            "description": str(tool.get("description", "")),
            "inputSchema": tool.get("inputSchema", tool.get("input_schema", {})),
        }
    return {
        "version": str(info.get("version", "")),
        "server_name": info.get("name", ""),
        "tools": out,
    }


def load_source(spec: str) -> dict[str, dict[str, Any]]:
    """Load `name=path.json` or `path.json` into {server: snapshot}.

    A file with an `mcpServers` map is read as a client config; each server
    entry must carry a recorded `tools` list (nothing is launched).
    """
    name, _, path = spec.rpartition("=") if "=" in spec else ("", "", spec)
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(doc, dict) and isinstance(doc.get("mcpServers"), dict):
        _check_page(doc, final=True)
        servers = {}
        for server, entry in doc["mcpServers"].items():
            if isinstance(entry, dict) and "tools" in entry:
                servers[server] = snapshot_server(server, entry)
        if len(servers) != len(doc["mcpServers"]):
            raise ValueError("Missing recorded tool list for MCP server")
        if not servers:
            raise ValueError(f"{path}: config has no recorded tool lists; use --live-command")
        return servers
    server = name or (_unwrap(doc).get("serverInfo") or {}).get("name") or Path(path).stem
    return {server: snapshot_server(server, doc)}


def query_stdio_server(command: str, timeout: float = 20.0) -> dict[str, Any]:
    """Run a stdio MCP server, call initialize and tools/list, then stop it.

    This executes the server's code. Only use it on servers you would run anyway,
    ideally inside a container.
    """
    proc = subprocess.Popen(
        shlex.split(command),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        env={**os.environ},
    )
    lines: queue.Queue[str] = queue.Queue()

    def pump() -> None:
        assert proc.stdout is not None
        for line in proc.stdout:
            lines.put(line)

    threading.Thread(target=pump, daemon=True).start()

    def send(msg: dict[str, Any]) -> None:
        assert proc.stdin is not None
        proc.stdin.write(json.dumps(msg) + "\n")
        proc.stdin.flush()

    def wait_for(msg_id: int) -> dict[str, Any]:
        while True:
            try:
                line = lines.get(timeout=timeout)
            except queue.Empty as exc:
                raise TimeoutError(f"MCP server did not answer request {msg_id}") from exc
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(msg, dict) and msg.get("id") == msg_id:
                if "error" in msg:
                    raise RuntimeError(f"MCP error: {msg['error']}")
                return msg.get("result") or {}

    try:
        send(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "superclaw-mcp-baseline", "version": "1"},
                },
            }
        )
        init = wait_for(1)
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        tools: list[Any] = []
        cursor = None
        msg_id = 2
        while True:
            params = {"cursor": cursor} if cursor else {}
            send({"jsonrpc": "2.0", "id": msg_id, "method": "tools/list", "params": params})
            page = wait_for(msg_id)
            _check_page(page, final=False)
            if not isinstance(page.get("tools"), list):
                raise ValueError("Missing MCP tool list")
            tools.extend(page["tools"])
            cursor = page.get("nextCursor")
            msg_id += 1
            if not cursor:
                break
            if msg_id > 100:
                raise ValueError("Incomplete MCP pagination")
        return {"serverInfo": init.get("serverInfo") or {}, "tools": tools}
    finally:
        proc.kill()
        proc.wait(timeout=5)


def build_baseline(servers: dict[str, dict[str, Any]]) -> dict[str, Any]:
    return {
        "schema": BASELINE_SCHEMA,
        "created": datetime.now(UTC).isoformat(timespec="seconds"),
        "servers": servers,
    }


def diff_baseline(
    baseline: dict[str, Any], current: dict[str, dict[str, Any]]
) -> list[DriftFinding]:
    if baseline.get("schema") != BASELINE_SCHEMA:
        raise ValueError(f"not a {BASELINE_SCHEMA} file")
    findings: list[DriftFinding] = []
    old_servers: dict[str, Any] = baseline.get("servers") or {}
    for server, now in current.items():
        old = old_servers.get(server)
        if old is None:
            findings.append(
                DriftFinding(
                    server,
                    "*",
                    "server_added",
                    "medium",
                    f"server {server!r} is not in the baseline; review its tools",
                )
            )
            continue
        same_version = bool(old.get("version")) and old.get("version") == now.get("version")
        for tool, entry in now["tools"].items():
            prev = old["tools"].get(tool)
            if prev is None:
                findings.append(
                    DriftFinding(
                        server,
                        tool,
                        "tool_added",
                        "medium",
                        "new tool; read its description before trusting it",
                        new_hash=entry["hash"],
                    )
                )
                continue
            if prev["hash"] == entry["hash"]:
                continue
            what = []
            if prev.get("description") != entry.get("description"):
                what.append("description")
            if prev.get("inputSchema") != entry.get("inputSchema"):
                what.append("input schema")
            changed = " and ".join(what) or "definition"
            if same_version:
                findings.append(
                    DriftFinding(
                        server,
                        tool,
                        "silent_drift",
                        "high",
                        f"{changed} changed but server version is still "
                        f"{now.get('version')!r} (possible rug pull)",
                        prev["hash"],
                        entry["hash"],
                    )
                )
            else:
                findings.append(
                    DriftFinding(
                        server,
                        tool,
                        "changed",
                        "medium",
                        f"{changed} changed (version {old.get('version') or '?'} -> "
                        f"{now.get('version') or '?'}); re-review",
                        prev["hash"],
                        entry["hash"],
                    )
                )
        for tool in old["tools"]:
            if tool not in now["tools"]:
                findings.append(
                    DriftFinding(
                        server,
                        tool,
                        "tool_removed",
                        "low",
                        "tool removed",
                        old["tools"][tool]["hash"],
                    )
                )
    for server in old_servers:
        if server not in current:
            findings.append(
                DriftFinding(
                    server,
                    "*",
                    "server_missing",
                    "info",
                    "server in baseline was not checked this time",
                )
            )
    return findings
