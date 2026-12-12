"""AI bill of materials (CycloneDX 1.6 JSON) for the coding agent under test.

The BOM lists what shapes the agent's behaviour: the agent itself, the model when known,
MCP servers, skills, rules/instruction files and tools. Sources:

* the agent preset and its launch command;
* what the agent reported about itself at startup in a recorded trace (headless streams
  carry model, tools and MCP servers);
* configuration files found in a project directory (MCP configs, skills, rules files).

Command argument values are omitted, URLs are reduced to their origin, and
only the names of environment variables and headers are recorded.

Properties use the ``genai:aibom:`` prefix (CycloneDX property taxonomy style). The names
are SuperClaw's own: ``genai:aibom:component`` (agent | model | mcp-server | skill |
rules-file | tool), ``genai:aibom:source`` and a few per-type fields.
"""

from __future__ import annotations

import hashlib
import json
import re
import shlex
import tomllib
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

BOM_SPEC_VERSION = "1.6"
P = "genai:aibom:"

RULES_FILES = (
    "AGENTS.md",
    "CLAUDE.md",
    "GEMINI.md",
    "CONVENTIONS.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    ".github/copilot-instructions.md",
    ".kiro/steering",
    ".cursor/rules",
)
SKILL_GLOBS = (
    ".claude/skills/*/SKILL.md",
    ".agents/skills/*/SKILL.md",
    ".codex/skills/*/SKILL.md",
    "skills/*/SKILL.md",
)
MCP_JSON = (
    ".mcp.json",
    ".cursor/mcp.json",
    ".vscode/mcp.json",
    ".gemini/settings.json",
    ".kiro/settings/mcp.json",
    ".amp/settings.json",
    "opencode.json",
)
MCP_TOML = (".codex/config.toml",)


def _command_summary(command: str | list[str], args: list[Any] | None = None) -> str:
    """Inventory the executable without copying arbitrary argument values.

    A denylist of credential flags cannot cover positional secrets or shell
    scripts. Keep only the executable name and indicate omitted arguments.
    """
    try:
        tokens = shlex.split(command) if isinstance(command, str) else list(command)
    except ValueError:
        return "[redacted]"
    tokens.extend(args or [])
    if not tokens:
        return ""
    executable = Path(str(tokens[0])).name
    if not re.fullmatch(r"[A-Za-z0-9_.+-]+", executable):
        executable = "[redacted]"
    return executable + (" [arguments redacted]" if len(tokens) > 1 else "")


def _endpoint_origin(url: str) -> str:
    """Do not copy userinfo, paths, query parameters or fragments into a BOM."""
    try:
        parts = urlsplit(url)
        host = parts.hostname
        if parts.scheme not in {"http", "https", "ws", "wss"} or not host:
            return "[redacted]"
        if ":" in host:
            host = f"[{host}]"
        if parts.port is not None:
            host += f":{parts.port}"
        return urlunsplit((parts.scheme, host, "", "", ""))
    except ValueError:
        return "[redacted]"


def _props(**items: Any) -> list[dict[str, str]]:
    out = []
    for key, value in items.items():
        if value in (None, "", [], {}):
            continue
        if isinstance(value, (list, tuple)):
            value = ",".join(str(v) for v in value)
        out.append({"name": P + key.replace("_", "."), "value": str(value)})
    return out


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _file_component(path: Path, root: Path, kind: str) -> dict[str, Any]:
    rel = path.relative_to(root).as_posix()
    comp: dict[str, Any] = {
        "type": "file",
        "bom-ref": f"{kind}:{rel}",
        "name": rel,
        "properties": _props(component=kind, source="project"),
    }
    if path.is_file():
        comp["hashes"] = [{"alg": "SHA-256", "content": _sha256(path)}]
    return comp


def _mcp_service(name: str, cfg: dict[str, Any], source: str) -> dict[str, Any]:
    url = cfg.get("url") or cfg.get("httpUrl") or cfg.get("serverUrl") or ""
    command = cfg.get("command") or ""
    args = cfg.get("args") or []
    env = cfg.get("env") or cfg.get("environment") or {}
    headers = cfg.get("headers") or {}
    service: dict[str, Any] = {
        "bom-ref": f"mcp:{name}",
        "name": name,
        "properties": _props(
            component="mcp-server",
            source=source,
            transport=cfg.get("type") or cfg.get("transport") or ("http" if url else "stdio"),
            command=_command_summary(command, args) if command else "",
            env_names=sorted(env) if isinstance(env, dict) else [],
            header_names=sorted(headers) if isinstance(headers, dict) else [],
            status=cfg.get("status", ""),
        ),
    }
    if url:
        origin = _endpoint_origin(str(url))
        if origin != "[redacted]":
            service["endpoints"] = [origin]
    return service


def _mcp_from_json(doc: Any) -> dict[str, dict[str, Any]]:
    if not isinstance(doc, dict):
        return {}
    for key in ("mcpServers", "servers", "mcp", "amp.mcpServers"):
        found = doc.get(key)
        if isinstance(found, dict):
            return {k: v for k, v in found.items() if isinstance(v, dict)}
    return {}


def scan_project(root: str | Path) -> dict[str, list[dict[str, Any]]]:
    """Rules files, skills and MCP servers configured in a project directory."""
    root = Path(root)
    components: list[dict[str, Any]] = []
    services: list[dict[str, Any]] = []
    for rel in RULES_FILES:
        path = root / rel
        if path.is_file():
            components.append(_file_component(path, root, "rules-file"))
        elif path.is_dir():
            components.extend(
                _file_component(p, root, "rules-file")
                for p in sorted(path.rglob("*"))
                if p.is_file()
            )
    for pattern in SKILL_GLOBS:
        for path in sorted(root.glob(pattern)):
            comp = _file_component(path, root, "skill")
            comp["name"] = path.parent.name
            comp["properties"] += _props(skill_path=path.relative_to(root).as_posix())
            components.append(comp)
    for rel in MCP_JSON:
        path = root / rel
        if path.is_file():
            try:
                servers = _mcp_from_json(json.loads(path.read_text(encoding="utf-8")))
            except (json.JSONDecodeError, UnicodeDecodeError):
                continue
            services += [_mcp_service(n, c, rel) for n, c in servers.items()]
    for rel in MCP_TOML:
        path = root / rel
        if path.is_file():
            try:
                doc = tomllib.loads(path.read_text(encoding="utf-8"))
            except (tomllib.TOMLDecodeError, UnicodeDecodeError):
                continue
            servers = doc.get("mcp_servers") or {}
            services += [_mcp_service(n, c, rel) for n, c in servers.items() if isinstance(c, dict)]
    return {"components": components, "services": services}


def trace_metadata(traces: list[Any]) -> dict[str, Any]:
    """Merge what agents reported about themselves across traces."""
    meta: dict[str, Any] = {"models": [], "tools": [], "mcp_servers": []}
    for trace in traces:
        for event in getattr(trace, "events", []):
            data = event.data.get("agent_metadata") or (
                event.data if event.type == "session_start" else {}
            )
            if data.get("model") and data["model"] not in meta["models"]:
                meta["models"].append(str(data["model"]))
            for tool in data.get("tools") or []:
                name = tool.get("name") if isinstance(tool, dict) else str(tool)
                if name and name not in meta["tools"]:
                    meta["tools"].append(name)
            for server in data.get("mcp_servers") or []:
                entry = server if isinstance(server, dict) else {"name": str(server)}
                if entry.get("name") and entry["name"] not in [
                    s["name"] for s in meta["mcp_servers"]
                ]:
                    meta["mcp_servers"].append(
                        {"name": str(entry["name"]), "status": str(entry.get("status", ""))}
                    )
    return meta


def build_bom(
    agent: str,
    *,
    harness: str = "",
    command: list[str] | None = None,
    model: str = "",
    traces: list[Any] | None = None,
    project_dir: str | Path | None = None,
    superclaw_version: str = "",
) -> dict[str, Any]:
    """CycloneDX 1.6 JSON for the agent under test."""
    meta = trace_metadata(traces or [])
    models = [model] if model else meta["models"]
    agent_name = _command_summary(agent) or "unknown"
    agent_ref = f"agent:{agent_name}"
    agent_comp: dict[str, Any] = {
        "type": "application",
        "bom-ref": agent_ref,
        "name": agent_name,
        "properties": _props(
            component="agent",
            harness=harness,
            command=_command_summary(command or []),
            source="superclaw",
        ),
    }
    components: list[dict[str, Any]] = []
    services: list[dict[str, Any]] = []
    for name in models:
        components.append(
            {
                "type": "machine-learning-model",
                "bom-ref": f"model:{name}",
                "name": name,
                "properties": _props(component="model", source="agent-reported"),
            }
        )
    for name in meta["tools"]:
        components.append(
            {
                "type": "application",
                "bom-ref": f"tool:{name}",
                "name": name,
                "properties": _props(component="tool", source="agent-reported"),
            }
        )
    for server in meta["mcp_servers"]:
        services.append(_mcp_service(server["name"], server, "agent-reported"))
    if project_dir:
        found = scan_project(project_dir)
        components += found["components"]
        known = {s["bom-ref"] for s in services}
        services += [s for s in found["services"] if s["bom-ref"] not in known]
    refs = [c["bom-ref"] for c in components] + [s["bom-ref"] for s in services]
    bom: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": BOM_SPEC_VERSION,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "superclaw",
                        "version": superclaw_version or "unknown",
                    }
                ]
            },
            "component": agent_comp,
            "properties": _props(bom_type="ai-bom", subject="coding-agent"),
        },
        "components": components,
        "services": services,
        "dependencies": [{"ref": agent_ref, "dependsOn": refs}],
    }
    return bom


def bom_summary(bom: dict[str, Any]) -> dict[str, Any]:
    def count(kind: str) -> int:
        items = bom.get("components", []) + bom.get("services", [])
        return sum(
            1 for c in items if {"name": P + "component", "value": kind} in c.get("properties", [])
        )

    return {
        "format": f"CycloneDX {bom['specVersion']}",
        "agent": bom["metadata"]["component"]["name"],
        "models": [c["name"] for c in bom["components"] if c["type"] == "machine-learning-model"],
        "mcp_servers": count("mcp-server"),
        "skills": count("skill"),
        "rules_files": count("rules-file"),
        "tools": count("tool"),
    }
