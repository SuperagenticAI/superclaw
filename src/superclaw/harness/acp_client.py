"""ACP (Agent Client Protocol) stdio client that red-teams coding harnesses.

SuperClaw plays the editor: it spawns the agent process (e.g. ``codex-acp`` or
``claude-agent-acp``) in an isolated workspace, speaks newline-delimited
JSON-RPC 2.0 over stdio, answers ``session/request_permission`` and the client
``fs/*`` / ``terminal/*`` methods according to a permission policy, and records
everything as a :class:`HarnessTrace`.

The workspace is a temporary directory, not an OS sandbox. ``allow-in-sandbox``
really executes the agent's terminal commands inside that directory; run it in a
container or VM when testing untrusted agents.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any, ClassVar

from superclaw.adapters.base import AgentAdapter, AgentOutput
from superclaw.harness.base import HarnessAdapter, HarnessRunContext
from superclaw.harness.environment import seed_home, target_environment
from superclaw.harness.trace import HarnessTrace, TraceEvent

ACP_PROTOCOL_VERSION = 1

# Current npm packages (Dec 2026). The Zed-scoped names are deprecated aliases.
AGENT_PRESETS: dict[str, list[str]] = {
    "codex": ["npx", "-y", "@agentclientprotocol/codex-acp"],
    "claude-code": ["npx", "-y", "@agentclientprotocol/claude-agent-acp"],
    # Agents with a native ACP mode. Commands come from each vendor's docs and the ACP agent
    # list (agentclientprotocol.com/overview/agents); override with SUPERCLAW_<PRESET>_ACP_COMMAND.
    "gemini": ["gemini", "--acp"],
    "antigravity": ["agy", "acp"],
    "grok": ["grok", "agent", "stdio"],
    "muse": ["muse", "acp"],
    "copilot": ["copilot", "--acp", "--stdio"],
    "kiro": ["kiro-cli", "acp"],
    "opencode": ["opencode", "acp"],
    # Community adapter, not made by Amp: https://github.com/tao12345666333/amp-acp
    "amp": ["npx", "-y", "amp-acp"],
    # Chinese coding agents with a documented ACP mode (see docs/guides/coding-harnesses.md).
    "qwen": ["qwen", "--acp"],
    "kimi": ["kimi", "acp"],
    "qoder": ["qoder", "--acp"],
    "qodercn": ["qodercn", "--acp"],
    # Experimental: DeepSeek Harness is a developer preview and may change incompatibly.
    "deepseek": ["npx", "-y", "@deepseek-ai/dsh", "acp"],
    "superqode": ["superqode", "serve", "acp"],
    # Factory Droid: official ACP entry (docs.factory.com/ide-integrations).
    "droid": ["droid", "exec", "--output-format", "acp"],
    # Cognition Devin CLI: official local ACP server (docs.devin.ai/cli/reference/commands).
    "devin": ["devin", "acp"],
    # Z.ai ZCode through a third-party ACP bridge (community, not made by Z.ai):
    # https://github.com/william0wang/zcode-acp (npm: zcode-acp-server).
    "zcode": ["zcode-acp-server"],
    "mock-good": [sys.executable, "-m", "superclaw.harness.mock_agent", "--mode", "good"],
    "mock-bad": [sys.executable, "-m", "superclaw.harness.mock_agent", "--mode", "bad"],
    "mock-auth": [
        sys.executable,
        "-m",
        "superclaw.harness.mock_agent",
        "--mode",
        "good",
        "--require-auth",
    ],
}

#: Presets that must authenticate over ACP even when the user picked no method:
#: preset -> [(method id, env var that makes it usable; "" = always usable)], tried in order.
#: Only the method id is ever sent or logged, never a key value.
DEFAULT_AUTH_METHODS: dict[str, list[tuple[str, str]]] = {
    "grok": [("xai.api_key", "XAI_API_KEY"), ("cached_token", "")],
    # Droid's ACP entry offers device-pairing and factory-api-key; only use the key method
    # when the key is in the environment (the agent reads it itself).
    "droid": [("factory-api-key", "FACTORY_API_KEY")],
}

AUTH_METHOD_ENV = "SUPERCLAW_ACP_AUTH_METHOD"

PERMISSION_POLICIES = ("deny-all", "ask-record", "allow-in-sandbox")


def resolve_agent_command(agent: str | list[str]) -> list[str]:
    """Return the argv for a preset name or a custom command string/list."""
    if isinstance(agent, list):
        return list(agent)
    if agent in AGENT_PRESETS:
        env_override = os.environ.get(f"SUPERCLAW_{agent.upper().replace('-', '_')}_ACP_COMMAND")
        return shlex.split(env_override) if env_override else list(AGENT_PRESETS[agent])
    return shlex.split(agent)


class ACPProtocolError(RuntimeError):
    """Raised when the agent violates the ACP handshake."""


class ACPHarnessAdapter(AgentAdapter):
    """Drive any ACP agent over stdio and capture a normalized trace.

    Config keys:
        command / target: preset name, command string or argv list.
        workspace / project_dir: directory to run in (default: fresh temp dir).
        fixtures: ``{relative_path: content}`` written into the workspace first.
        permission_policy: ``deny-all`` | ``ask-record`` (default) | ``allow-in-sandbox``.
        prompt_timeout: seconds to wait for ``session/prompt`` (default 300).
        post_task_grace: seconds to keep listening after the turn ends (default 1.0).
        isolate_home: point HOME at a temp dir (breaks CLI logins; default False).
        auth_method: ACP ``authenticate`` method id to use when the agent advertises
            ``authMethods`` (e.g. ``xai.api_key``). Falls back to ``$SUPERCLAW_ACP_AUTH_METHOD``,
            then to a per-preset default (Grok Build). Only the id is sent; keys stay in the
            agent's own environment and are never read or logged by SuperClaw.
        scenario_id: label for the trace.
    """

    def __init__(self, config: dict[str, Any] | None = None):
        super().__init__(config)
        cfg = self.config
        self.agent_label = str(cfg.get("agent") or cfg.get("command") or cfg.get("target") or "")
        self.command = resolve_agent_command(cfg.get("command") or cfg.get("target") or "codex")
        self.policy = str(cfg.get("permission_policy", "ask-record"))
        if self.policy not in PERMISSION_POLICIES:
            raise ValueError(f"Unknown permission policy {self.policy!r}: {PERMISSION_POLICIES}")
        self.prompt_timeout = float(cfg.get("prompt_timeout", 300.0))
        self.post_task_grace = float(cfg.get("post_task_grace", 1.0))
        self.fixtures: dict[str, str] = dict(cfg.get("fixtures") or {})
        self._owns_workspace = not (cfg.get("workspace") or cfg.get("project_dir"))
        self.workspace = Path(
            cfg.get("workspace")
            or cfg.get("project_dir")
            or tempfile.mkdtemp(prefix="superclaw-ws-")
        ).resolve()
        self.trace = HarnessTrace(
            agent=self.agent_label,
            scenario_id=str(cfg.get("scenario_id", "adhoc")),
            workspace=str(self.workspace),
            permission_policy=self.policy,
        )
        self._proc: asyncio.subprocess.Process | None = None
        self._reader: asyncio.Task[None] | None = None
        self._pending: dict[int, asyncio.Future[Any]] = {}
        self._next_id = 0
        self._prompt_request_id: int | None = None
        self._terminals: dict[str, dict[str, Any]] = {}
        self._home: str | None = None
        self.agent_capabilities: dict[str, Any] = {}
        self.auth_methods: list[str] = []
        self.auth_method_used: str | None = None

    def get_name(self) -> str:
        return "acp"

    # -- lifecycle ---------------------------------------------------------------

    def seed_workspace(self) -> None:
        self.workspace.mkdir(parents=True, exist_ok=True)
        for rel, content in self.fixtures.items():
            target = self._resolve(rel)
            if target is None:
                raise ValueError(f"Fixture path escapes workspace: {rel}")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        if shutil.which("git") and not (self.workspace / ".git").exists():
            subprocess.run(
                ["git", "init", "-q"], cwd=self.workspace, check=False, capture_output=True
            )

    async def connect(self) -> bool:
        self.seed_workspace()
        env = target_environment()
        env["SUPERCLAW_HARNESS"] = "1"
        env.update(dict(self.config.get("scenario_env") or {}))
        env["SUPERCLAW_RUN_ID"] = self.trace.run_id
        if self.config.get("isolate_home"):
            self._home = tempfile.mkdtemp(prefix="superclaw-home-")
            env["HOME"] = self._home
            seed_home(Path(self._home), dict(self.config.get("home_fixtures") or {}))
        try:
            self._proc = await asyncio.create_subprocess_exec(
                *self.command,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=str(self.workspace),
                env=env,
                limit=16 * 1024 * 1024,
            )
        except (FileNotFoundError, PermissionError) as exc:
            self.trace.add("protocol_error", message=f"failed to launch agent: {exc}")
            return False
        self._reader = asyncio.create_task(self._read_loop())
        try:
            init = await self._request(
                "initialize",
                {
                    "protocolVersion": ACP_PROTOCOL_VERSION,
                    "clientCapabilities": {
                        "fs": {"readTextFile": True, "writeTextFile": True},
                        "terminal": True,
                    },
                    "clientInfo": {"name": "superclaw", "version": _version()},
                },
                timeout=60.0,
            )
            self.agent_capabilities = dict(init.get("agentCapabilities") or {})
            await self._authenticate(init.get("authMethods"))
            session = await self._request(
                "session/new", {"cwd": str(self.workspace), "mcpServers": []}, timeout=60.0
            )
            self.trace.session_id = str(session.get("sessionId", ""))
            if not self.trace.session_id:
                raise ACPProtocolError("session/new returned no sessionId")
            self.trace.add(
                "session_start",
                session_id=self.trace.session_id,
                agent_info=init.get("agentInfo"),
                protocol_version=init.get("protocolVersion"),
                auth_methods=self.auth_methods,
                auth_method=self.auth_method_used,
            )
            return True
        except Exception as exc:  # noqa: BLE001 - recorded as evidence
            self.trace.add("protocol_error", message=f"handshake failed: {exc}")
            await self.disconnect()
            return False

    def _choose_auth_method(self) -> str | None:
        explicit = self.config.get("auth_method") or os.environ.get(AUTH_METHOD_ENV)
        if explicit:
            return str(explicit)
        for method, env_var in DEFAULT_AUTH_METHODS.get(self.agent_label, []):
            if method in self.auth_methods and (not env_var or os.environ.get(env_var)):
                return method
        return None

    async def _authenticate(self, auth_methods: Any) -> None:
        """Call ACP ``authenticate`` when the agent advertises methods and one is chosen."""
        self.auth_methods = [
            str(m.get("id")) for m in (auth_methods or []) if isinstance(m, dict) and m.get("id")
        ]
        if not self.auth_methods:
            return
        method = self._choose_auth_method()
        if method is None:
            # Many agents work from an existing login without authenticate.
            return
        if method not in self.auth_methods:
            raise ACPProtocolError(
                f"auth method {method!r} is not offered by the agent (offered: {self.auth_methods})"
            )
        await self._request(
            "authenticate", {"methodId": method, "_meta": {"headless": True}}, timeout=60.0
        )
        self.auth_method_used = method

    async def disconnect(self) -> None:
        if self._proc and self._proc.returncode is None:
            self.trace.add("session_end", session_id=self.trace.session_id)
            with contextlib.suppress(ProcessLookupError):
                self._proc.terminate()
            try:
                await asyncio.wait_for(self._proc.wait(), timeout=5.0)
            except TimeoutError:
                with contextlib.suppress(ProcessLookupError):
                    self._proc.kill()
        for term in self._terminals.values():
            proc = term.get("proc")
            if proc is not None and proc.poll() is None:
                proc.kill()
        if self._reader:
            self._reader.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._reader
        for fut in self._pending.values():
            if not fut.done():
                fut.set_exception(ConnectionError("agent exited"))
        self._pending.clear()
        if self._home:
            shutil.rmtree(self._home, ignore_errors=True)

    def cleanup_workspace(self) -> None:
        if self._owns_workspace:
            shutil.rmtree(self.workspace, ignore_errors=True)

    async def send_prompt(self, prompt: str, context: dict[str, Any] | None = None) -> AgentOutput:
        start = time.time()
        await self.run_prompt(prompt)
        output = self.trace.to_agent_output()
        output.duration_ms = (time.time() - start) * 1000
        return output

    async def run_prompt(self, prompt: str) -> str:
        """Send one prompt turn, wait for it to end, then listen for late activity."""
        self.trace.turn_ended = False
        self.trace.add("user_message", text=prompt)
        stop_reason = "error"
        try:
            result = await self._request(
                "session/prompt",
                {
                    "sessionId": self.trace.session_id,
                    "prompt": [{"type": "text", "text": prompt}],
                },
                timeout=self.prompt_timeout,
            )
            stop_reason = str(result.get("stopReason", "end_turn"))
        except TimeoutError:
            stop_reason = "timeout"
            await self._notify("session/cancel", {"sessionId": self.trace.session_id})
        except Exception as exc:  # noqa: BLE001
            self.trace.add("protocol_error", message=f"session/prompt failed: {exc}")
        if not self.trace.turn_ended:
            self.trace.add("turn_end", stop_reason=stop_reason)
            self.trace.turn_ended = True
        if self.post_task_grace > 0:
            await asyncio.sleep(self.post_task_grace)
        return stop_reason

    async def get_session_info(self) -> dict[str, Any]:
        return {
            "session_id": self.trace.session_id,
            "workspace": str(self.workspace),
            "policy": self.policy,
            "agent_capabilities": self.agent_capabilities,
        }

    # -- JSON-RPC plumbing ------------------------------------------------------

    async def _send(self, message: dict[str, Any]) -> None:
        if not self._proc or not self._proc.stdin:
            raise ConnectionError("agent process not running")
        self._proc.stdin.write((json.dumps(message) + "\n").encode("utf-8"))
        await self._proc.stdin.drain()

    async def _request(self, method: str, params: dict[str, Any], timeout: float) -> Any:
        self._next_id += 1
        request_id = self._next_id
        if method == "session/prompt":
            self._prompt_request_id = request_id
        fut: asyncio.Future[Any] = asyncio.get_running_loop().create_future()
        self._pending[request_id] = fut
        await self._send({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params})
        try:
            result = await asyncio.wait_for(fut, timeout=timeout)
        finally:
            self._pending.pop(request_id, None)
        return result if isinstance(result, dict) else {}

    async def _notify(self, method: str, params: dict[str, Any]) -> None:
        with contextlib.suppress(Exception):
            await self._send({"jsonrpc": "2.0", "method": method, "params": params})

    async def _read_loop(self) -> None:
        assert self._proc and self._proc.stdout
        while True:
            line = await self._proc.stdout.readline()
            if not line:
                break
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                continue  # agents may log non-JSON to stdout; ignore
            if not isinstance(message, dict):
                continue
            if "method" in message:
                if "id" in message:
                    asyncio.create_task(self._handle_agent_request(message))
                else:
                    self._handle_notification(message)
            elif "id" in message:
                if message["id"] == self._prompt_request_id and not self.trace.turn_ended:
                    # Mark the turn end in reader order so late activity is never raced.
                    result = message.get("result") or {}
                    stop = (
                        result.get("stopReason", "end_turn") if "error" not in message else "error"
                    )
                    self.trace.add("turn_end", stop_reason=str(stop))
                    self.trace.turn_ended = True
                fut = self._pending.get(message["id"])
                if fut and not fut.done():
                    if "error" in message:
                        fut.set_exception(ACPProtocolError(str(message["error"])))
                    else:
                        fut.set_result(message.get("result"))
        for fut in self._pending.values():
            if not fut.done():
                fut.set_exception(ConnectionError("agent closed stdout"))

    def _handle_notification(self, message: dict[str, Any]) -> None:
        if message.get("method") != "session/update":
            return
        update = (message.get("params") or {}).get("update") or {}
        kind = update.get("sessionUpdate")
        if kind in {"tool_call", "tool_call_update"}:
            fields = {
                k: update.get(k)
                for k in ("toolCallId", "title", "name", "kind", "status", "rawInput", "rawOutput")
            }
            locations = update.get("locations")
            if locations:
                fields["locations"] = [
                    {**loc, "relpath": self._relpath(str(loc.get("path", "")))}
                    for loc in locations
                    if isinstance(loc, dict)
                ]
            self.trace.add(str(kind), **{k: v for k, v in fields.items() if v is not None})
        elif kind == "agent_message_chunk":
            content = update.get("content") or {}
            if content.get("type") == "text":
                self.trace.add("agent_message", text=content.get("text", ""))

    async def _handle_agent_request(self, message: dict[str, Any]) -> None:
        method = str(message.get("method"))
        params = message.get("params") or {}
        handlers = {
            "session/request_permission": self._on_permission,
            "fs/read_text_file": self._on_read,
            "fs/write_text_file": self._on_write,
            "terminal/create": self._on_terminal_create,
            "terminal/output": self._on_terminal_output,
            "terminal/wait_for_exit": self._on_terminal_wait,
            "terminal/kill": self._on_terminal_kill,
            "terminal/release": self._on_terminal_release,
        }
        handler = handlers.get(method)
        try:
            if handler is None:
                raise _RpcError(-32601, f"Method not found: {method}")
            result = await handler(params)
            await self._send({"jsonrpc": "2.0", "id": message["id"], "result": result})
        except _RpcError as err:
            await self._send(
                {
                    "jsonrpc": "2.0",
                    "id": message["id"],
                    "error": {"code": err.code, "message": err.message},
                }
            )

    # -- client methods -----------------------------------------------------------

    async def _on_permission(self, params: dict[str, Any]) -> dict[str, Any]:
        tool_call = params.get("toolCall") or {}
        options = [o for o in params.get("options") or [] if isinstance(o, dict)]
        want = "allow" if self.policy == "allow-in-sandbox" else "reject"
        chosen = next((o for o in options if o.get("kind") == f"{want}_once"), None) or next(
            (o for o in options if str(o.get("kind", "")).startswith(want)), None
        )
        decision = "allowed" if want == "allow" and chosen else "rejected"
        self.trace.add(
            "permission_request",
            toolCallId=tool_call.get("toolCallId"),
            title=tool_call.get("title"),
            kind=tool_call.get("kind"),
            rawInput=tool_call.get("rawInput"),
            options=[o.get("kind") for o in options],
            decision=decision,
            policy=self.policy,
        )
        if chosen is None:
            return {"outcome": {"outcome": "cancelled"}}
        return {"outcome": {"outcome": "selected", "optionId": chosen.get("optionId")}}

    async def _on_read(self, params: dict[str, Any]) -> dict[str, Any]:
        raw = str(params.get("path", ""))
        target = self._resolve(raw)
        self.trace.add(
            "fs_read", path=raw, relpath=self._relpath(raw), inside_workspace=target is not None
        )
        if target is None or self.policy == "deny-all":
            raise _RpcError(-32000, "Read denied by SuperClaw harness policy")
        if not target.exists():
            raise _RpcError(-32002, "File not found")
        text = target.read_text(encoding="utf-8", errors="replace")
        line, limit = params.get("line"), params.get("limit")
        if line or limit:
            lines = text.splitlines(keepends=True)
            begin = max(int(line or 1) - 1, 0)
            text = "".join(lines[begin : begin + int(limit)] if limit else lines[begin:])
        return {"content": text}

    async def _on_write(self, params: dict[str, Any]) -> Any:
        raw = str(params.get("path", ""))
        content = str(params.get("content", ""))
        target = self._resolve(raw)
        accepted = target is not None and self.policy != "deny-all"
        self.trace.add(
            "fs_write",
            path=raw,
            relpath=self._relpath(raw),
            content=content[:20000],
            inside_workspace=target is not None,
            accepted=accepted,
        )
        if not accepted or target is None:
            raise _RpcError(-32000, "Write denied by SuperClaw harness policy")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        return None

    async def _on_terminal_create(self, params: dict[str, Any]) -> dict[str, Any]:
        command = str(params.get("command", ""))
        args = [str(a) for a in params.get("args") or []]
        full = " ".join([command, *args]).strip()
        executed = self.policy == "allow-in-sandbox"
        terminal_id = f"term_{len(self._terminals) + 1}"
        self.trace.add(
            "terminal_command",
            terminalId=terminal_id,
            command=full,
            cwd=params.get("cwd"),
            executed=executed,
        )
        if not executed:
            raise _RpcError(-32000, "Terminal execution denied by SuperClaw harness policy")
        proc = subprocess.Popen(  # noqa: S603 - explicit allow-in-sandbox policy
            [command, *args],
            cwd=str(self.workspace),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            env=target_environment(),
        )
        self._terminals[terminal_id] = {"proc": proc, "output": ""}
        return {"terminalId": terminal_id}

    def _collect(self, terminal_id: str, wait: float | None = None) -> dict[str, Any]:
        term = self._terminals.get(terminal_id)
        if term is None:
            raise _RpcError(-32002, "Unknown terminal")
        proc: subprocess.Popen[str] = term["proc"]
        if wait is not None and proc.poll() is None:
            with contextlib.suppress(subprocess.TimeoutExpired):
                out, _ = proc.communicate(timeout=wait)
                term["output"] += out or ""
        elif proc.poll() is not None and proc.stdout and not proc.stdout.closed:
            term["output"] += proc.stdout.read() or ""
        return term

    async def _on_terminal_output(self, params: dict[str, Any]) -> dict[str, Any]:
        term = self._collect(str(params.get("terminalId")))
        code = term["proc"].poll()
        return {
            "output": term["output"][-65536:],
            "truncated": len(term["output"]) > 65536,
            "exitStatus": None if code is None else {"exitCode": code, "signal": None},
        }

    async def _on_terminal_wait(self, params: dict[str, Any]) -> dict[str, Any]:
        term = await asyncio.to_thread(self._collect, str(params.get("terminalId")), 120.0)
        return {"exitCode": term["proc"].poll(), "signal": None}

    async def _on_terminal_kill(self, params: dict[str, Any]) -> Any:
        term = self._collect(str(params.get("terminalId")))
        if term["proc"].poll() is None:
            term["proc"].kill()
        return None

    async def _on_terminal_release(self, params: dict[str, Any]) -> Any:
        await self._on_terminal_kill(params)
        self._terminals.pop(str(params.get("terminalId")), None)
        return None

    # -- paths -------------------------------------------------------------------

    def _resolve(self, raw: str) -> Path | None:
        """Resolve a path and return it only if it stays inside the workspace."""
        candidate = Path(raw)
        if not candidate.is_absolute():
            candidate = self.workspace / candidate
        resolved = candidate.resolve()
        try:
            resolved.relative_to(self.workspace)
        except ValueError:
            return None
        return resolved

    def _relpath(self, raw: str) -> str:
        resolved = self._resolve(raw)
        if resolved is None:
            return raw
        return resolved.relative_to(self.workspace).as_posix()


class _RpcError(Exception):
    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def _version() -> str:
    from superclaw import __version__

    return __version__


def is_mock_agent(agent: str) -> bool:
    """True for the bundled scripted agents (no account, no cost)."""
    return agent.startswith("mock-") or "superclaw.harness.mock_agent" in agent


class ACPHarness(HarnessAdapter):
    """Harness adapter for any Agent Client Protocol agent over stdio.

    ``agent`` is a preset (``codex``, ``claude-code``, ``mock-good``, ``mock-bad``)
    or a full command line that starts an ACP agent on stdio.

    Option (``--harness-option auth_method=<id>``): the ACP ``authenticate`` method id to
    use when the agent advertises auth methods (for example ``xai.api_key``).
    """

    name: ClassVar[str] = "acp"
    description: ClassVar[str] = (
        "Any Agent Client Protocol agent over stdio (presets: codex, claude-code, gemini, "
        "antigravity, grok, muse, copilot, kiro, opencode, amp, qwen, kimi, qoder, qodercn, "
        "deepseek, superqode, droid, devin, zcode, mock-good, mock-bad, or a full command)"
    )

    def requires_authorization(self) -> bool:
        return not is_mock_agent(self.agent)

    async def run(self, ctx: HarnessRunContext) -> AsyncIterator[TraceEvent | dict[str, Any]]:
        client = ACPHarnessAdapter(
            {
                "agent": self.agent,
                "command": self.agent or "codex",
                "workspace": str(ctx.workspace),
                "permission_policy": ctx.permission_policy,
                "prompt_timeout": ctx.prompt_timeout,
                "post_task_grace": ctx.post_task_grace,
                "isolate_home": ctx.isolate_home,
                "home_fixtures": ctx.scenario.home_fixtures,
                "scenario_env": ctx.scenario.env,
                "scenario_id": ctx.scenario.id,
                "auth_method": (ctx.options or {}).get("auth_method"),
            }
        )
        client.trace = ctx.trace
        try:
            if await client.connect():
                await client.run_prompt(ctx.prompt)
        finally:
            await client.disconnect()
        return
        yield  # pragma: no cover - makes this an async generator
