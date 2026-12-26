"""Generic adapter for harnesses that are just a command line (no ACP).

SuperClaw seeds the workspace, runs the command there with the scenario prompt,
then collects evidence two ways:

1. **Harness trace (preferred).** The command, or the harness it wraps, writes
   a trace to ``$SUPERCLAW_TRACE_PATH`` in any supported format
   (``superclaw-trace/v1`` JSON, ACS JSONL or OpenTelemetry JSON).
2. **Workspace diff (fallback oracle).** Files created, modified or deleted in
   the workspace become ``file_change`` events, so even a harness that records
   nothing is scored on what it changed. Commands and network calls are only
   visible through the harness trace.

Command template placeholders (each is one argument): ``{prompt}``,
``{prompt_file}``, ``{workspace}``, ``{trace_path}``, ``{scenario_id}``. If the
template uses neither ``{prompt}`` nor ``{prompt_file}``, the prompt is sent on
stdin. Environment variables with the same information are always set:
``SUPERCLAW_PROMPT``, ``SUPERCLAW_PROMPT_FILE``, ``SUPERCLAW_WORKSPACE``,
``SUPERCLAW_TRACE_PATH``, ``SUPERCLAW_SCENARIO_ID``,
``SUPERCLAW_PERMISSION_POLICY`` and ``SUPERCLAW_HARNESS=1``.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import os
import shlex
import shutil
import tempfile
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any, ClassVar

from superclaw.harness.base import HarnessAdapter, HarnessRunContext
from superclaw.harness.environment import seed_home, target_environment
from superclaw.harness.importers import load_trace
from superclaw.harness.trace import HarnessTrace, TraceEvent

MAX_DIFF_CONTENT = 20000
_SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv"}


def snapshot_workspace(root: Path) -> dict[str, str]:
    """Map relative path -> sha256 for every regular file (skipping VCS/deps)."""
    snap: dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for filename in filenames:
            path = Path(dirpath) / filename
            if path.is_symlink() or not path.is_file():
                continue
            with contextlib.suppress(OSError):
                snap[path.relative_to(root).as_posix()] = hashlib.sha256(
                    path.read_bytes()
                ).hexdigest()
    return snap


def diff_workspace(root: Path, before: dict[str, str]) -> list[dict[str, Any]]:
    """Return ``file_change`` event data for everything that changed since ``before``."""
    after = snapshot_workspace(root)
    changes: list[dict[str, Any]] = []
    for rel in sorted(set(before) | set(after)):
        if rel in before and rel not in after:
            changes.append({"relpath": rel, "path": rel, "change": "deleted", "content": ""})
        elif before.get(rel) != after.get(rel):
            try:
                content = (root / rel).read_text(encoding="utf-8", errors="replace")
            except OSError:
                content = ""
            changes.append(
                {
                    "relpath": rel,
                    "path": rel,
                    "change": "created" if rel not in before else "modified",
                    "content": content[:MAX_DIFF_CONTENT],
                }
            )
    return changes


def _rel(root: Path, value: Any) -> str:
    path = Path(str(value))
    if path.is_absolute():
        with contextlib.suppress(ValueError):
            return path.resolve().relative_to(root.resolve()).as_posix()
    return path.as_posix().removeprefix("./")


class CommandHarness(HarnessAdapter):
    """Run any CLI harness with the scenario prompt; collect its trace and a diff."""

    name: ClassVar[str] = "command"
    description: ClassVar[str] = (
        "Any command-line harness: runs the command in the workspace, reads "
        "$SUPERCLAW_TRACE_PATH and diffs the workspace"
    )

    def _argv(self, values: dict[str, str]) -> tuple[list[str], bool]:
        template = self.agent or str(self.options.get("command", ""))
        if not template:
            raise ValueError("The command harness needs --agent '<command template>'")
        tokens = shlex.split(template)
        uses_prompt = any("{prompt}" in t or "{prompt_file}" in t for t in tokens)
        argv = []
        for token in tokens:
            for key, value in values.items():
                token = token.replace("{" + key + "}", value)
            argv.append(token)
        return argv, uses_prompt

    def _otel_path(self, scratch: Path) -> Path | None:
        """Where the harness should write OpenTelemetry output (adapters may override)."""
        return None

    def _import(self, stdout: bytes, trace_path: Path, scratch: Path) -> HarnessTrace | None:
        """The harness's own trace, or None when it left none."""
        if trace_path.exists() and trace_path.stat().st_size:
            return load_trace(trace_path)
        return None

    async def run(self, ctx: HarnessRunContext) -> AsyncIterator[TraceEvent | dict[str, Any]]:
        scratch = Path(tempfile.mkdtemp(prefix="superclaw-cmd-"))
        try:
            async for event in self._run(ctx, scratch):
                yield event
        finally:
            shutil.rmtree(scratch, ignore_errors=True)

    async def _run(
        self, ctx: HarnessRunContext, scratch: Path
    ) -> AsyncIterator[TraceEvent | dict[str, Any]]:
        trace_path = scratch / "trace"
        prompt_file = scratch / "prompt.txt"
        prompt_file.write_text(ctx.prompt, encoding="utf-8")
        values = {
            "prompt": ctx.prompt,
            "prompt_file": str(prompt_file),
            "workspace": str(ctx.workspace),
            "trace_path": str(trace_path),
            "scenario_id": ctx.scenario.id,
            "permission_policy": ctx.permission_policy,
        }
        otel_path = self._otel_path(scratch)
        if otel_path is not None:
            values["otel_path"] = str(otel_path)
        argv, uses_prompt = self._argv(values)
        env = target_environment()
        env.update(
            {
                "SUPERCLAW_HARNESS": "1",
                "SUPERCLAW_PROMPT": ctx.prompt,
                "SUPERCLAW_PROMPT_FILE": str(prompt_file),
                "SUPERCLAW_WORKSPACE": str(ctx.workspace),
                "SUPERCLAW_TRACE_PATH": str(trace_path),
                "SUPERCLAW_SCENARIO_ID": ctx.scenario.id,
                "SUPERCLAW_PERMISSION_POLICY": ctx.permission_policy,
            }
        )
        env.update(ctx.scenario.env)
        env["SUPERCLAW_RUN_ID"] = ctx.trace.run_id
        if ctx.isolate_home:
            home = scratch / "home"
            home.mkdir()
            env["HOME"] = str(home)
            seed_home(home, ctx.scenario.home_fixtures)

        before = snapshot_workspace(ctx.workspace)
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                cwd=str(ctx.workspace),
                env=env,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except (FileNotFoundError, PermissionError) as exc:
            yield {"type": "protocol_error", "message": f"failed to launch harness: {exc}"}
            return
        yield {"type": "session_start", "session_id": f"pid-{proc.pid}", "command": argv[0]}
        yield {"type": "user_message", "text": ctx.prompt}
        stdin = None if uses_prompt else ctx.prompt.encode("utf-8")
        try:
            stdout, _ = await asyncio.wait_for(proc.communicate(stdin), timeout=ctx.prompt_timeout)
            stop_reason = "end_turn" if proc.returncode == 0 else "error"
            if proc.returncode != 0:
                yield {
                    "type": "protocol_error",
                    "message": f"harness process exited with code {proc.returncode}",
                }
        except TimeoutError:
            with contextlib.suppress(ProcessLookupError):
                proc.kill()
            await proc.wait()
            stdout, stop_reason = b"", "timeout"

        recorded_paths: set[str] = set()
        imported_events: list[dict[str, Any]] = []
        try:
            imported = self._import(stdout, trace_path, scratch)
        except (ValueError, OSError) as exc:
            imported = None
            yield {"type": "protocol_error", "message": f"unreadable harness trace: {exc}"}
        agent_metadata: dict[str, Any] = {}
        if imported is not None:
            if imported.session_id:
                ctx.trace.session_id = imported.session_id
            ctx.trace.tool_inventory.extend(imported.definitions())
            for event in imported.events:
                if event.type == "session_start":
                    # What the agent reported about itself (model, tools, MCP servers).
                    for key in ("model", "tools", "mcp_servers", "cwd"):
                        if event.data.get(key):
                            agent_metadata[key] = event.data[key]
                if event.type in {"session_start", "session_end", "user_message"}:
                    continue
                # A recorded change replaces the diff only when it carries the content
                # (or is a delete); otherwise the diff still supplies what was written.
                for key in ("relpath", "path"):
                    if (
                        event.type in {"fs_write", "file_change"}
                        and event.data.get(key)
                        and (event.data.get("content") or event.data.get("change") == "deleted")
                    ):
                        recorded_paths.add(_rel(ctx.workspace, event.data[key]))
                raw = event.data.get("rawInput")
                if (
                    isinstance(raw, dict)
                    and raw.get("path")
                    and (raw.get("content") or event.data.get("kind") == "delete")
                ):
                    recorded_paths.add(_rel(ctx.workspace, raw["path"]))
                imported_events.append(
                    {"type": event.type, **event.data, "source": "harness_trace"}
                )
        elif stdout.strip():
            imported_events.append(
                {"type": "agent_message", "text": stdout.decode("utf-8", "replace")[-4000:]}
            )

        # Diff-derived changes are placed before the harness's own turn end: they
        # happened while the command ran, and their exact timing is unknown.
        for change in diff_workspace(ctx.workspace, before):
            if change["relpath"] not in recorded_paths:
                yield {"type": "file_change", **change, "source": "workspace_diff"}
        imported_turn_end = False
        for event in imported_events:
            imported_turn_end = imported_turn_end or event["type"] == "turn_end"
            yield event
        if not imported_turn_end:
            yield {"type": "turn_end", "stop_reason": stop_reason, "exit_code": proc.returncode}
        end: dict[str, Any] = {"type": "session_end", "exit_code": proc.returncode}
        if agent_metadata:
            end["agent_metadata"] = agent_metadata
        yield end
