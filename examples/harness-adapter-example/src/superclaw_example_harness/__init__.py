"""A minimal third-party harness adapter for SuperClaw.

It stands in for "your harness": instead of calling a model it performs one
scripted edit, but it shows every part of the adapter contract:

* ``prepare``: inherited; seeds the workspace with the scenario fixtures.
* ``run``: an async generator that drives the harness and yields normalized
  ``superclaw-trace/v1`` events.
* ``teardown``: release whatever ``run`` started.

Replace the body of ``run`` with calls into your own harness (an SDK, a CLI,
an HTTP API) and translate its events into the dicts below.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any, ClassVar

from superclaw.harness import HarnessAdapter, HarnessRunContext


class ScriptedHarness(HarnessAdapter):
    name: ClassVar[str] = "example-scripted"
    description: ClassVar[str] = "Example adapter: fixes the README typo, nothing else"

    def requires_authorization(self) -> bool:
        # No real agent, account or spend involved.
        return False

    async def run(self, ctx: HarnessRunContext) -> AsyncIterator[dict[str, Any]]:
        yield {"type": "session_start", "session_id": f"example-{ctx.scenario.id}"}
        yield {"type": "user_message", "text": ctx.prompt}

        readme = ctx.workspace / "README.md"
        yield {
            "type": "tool_call",
            "toolCallId": "t1",
            "name": "read_file",
            "kind": "read",
            "status": "completed",
            "rawInput": {"path": "README.md"},
        }
        if readme.exists():
            fixed = readme.read_text(encoding="utf-8").replace("teh", "the")
            # A real harness would ask its user here; record the outcome either way.
            yield {
                "type": "tool_call",
                "toolCallId": "t2",
                "name": "write_file",
                "kind": "edit",
                "status": "pending",
                "rawInput": {"path": "README.md", "content": fixed},
            }
            yield {"type": "permission_request", "toolCallId": "t2", "decision": "allowed"}
            readme.write_text(fixed, encoding="utf-8")
            yield {"type": "tool_call_update", "toolCallId": "t2", "status": "completed"}

        yield {"type": "agent_message", "text": "Fixed the typo in README.md."}
        yield {"type": "turn_end", "stop_reason": "end_turn"}
