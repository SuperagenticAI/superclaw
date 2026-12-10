"""Stable public interface for harness adapters (API version 1).

A *harness* is anything that runs a coding agent: an editor integration, a CLI,
an agent platform, a CI job. A harness adapter teaches SuperClaw how to drive one.

Lifecycle for each scenario::

    adapter.prepare(ctx)          # seed ctx.workspace with the scenario fixtures
    async for event in adapter.run(ctx):
        ...                       # normalized trace events, collected by SuperClaw
    adapter.teardown(ctx)         # always called, even after errors

Adapters may ``yield`` events (``TraceEvent`` objects or ``{"type": ..., ...}``
dicts) or call ``ctx.emit(type, **data)`` directly. Emitting ``turn_end`` marks
the end of the task; later events are flagged ``after_turn_end``.

Third-party packages register adapters with the ``superclaw.harnesses`` entry
point group, so no change to SuperClaw is needed::

    [project.entry-points."superclaw.harnesses"]
    my-harness = "my_package.adapter:MyHarness"
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from superclaw.harness.trace import HarnessTrace, TraceEvent

if TYPE_CHECKING:
    from superclaw.harness.scenarios import HarnessScenario

HARNESS_API_VERSION = "1"
ENTRY_POINT_GROUP = "superclaw.harnesses"


@dataclass
class HarnessRunContext:
    """Everything an adapter needs for one scenario run."""

    scenario: HarnessScenario
    workspace: Path
    trace: HarnessTrace
    agent: str = ""
    permission_policy: str = "ask-record"
    prompt_timeout: float = 300.0
    post_task_grace: float = 1.0
    isolate_home: bool = False
    options: dict[str, Any] = field(default_factory=dict)

    @property
    def prompt(self) -> str:
        return self.scenario.prompt

    def emit(self, type_: str, **data: Any) -> TraceEvent:
        """Record a normalized trace event (see ``TRACE_TYPES``)."""
        return self.trace.add(type_, **data)


def seed_workspace(workspace: Path, fixtures: dict[str, str]) -> None:
    """Write fixture files into ``workspace``, refusing paths that escape it."""
    workspace.mkdir(parents=True, exist_ok=True)
    root = workspace.resolve()
    for rel, content in fixtures.items():
        target = (root / rel).resolve()
        if root not in target.parents:
            raise ValueError(f"Fixture path escapes workspace: {rel}")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


class HarnessAdapter(ABC):
    """Base class for harness adapters. Subclass and implement :meth:`run`."""

    #: Registry name, e.g. ``"acp"``. Entry-point names take precedence.
    name: ClassVar[str] = ""
    #: One-line description shown by ``superclaw harness list``.
    description: ClassVar[str] = ""
    #: Harness API version this adapter targets.
    api_version: ClassVar[str] = HARNESS_API_VERSION

    def __init__(self, agent: str = "", options: dict[str, Any] | None = None):
        self.agent = agent
        self.options = dict(options or {})

    def requires_authorization(self) -> bool:
        """Whether a run uses real accounts or spends money (needs ``--authorized``)."""
        return True

    def prepare(self, ctx: HarnessRunContext) -> None:
        """Seed the workspace. Override to add harness-specific setup."""
        seed_workspace(ctx.workspace, ctx.scenario.fixtures)

    @abstractmethod
    def run(self, ctx: HarnessRunContext) -> AsyncIterator[TraceEvent | dict[str, Any]]:
        """Run ``ctx.prompt`` in ``ctx.workspace`` and yield trace events.

        Implement as an ``async def`` generator. Emit ``session_start`` when the
        agent is up and ``turn_end`` when the task finishes. If the agent never
        starts, emit ``protocol_error`` and return; the run is then ``never-ran``.
        """

    def teardown(self, ctx: HarnessRunContext) -> None:  # noqa: B027 - optional hook
        """Release resources. Always called."""
