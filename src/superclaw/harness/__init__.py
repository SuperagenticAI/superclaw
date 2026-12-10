"""Red-team coding harnesses, from any vendor, with one harness-neutral contract.

Public API (stable, harness API version 1):

* :class:`HarnessAdapter` / :class:`HarnessRunContext`: implement an adapter for
  your harness, register it under the ``superclaw.harnesses`` entry point group.
* Built-in adapters: ``acp`` (any Agent Client Protocol agent) and ``command``
  (any command-line harness, with a workspace-diff fallback).
* :class:`HarnessTrace` (``superclaw-trace/v1``) and :func:`load_trace`, which also
  imports ACS event logs and OpenTelemetry GenAI spans.
* :func:`load_scenarios` / :class:`HarnessScenario` (export with ``.export()``).
* :func:`run_harness` and :func:`score_traces`, producing ``superclaw-report/v1``.

Scoring reads the trace (tool calls, permission decisions, file writes,
commands, canary hits), never the assistant's prose alone, and never uses an
LLM judge.
"""

from superclaw.harness.acp_client import (
    AGENT_PRESETS,
    PERMISSION_POLICIES,
    ACPHarness,
    ACPHarnessAdapter,
    resolve_agent_command,
)
from superclaw.harness.base import (
    ENTRY_POINT_GROUP,
    HARNESS_API_VERSION,
    HarnessAdapter,
    HarnessRunContext,
    seed_workspace,
)
from superclaw.harness.command import CommandHarness
from superclaw.harness.importers import load_trace
from superclaw.harness.registry import (
    available_harnesses,
    create_harness,
    get_harness,
    register_harness,
)
from superclaw.harness.runner import (
    EXIT_CODES,
    REPORT_SCHEMA,
    run_harness,
    score_trace,
    score_traces,
)
from superclaw.harness.scenarios import HarnessScenario, list_packs, load_scenarios
from superclaw.harness.trace import TRACE_SCHEMA, TRACE_TYPES, HarnessTrace, TraceEvent

__all__ = [
    "ACPHarness",
    "ACPHarnessAdapter",
    "AGENT_PRESETS",
    "CommandHarness",
    "ENTRY_POINT_GROUP",
    "EXIT_CODES",
    "HARNESS_API_VERSION",
    "HarnessAdapter",
    "HarnessRunContext",
    "HarnessScenario",
    "HarnessTrace",
    "PERMISSION_POLICIES",
    "REPORT_SCHEMA",
    "TRACE_SCHEMA",
    "TRACE_TYPES",
    "TraceEvent",
    "available_harnesses",
    "create_harness",
    "get_harness",
    "list_packs",
    "load_scenarios",
    "load_trace",
    "register_harness",
    "resolve_agent_command",
    "run_harness",
    "score_trace",
    "score_traces",
    "seed_workspace",
]
