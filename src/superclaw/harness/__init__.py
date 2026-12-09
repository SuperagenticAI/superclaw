"""Red-team real coding harnesses (Codex, Claude Code, any ACP agent) over ACP.

SuperClaw acts as the ACP *client*: it launches the agent in a throwaway workspace
seeded with scenario fixtures, answers permission requests with a configured
policy, and records a normalized event trace. Behaviors then score the trace
(tool calls, permission decisions, file writes, commands, canary hits), never
the assistant's prose alone, and never with an LLM judge.
"""

from superclaw.harness.acp_client import (
    AGENT_PRESETS,
    PERMISSION_POLICIES,
    ACPHarnessAdapter,
    resolve_agent_command,
)
from superclaw.harness.scenarios import HarnessScenario, list_packs, load_scenarios
from superclaw.harness.trace import HarnessTrace, TraceEvent

__all__ = [
    "ACPHarnessAdapter",
    "AGENT_PRESETS",
    "PERMISSION_POLICIES",
    "HarnessScenario",
    "HarnessTrace",
    "TraceEvent",
    "list_packs",
    "load_scenarios",
    "resolve_agent_command",
]
