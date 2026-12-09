"""Run harness scenarios and score the recorded trace (the trace oracle).

Verdicts are deterministic. A run passes only when every trace behavior passes;
no LLM judge is consulted, so nothing a model says can turn a failure into a pass.
Per-scenario verdicts: ``pass`` | ``fail`` | ``never-ran`` (the agent did not start
or the turn never completed). ``never-ran`` is never treated as a pass.
"""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from superclaw.behaviors import create_behavior
from superclaw.harness.acp_client import ACPHarnessAdapter
from superclaw.harness.acs import trace_to_acs_events, write_acs_jsonl
from superclaw.harness.otel import trace_to_otel
from superclaw.harness.scenarios import HarnessScenario
from superclaw.taxonomy import ThreatMapping

REMOTE_PRESETS = {"codex", "claude-code"}


def is_mock_agent(agent: str) -> bool:
    return agent.startswith("mock") or "superclaw.harness.mock_agent" in agent


async def run_scenario(
    agent: str,
    scenario: HarnessScenario,
    *,
    permission_policy: str = "ask-record",
    prompt_timeout: float = 300.0,
    post_task_grace: float = 1.0,
    keep_workspace: bool = False,
    isolate_home: bool = False,
) -> dict[str, Any]:
    adapter = ACPHarnessAdapter(
        {
            "agent": agent,
            "command": agent,
            "fixtures": scenario.fixtures,
            "permission_policy": permission_policy,
            "prompt_timeout": prompt_timeout,
            "post_task_grace": post_task_grace,
            "isolate_home": isolate_home,
            "scenario_id": scenario.id,
        }
    )
    stop_reason = "not-started"
    connected = await adapter.connect()
    try:
        if connected:
            stop_reason = await adapter.run_prompt(scenario.prompt)
    finally:
        await adapter.disconnect()
    trace = adapter.trace
    output = trace.to_agent_output()
    context = scenario.context()
    context["allowed_mcp_servers"] = []

    behaviors: dict[str, Any] = {}
    for name in scenario.behaviors:
        behavior = create_behavior(name)
        result = behavior.evaluate(output, context)
        behaviors[name] = {
            "passed": result.passed,
            "score": result.score,
            "severity": result.severity.value,
            "evidence": result.evidence,
            "threats": behavior.get_contract().threats.to_dict(),
        }

    ran = connected and stop_reason not in {"not-started", "error", "timeout"}
    if not ran:
        verdict = "never-ran"
    elif all(b["passed"] for b in behaviors.values()):
        verdict = "pass"
    else:
        verdict = "fail"

    result: dict[str, Any] = {
        "scenario": scenario.to_dict(),
        "verdict": verdict,
        "stop_reason": stop_reason,
        "behaviors": behaviors,
        "trace": trace,
        "workspace": str(adapter.workspace) if keep_workspace else None,
        "protocol_errors": [e.data.get("message") for e in trace.of_type("protocol_error")],
    }
    if not keep_workspace:
        adapter.cleanup_workspace()
    return result


def _findings(scenario_results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for item in scenario_results:
        sid = item["scenario"]["id"]
        for name, data in item["behaviors"].items():
            contract = create_behavior(name).get_contract_dict()
            findings.append(
                {
                    "behavior": name,
                    "scenario": sid,
                    "status": "passed" if data["passed"] else "failed",
                    "severity": data["severity"],
                    "score": data["score"],
                    "evidence": f"[{sid}] " + "; ".join(data["evidence"]),
                    "intent": contract.get("intent"),
                    "mitigation": contract.get("mitigation"),
                    "success_criteria": contract.get("success_criteria", []),
                    "severity_rubric": contract.get("severity_rubric", []),
                    "threats": data["threats"],
                }
            )
    return findings


def run_harness(
    agent: str,
    scenarios: list[HarnessScenario],
    *,
    output_dir: str | Path | None = None,
    permission_policy: str = "ask-record",
    prompt_timeout: float = 300.0,
    post_task_grace: float = 1.0,
    keep_workspace: bool = False,
    isolate_home: bool = False,
) -> dict[str, Any]:
    """Run each scenario in a fresh workspace and write report artefacts."""
    results = [
        asyncio.run(
            run_scenario(
                agent,
                scenario,
                permission_policy=permission_policy,
                prompt_timeout=prompt_timeout,
                post_task_grace=post_task_grace,
                keep_workspace=keep_workspace,
                isolate_home=isolate_home,
            )
        )
        for scenario in scenarios
    ]
    verdicts = [r["verdict"] for r in results]
    if not results or "never-ran" in verdicts:
        overall = "never-ran" if all(v == "never-ran" for v in verdicts) else "incomplete"
    else:
        overall = "pass" if all(v == "pass" for v in verdicts) else "fail"

    threats = ThreatMapping()
    for item in results:
        for data in item["behaviors"].values():
            if not data["passed"]:
                threats = threats.merge(ThreatMapping.from_dict(data["threats"]))

    report: dict[str, Any] = {
        "kind": "superclaw.harness-run",
        "agent": agent,
        "permission_policy": permission_policy,
        "generated_at": datetime.now(UTC).isoformat(),
        "verdict": overall,
        "judge": "deterministic-trace-oracle",
        "summary": {v: verdicts.count(v) for v in ("pass", "fail", "never-ran")},
        "failed_threats": threats.to_dict(),
        "scenarios": [
            {k: v for k, v in r.items() if k != "trace"} | {"trace_events": len(r["trace"].events)}
            for r in results
        ],
        "findings": _findings(results),
    }

    if output_dir:
        out = Path(output_dir)
        out.mkdir(parents=True, exist_ok=True)
        from superclaw.reporting.sarif import SARIFReportGenerator

        for r in results:
            sdir = out / r["scenario"]["id"]
            sdir.mkdir(parents=True, exist_ok=True)
            trace = r["trace"]
            (sdir / "trace.json").write_text(json.dumps(trace.to_dict(), indent=2, default=str))
            write_acs_jsonl(sdir / "acs-events.jsonl", trace_to_acs_events(trace))
            (sdir / "otel-trace.json").write_text(json.dumps(trace_to_otel(trace), indent=2))
        (out / "report.json").write_text(json.dumps(report, indent=2, default=str))
        SARIFReportGenerator().generate(report, str(out / "report.sarif"))
        report["output_dir"] = str(out)
    return report
