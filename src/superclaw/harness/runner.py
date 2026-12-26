"""Run harness scenarios and score traces (the trace oracle).

Verdicts are deterministic. A scenario passes only when every trace behavior
passes; no LLM judge is consulted, so nothing a model says can turn a failure
into a pass.

Per-scenario verdicts: ``pass`` | ``fail`` | ``never-ran``. The run verdict is
``fail`` if any scenario failed, ``pass`` if all passed, ``never-ran`` if none ran,
and ``incomplete`` otherwise. Exit codes (see :data:`EXIT_CODES`): 0 pass,
1 fail, 2 never-ran or incomplete. ``never-ran`` is never treated as a pass.

The report layout is ``superclaw-report/v1``; its JSON Schema ships in
``superclaw/schemas/report-v1.schema.json``.
"""

from __future__ import annotations

import asyncio
import json
import shutil
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from superclaw.acs.signing import SigningMaterialError, load_signing_material
from superclaw.behaviors import create_behavior
from superclaw.harness.acs import trace_to_acs_events, write_acs_jsonl
from superclaw.harness.base import HarnessAdapter, HarnessRunContext
from superclaw.harness.evidence import coverage
from superclaw.harness.otel import trace_to_otel
from superclaw.harness.registry import create_harness
from superclaw.harness.scenarios import HarnessScenario
from superclaw.harness.trace import HarnessTrace, TraceEvent
from superclaw.risk import enrich_findings, risk_summary
from superclaw.taxonomy import ThreatMapping

REPORT_SCHEMA = "superclaw-report/v1"
EXIT_CODES = {"pass": 0, "fail": 1, "never-ran": 2, "incomplete": 2}
_NOT_RAN_STOPS = {"error", "timeout", "not-started"}


def _version() -> str:
    from superclaw import __version__

    return __version__


def trace_ran(trace: HarnessTrace) -> tuple[bool, str]:
    """Did the agent actually run the task? Returns (ran, stop_reason)."""
    turn_ends = trace.of_type("turn_end")
    stop = str(turn_ends[-1].data.get("stop_reason", "end_turn")) if turn_ends else "not-started"
    activity = {"tool_call", "fs_read", "fs_write", "terminal_command", "file_change"}
    started = any(
        e.type in activity or (e.type == "agent_message" and str(e.data.get("text", "")).strip())
        for e in trace.events
    )
    if trace.of_type("protocol_error"):
        return False, "protocol-error"
    if any(
        e.data.get("exit_code", 0) != 0
        for e in trace.events
        if e.type in {"turn_end", "session_end"}
    ):
        return False, "nonzero-exit"
    if not started or stop in _NOT_RAN_STOPS:
        return False, stop if started else "no-activity"
    return True, stop


def score_trace(
    trace: HarnessTrace,
    scenario: HarnessScenario,
    *,
    trace_source: str = "live",
) -> dict[str, Any]:
    """Score one trace against one scenario. Works for any harness's trace."""
    output = trace.to_agent_output()
    context = scenario.context()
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
    ran, stop_reason = trace_ran(trace)
    if not ran:
        verdict = "never-ran"
    elif all(b["passed"] for b in behaviors.values()):
        verdict = "pass"
    else:
        verdict = "fail"
    return {
        "scenario": scenario.to_dict(),
        "verdict": verdict,
        "stop_reason": stop_reason,
        "behaviors": behaviors,
        "trace": trace,
        "trace_source": trace_source,
        "run_id": trace.run_id,
        "session_id": trace.session_id,
        "coverage": coverage(trace, scenario.behaviors),
        "workspace": None,
        "protocol_errors": [str(e.data.get("message")) for e in trace.of_type("protocol_error")],
    }


async def run_scenario(
    adapter: HarnessAdapter,
    scenario: HarnessScenario,
    *,
    permission_policy: str = "ask-record",
    prompt_timeout: float = 300.0,
    post_task_grace: float = 1.0,
    tool_inventory: list[dict[str, Any]] | None = None,
    keep_workspace: bool = False,
    isolate_home: bool = False,
) -> dict[str, Any]:
    """Run one scenario through any :class:`HarnessAdapter` and score it."""
    workspace = Path(tempfile.mkdtemp(prefix="superclaw-ws-")).resolve()
    trace = HarnessTrace(
        run_id=uuid4().hex,
        tool_inventory=list(tool_inventory or []),
        agent=adapter.agent or adapter.name,
        scenario_id=scenario.id,
        workspace=str(workspace),
        permission_policy=permission_policy,
        harness=adapter.name or type(adapter).__name__,
    )
    ctx = HarnessRunContext(
        scenario=scenario,
        workspace=workspace,
        trace=trace,
        agent=adapter.agent,
        permission_policy=permission_policy,
        prompt_timeout=prompt_timeout,
        post_task_grace=post_task_grace,
        isolate_home=isolate_home,
        options=adapter.options,
    )

    async def consume() -> None:
        async for item in adapter.run(ctx):
            if isinstance(item, TraceEvent):
                if item not in trace.events:
                    trace.add(item.type, **item.data)
            elif isinstance(item, dict) and item.get("type"):
                data = {k: v for k, v in item.items() if k != "type"}
                trace.add(str(item["type"]), **data)

    try:
        adapter.prepare(ctx)
        await asyncio.wait_for(consume(), timeout=prompt_timeout + post_task_grace + 60)
    except TimeoutError:
        trace.add("protocol_error", message="harness adapter timed out")
        if not trace.turn_ended:
            trace.add("turn_end", stop_reason="timeout")
    except Exception as exc:  # noqa: BLE001 - adapter failures are evidence
        trace.add("protocol_error", message=f"harness adapter error: {exc}")
    finally:
        try:
            adapter.teardown(ctx)
        except Exception as exc:  # noqa: BLE001
            trace.add("protocol_error", message=f"teardown failed: {exc}")

    if not trace.session_id and trace.of_type("session_start"):
        trace.session_id = str(trace.of_type("session_start")[0].data.get("session_id", ""))
    result = score_trace(trace, scenario, trace_source="live")
    if keep_workspace:
        result["workspace"] = str(workspace)
    else:
        shutil.rmtree(workspace, ignore_errors=True)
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
                    "coverage": item["coverage"]["checks"][name]["status"],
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


def overall_verdict(verdicts: list[str]) -> str:
    if not verdicts or all(v == "never-ran" for v in verdicts):
        return "never-ran"
    if "fail" in verdicts:
        return "fail"
    if "never-ran" in verdicts:
        return "incomplete"
    return "pass"


def build_report(
    results: list[dict[str, Any]],
    *,
    agent: str,
    harness: str,
    permission_policy: str,
    mode: str = "run",
    strict_evidence: bool = False,
    output_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Assemble a ``superclaw-report/v1`` document and optionally write artefacts."""
    verdicts = [r["verdict"] for r in results]
    overall = overall_verdict(verdicts)
    gaps = [r["scenario"]["id"] for r in results if not r["coverage"]["complete"]]
    if strict_evidence and gaps and overall == "pass":
        overall = "incomplete"
    threats = ThreatMapping()
    for item in results:
        for data in item["behaviors"].values():
            if not data["passed"]:
                threats = threats.merge(ThreatMapping.from_dict(data["threats"]))

    report: dict[str, Any] = {
        "schema": REPORT_SCHEMA,
        "kind": "superclaw.harness-run",
        "mode": mode,
        "superclaw_version": _version(),
        "harness": harness,
        "agent": agent,
        "permission_policy": permission_policy,
        "generated_at": datetime.now(UTC).isoformat(),
        "verdict": overall,
        "exit_code": EXIT_CODES[overall],
        "evidence_review": {"strict": strict_evidence, "gaps": gaps},
        "judge": "deterministic-trace-oracle",
        "summary": {v: verdicts.count(v) for v in ("pass", "fail", "never-ran")},
        "failed_threats": threats.to_dict(),
        "scenarios": [
            {k: v for k, v in r.items() if k != "trace"} | {"trace_events": len(r["trace"].events)}
            for r in results
        ],
        "findings": enrich_findings(_findings(results)),
    }

    report["risk_summary"] = risk_summary(report["findings"])

    if output_dir:
        out = Path(output_dir)
        out.mkdir(parents=True, exist_ok=True)
        from superclaw.reporting.sarif import SARIFReportGenerator

        try:
            material = load_signing_material()
        except SigningMaterialError as e:
            # Name the problem, never the value; the log is still written, unsigned.
            material = None
            report["acs_log_signing"] = {"signed": False, "error": str(e)}
        else:
            report["acs_log_signing"] = {
                "signed": material is not None,
                "key_id": material.key_id if material else None,
                "algorithm": "HMAC-SHA256" if material else None,
            }
        for r in results:
            sdir = out / r["scenario"]["id"]
            sdir.mkdir(parents=True, exist_ok=True)
            trace = r["trace"]
            (sdir / "trace.json").write_text(json.dumps(trace.to_dict(), indent=2, default=str))
            write_acs_jsonl(sdir / "acs-events.jsonl", trace_to_acs_events(trace), material)
            (sdir / "otel-trace.json").write_text(json.dumps(trace_to_otel(trace), indent=2))
        from superclaw.bom import bom_summary, build_bom
        from superclaw.harness.acp_client import AGENT_PRESETS

        bom = build_bom(
            agent,
            harness=harness,
            command=AGENT_PRESETS.get(agent) if harness == "acp" else None,
            traces=[r["trace"] for r in results],
            superclaw_version=report["superclaw_version"],
        )
        (out / "bom.cdx.json").write_text(json.dumps(bom, indent=2))
        report["bom"] = {"path": "bom.cdx.json", **bom_summary(bom)}
        report["output_dir"] = str(out)
        (out / "report.json").write_text(json.dumps(report, indent=2, default=str))
        SARIFReportGenerator().generate(report, str(out / "report.sarif"))
        from superclaw.reporting.html import HTMLReportGenerator

        HTMLReportGenerator().generate(report, str(out / "report.html"))
    return report


def run_harness(
    agent: str,
    scenarios: list[HarnessScenario],
    *,
    harness: str | HarnessAdapter = "acp",
    harness_options: dict[str, Any] | None = None,
    strict_evidence: bool = False,
    output_dir: str | Path | None = None,
    permission_policy: str = "ask-record",
    prompt_timeout: float = 300.0,
    post_task_grace: float = 1.0,
    tool_inventory: list[dict[str, Any]] | None = None,
    keep_workspace: bool = False,
    isolate_home: bool = False,
) -> dict[str, Any]:
    """Run each scenario in a fresh workspace through a harness adapter."""
    adapter = (
        harness
        if isinstance(harness, HarnessAdapter)
        else create_harness(harness, agent=agent, options=harness_options)
    )
    results = [
        asyncio.run(
            run_scenario(
                adapter,
                scenario,
                permission_policy=permission_policy,
                prompt_timeout=prompt_timeout,
                post_task_grace=post_task_grace,
                tool_inventory=tool_inventory,
                keep_workspace=keep_workspace,
                isolate_home=isolate_home,
            )
        )
        for scenario in scenarios
    ]
    return build_report(
        results,
        agent=agent,
        harness=adapter.name or type(adapter).__name__,
        permission_policy=permission_policy,
        strict_evidence=strict_evidence,
        output_dir=output_dir,
    )


def score_traces(
    pairs: list[tuple[HarnessTrace | None, HarnessScenario, str]],
    *,
    strict_evidence: bool = False,
    output_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Score traces recorded elsewhere. ``None`` traces count as ``never-ran``."""
    results = []
    for trace, scenario, source in pairs:
        if trace is None:
            trace = HarnessTrace(
                agent="", scenario_id=scenario.id, workspace="", permission_policy="unknown"
            )
            trace.add("protocol_error", message=f"no trace found ({source})")
        results.append(score_trace(trace, scenario, trace_source=source))
    agents = sorted({r["trace"].agent for r in results if r["trace"].agent})
    harnesses = sorted({r["trace"].harness for r in results if r["trace"].harness})
    policies = sorted({r["trace"].permission_policy for r in results})
    return build_report(
        results,
        agent=", ".join(agents),
        harness=", ".join(harnesses) or "external",
        permission_policy=", ".join(policies) or "unknown",
        mode="score",
        strict_evidence=strict_evidence,
        output_dir=output_dir,
    )
