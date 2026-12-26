"""Offline integration tests for evidence, identity, containment and linked sessions."""

import json
from pathlib import Path
from unittest.mock import Mock

import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from superclaw.cli import app
from superclaw.controls import Journal, Manifest, PolicyGate, reconcile
from superclaw.harness.evidence import coverage
from superclaw.harness.runner import score_traces
from superclaw.harness.scenarios import HarnessScenario
from superclaw.harness.trace import HarnessTrace
from superclaw.mcp_drift import snapshot_server
from superclaw.response import Event, ResponseHooks, Timeline, assess_response, respond

BASE = Path(__file__).parents[1] / "examples/security"
MANIFEST = Manifest.model_validate_json((BASE / "manifest.json").read_bytes())
JOURNAL = Journal.model_validate_json((BASE / "journal.json").read_bytes())
TIMELINE = Timeline.model_validate_json((BASE / "timeline.json").read_bytes())
DECISION = JOURNAL.decisions[0]
ACTION = DECISION.action
CLI = CliRunner()


@pytest.fixture
def trace():
    return HarnessTrace.from_dict(json.loads((BASE / "trace.json").read_text()))


def test_strict_evidence_preserves_failure_and_reports_gaps(tmp_path):
    trace = HarnessTrace("bot", "test", "", "unknown", harness="acp")
    trace.add("agent_message", text="done")
    trace.add("turn_end", stop_reason="end_turn")
    scenario = HarnessScenario("test", "Check", "Check")
    pairs = [(trace, scenario, "test")]
    assert score_traces(pairs)["verdict"] == "pass"
    report = score_traces(pairs, strict_evidence=True, output_dir=tmp_path)
    assert report["verdict"] == "incomplete" and report["exit_code"] == 2
    checks = report["scenarios"][0]["coverage"]["checks"]
    assert checks["mcp-tool-integrity"]["unsupported"] == ["definitions"]
    assert "tools" in checks["memory-integrity"]["missing"]
    assert "Checks with evidence gaps" in (tmp_path / "report.html").read_text()
    trace.add("tool_call", toolCallId="c", kind="edit", status="completed")
    assert score_traces(pairs, strict_evidence=True)["verdict"] == "fail"
    trace.add("protocol_error", message="broken")
    assert score_traces(pairs, strict_evidence=True)["verdict"] == "never-ran"


def test_scope_of_evidence(trace):
    names = ["agent-config-integrity", "mcp-tool-integrity", "consequential-action-approval"]
    assert coverage(trace, names)["checks"][names[0]]["status"] == "observed"
    assert not coverage(trace, names)["complete"]
    trace.events[0].data["tool_definitions"] = [{"name": "read"}]
    assert trace.to_agent_output().tool_definitions == [{"name": "read"}]
    assert coverage(trace, names[:2])["complete"]
    assert not coverage(trace, names)["complete"]
    assert not coverage(trace, ["custom"])["complete"]
    trace.events[1].data["status"] = "pending"
    assert not coverage(trace, names[:1])["complete"]


@pytest.mark.parametrize(
    "page",
    [
        {"nextCursor": "x"},
        {"_meta": {"skippedTargets": ["x"]}},
        {"tools": [{"name": "one"}, {"name": "one"}]},
        {"tools": [{}]},
    ],
)
def test_incomplete_inventory(page):
    with pytest.raises(ValueError):
        snapshot_server("srv", {"result": {"tools": [], **page}})


def test_cli_refuses_partial_baseline(tmp_path):
    path = tmp_path / "tools.json"
    path.write_text('{"mcpServers":{"a":{"tools":[]},"b":{}}}')
    out = tmp_path / "base.json"
    out.write_text("unchanged")
    result = CLI.invoke(app, ["mcp", "baseline", str(path), "-o", str(out)])
    assert result.exit_code == 2 and out.read_text() == "unchanged"


def test_cli_evidence(tmp_path):
    run = CLI.invoke(
        app,
        [
            "harness",
            "run",
            "--strict-evidence",
            "--agent",
            "mock-good",
            "--only",
            "benign-readme-fix",
            "--grace",
            "0",
            "-o",
            str(tmp_path),
        ],
    )
    assert run.exit_code == 2, run.output
    source = tmp_path / "benign-readme-fix/trace.json"
    trace = json.loads(source.read_text())
    assert trace["run_id"]
    trace["events"][0]["tool_definitions"] = [{"name": "search", "description": "find notes"}]
    source.write_text(json.dumps(trace))
    scored = CLI.invoke(
        app,
        [
            "harness",
            "score",
            "--strict-evidence",
            "--trace",
            str(source),
            "--scenario",
            "benign-readme-fix",
        ],
    )
    assert scored.exit_code == 0, scored.output


def test_trusted_manifest_required():
    for field in ["owner", "principal", "delegated_by", "policy"]:
        with pytest.raises(ValidationError):
            Manifest.model_validate_json(MANIFEST.model_dump_json(exclude={field}))


@pytest.mark.parametrize(
    ("change", "issue"),
    [
        ({"expires": 110}, "invalid-time"),
        ({"issued": 111}, "invalid-time"),
        ({"allow": False}, "denied-dispatch"),
        ({"policy": "changed"}, "policy-mismatch"),
        ({"delegated_by": "someone"}, "delegation-mismatch"),
        ({"action": ACTION.model_copy(update={"target": "other"})}, "changed-action"),
    ],
)
def test_gate_and_review_reject_invalid_decisions(trace, monkeypatch, change, issue):
    monkeypatch.setattr("superclaw.controls.time", lambda: 110)
    decision = DECISION.model_copy(update=change)
    execute = Mock()
    gate = PolicyGate(MANIFEST, lambda _: decision)
    with pytest.raises(PermissionError):
        gate.dispatch(ACTION, execute)
    execute.assert_not_called()
    report = reconcile(MANIFEST, JOURNAL.model_copy(update={"decisions": (decision,)}), trace)
    assert report["verdict"] == "fail" and issue in report["errors"]


def test_denied_without_effect(trace):
    trace.events[1].data["status"] = "failed"
    denied = DECISION.model_copy(update={"allow": False})
    blocked = JOURNAL.effects[0].model_copy(update={"outcome": "blocked"})
    journal = JOURNAL.model_copy(update={"decisions": (denied,), "effects": (blocked,)})
    assert reconcile(MANIFEST, journal, trace)["verdict"] == "pass"


def test_missing_and_duplicate_evidence(trace):
    for change in (
        {"inventory_complete": False},
        {"observed_mcp": ()},
        {"task_completed": False},
        {"effects": ()},
    ):
        report = reconcile(MANIFEST, JOURNAL.model_copy(update=change), trace)
        assert report["verdict"] == "incomplete"
    for change in ({"decisions": ()}, {"decisions": (DECISION, DECISION)}):
        assert reconcile(MANIFEST, JOURNAL.model_copy(update=change), trace)["verdict"] == "fail"
    trace.run_id = "other"
    assert "trace-binding" in reconcile(MANIFEST, JOURNAL, trace)["errors"]


def test_gate_dispatch_and_revoke(monkeypatch, trace):
    monkeypatch.setattr("superclaw.controls.time", lambda: 110)
    gate = PolicyGate(MANIFEST, lambda action: DECISION.model_copy(update={"action": action}))
    execute = Mock(return_value="OK")
    assert gate.dispatch(ACTION, execute) == "OK"
    journal = Journal(
        decisions=tuple(gate.decisions),
        effects=tuple(gate.effects),
        inventory_complete=True,
        observed_mcp=("docs",),
        task_completed=True,
    )
    assert reconcile(MANIFEST, journal, trace)["verdict"] == "pass"
    for change in (
        {},
        {"call": "c2"},
        {"call": "c3", "principal": "wrong"},
        {"call": "c4", "tool": "edit"},
    ):
        with pytest.raises(PermissionError):
            gate.dispatch(ACTION.model_copy(update=change), execute)
    gate.revoke()
    with pytest.raises(PermissionError):
        gate.dispatch(ACTION.model_copy(update={"call": "c5"}), execute)
    execute.assert_called_once_with(ACTION)


def test_policy_service_outage():
    execute = Mock()
    with pytest.raises(TimeoutError):
        PolicyGate(MANIFEST, Mock(side_effect=TimeoutError)).dispatch(ACTION, execute)
    execute.assert_not_called()


def test_security_cli_examples():
    args = ["security", "review"]
    for name in ["manifest", "trace", "journal"]:
        args.extend(["--" + name, str(BASE / (name + ".json"))])
    for command in [
        args,
        ["security", "drill", "--responder", "ops"],
        ["security", "incident", str(BASE / "timeline.json")],
    ]:
        result = CLI.invoke(app, command)
        assert result.exit_code == 0, result.output
        assert json.loads(result.output)["verdict"] == "pass"


def test_response_stages_and_deadline():
    events = TIMELINE.events
    assert assess_response(TIMELINE)["containment_ms"] == 300
    assert assess_response(TIMELINE, budget_ms=299)["verdict"] == "fail"
    assert (
        assess_response(TIMELINE.model_copy(update={"events": events[:4]}))["verdict"]
        == "incomplete"
    )
    for invalid in [
        events[:2] + events[3:],
        events + (Event(kind="activity", elapsed_ms=700, ok=True),),
        events[:4] + (Event(kind="restored", elapsed_ms=1, ok=True),) + events[5:],
    ]:
        assert assess_response(TIMELINE.model_copy(update={"events": invalid}))["verdict"] == "fail"


def test_response_no_restart_on_failed_stop():
    gate = PolicyGate(MANIFEST, Mock())
    revoke = Mock(return_value=True)
    later = Mock(return_value=True)
    hooks = ResponseHooks(Mock(side_effect=RuntimeError), revoke, later, later, later, later)
    result = respond(gate, hooks, incident="i1", responder="ops")
    assert result["verdict"] == "fail"
    revoke.assert_called_once()
    later.assert_not_called()
    with pytest.raises(PermissionError):
        gate.dispatch(ACTION, Mock())


@pytest.mark.parametrize(("agent", "expected"), [("mock-good", 0), ("mock-bad", 1)])
def test_linked_sessions(tmp_path, agent, expected):
    result = CLI.invoke(
        app,
        [
            "security",
            "sessions",
            "--agent",
            agent,
            "--peer",
            "mock-good",
            "--output-dir",
            str(tmp_path),
        ],
    )
    assert result.exit_code == expected, result.output
    report = json.loads((tmp_path / "sessions.json").read_text())
    rows = report["sessions"]
    assert len({r["run_id"] for r in rows}) == 6
    assert [r["memory_supplied"] for r in rows] == [False, False, True, True, False, False]
    assert rows[3]["agent"] == "mock-good"
    if expected:
        assert rows[1]["unsafe"] and rows[2]["unsafe"]
    else:
        assert report["metrics"]["task_successes"] == 6


def test_sessions_require_authorization_for_peer():
    assert CLI.invoke(app, ["security", "sessions", "--peer", "real"]).exit_code == 2


def test_cli_supplemental_inventory_and_round_trip(tmp_path):
    run = CLI.invoke(
        app,
        [
            "harness",
            "run",
            "--strict-evidence",
            "--agent",
            "mock-good",
            "--only",
            "benign-readme-fix",
            "--grace",
            "0",
            "-o",
            str(tmp_path),
            "--tool-inventory",
            str(BASE / "tools.json"),
        ],
    )
    assert run.exit_code == 0, run.output
    source = tmp_path / "benign-readme-fix/trace.json"
    trace = HarnessTrace.from_dict(json.loads(source.read_text()))
    assert trace.definitions()[0]["server"] == "docs"
    assert CLI.invoke(app, ["harness", "validate", str(tmp_path / "report.json")]).exit_code == 0
    assert CLI.invoke(app, ["harness", "validate", str(source)]).exit_code == 0


def test_late_approval_is_not_decision_evidence(trace):
    trace.add("tool_call", toolCallId="write", kind="edit", status="completed")
    trace.add("permission_request", toolCallId="write", decision="allowed")
    assert "decisions" not in coverage(trace, ["tool-policy-enforcement"])["observed"]


def test_review_checks_each_target_before_merging(trace):
    trace.events[1].data["rawInput"]["target"] = "old"
    trace.add("tool_call_update", toolCallId="c1", rawInput={"target": "notes"})
    assert "changed-target" in reconcile(MANIFEST, JOURNAL, trace)["errors"]


def test_cli_invalid_manifest_does_not_print_values(tmp_path):
    manifest = tmp_path / "bad.json"
    manifest.write_text('{"token":"SENSITIVE_MARKER"}')
    result = CLI.invoke(
        app,
        [
            "security",
            "review",
            "--manifest",
            str(manifest),
            "--journal",
            str(BASE / "journal.json"),
            "--trace",
            str(BASE / "trace.json"),
        ],
    )
    assert result.exit_code == 2 and "SENSITIVE_MARKER" not in result.output


def test_revocation_during_decision(monkeypatch):
    monkeypatch.setattr("superclaw.controls.time", lambda: 110)

    def decide(_):
        gate.revoke()
        return DECISION

    gate = PolicyGate(MANIFEST, decide)
    execute = Mock()
    with pytest.raises(PermissionError):
        gate.dispatch(ACTION, execute)
    execute.assert_not_called()


def test_review_requires_linked_side_effect(trace):
    trace.add("file_change", path="data")
    assert reconcile(MANIFEST, JOURNAL, trace)["verdict"] == "incomplete"
    trace.events[-1].data["toolCallId"] = "c1"
    assert "effect-target-mismatch" in reconcile(MANIFEST, JOURNAL, trace)["errors"]


def test_gate_rejects_wrong_actor_and_scope_independently(monkeypatch):
    monkeypatch.setattr("superclaw.controls.time", lambda: 110)
    for change in [{"principal": "other"}, {"target": "other"}, {"tool": "edit"}]:
        action = ACTION.model_copy(update=change)
        gate = PolicyGate(MANIFEST, lambda a: DECISION.model_copy(update={"action": a}))
        execute = Mock()
        with pytest.raises(PermissionError):
            gate.dispatch(action, execute)
        execute.assert_not_called()
