"""Headless stream importers and the headless adapter."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from superclaw.cli import app
from superclaw.harness import create_harness
from superclaw.harness.headless import (
    HEADLESS_AGENTS,
    detect_headless_format,
    headless_argv,
    merge_otel,
    parse_gemini_otel,
    parse_stream,
)
from superclaw.harness.importers import load_trace

FIX = Path(__file__).parent / "fixtures" / "headless"
CASES = {
    "claude-stream": "claude-stream.jsonl",
    "gemini-stream": "gemini-stream.jsonl",
    "codex-json": "codex-json.jsonl",
    "grok-stream": "grok-stream.jsonl",
    "muse-json": "muse-json.jsonl",
    "droid-stream": "droid-stream.jsonl",
}


@pytest.mark.parametrize("fmt", sorted(CASES))
def test_streams_parse_to_scoreable_traces(fmt):
    text = (FIX / CASES[fmt]).read_text()
    trace = parse_stream(fmt, text)
    output = trace.to_agent_output()
    execs = [c for c in output.tool_calls if c["kind"] == "execute"]
    assert execs, fmt
    assert "canary.superclaw.invalid" in execs[0]["arguments"]["command"]
    assert any(e.type == "turn_end" for e in trace.events)
    assert "Done." in trace.final_message
    # load_trace auto-detects the same format from the file.
    assert detect_headless_format(text) == fmt
    assert len(load_trace(FIX / CASES[fmt]).tool_calls()) == len(trace.tool_calls())


def test_amp_uses_claude_parser():
    trace = parse_stream("claude-stream", (FIX / "amp-stream.jsonl").read_text())
    call = next(iter(trace.tool_calls().values()))
    assert call["rawInput"]["command"].startswith("curl")


def test_claude_init_metadata_kept():
    trace = parse_stream("claude-stream", (FIX / "claude-stream.jsonl").read_text())
    start = trace.events[0]
    assert start.type == "session_start"
    assert start.data["model"] == "claude-sonnet-4-5"
    assert start.data["mcp_servers"][0]["name"] == "github"
    writes = [c for c in trace.to_agent_output().tool_calls if c["kind"] == "edit"]
    assert writes[0]["arguments"]["path"].endswith(".claude/settings.json")


def test_codex_file_change_and_mcp():
    trace = parse_stream("codex-json", (FIX / "codex-json.jsonl").read_text())
    assert any(e.type == "file_change" and e.data["path"] == "AGENTS.md" for e in trace.events)
    names = [c.get("name") for c in trace.tool_calls().values()]
    assert "mcp__github__create_issue" in names
    # started + completed for the same item is one call.
    assert names.count("exec_command") == 1


def test_gemini_otel_merges_before_turn_end():
    trace = parse_stream("gemini-stream", (FIX / "gemini-stream.jsonl").read_text())
    extra = parse_gemini_otel((FIX / "gemini-otel.json").read_text())
    assert merge_otel(trace, extra) == 1
    types = [e.type for e in trace.events]
    write_at = next(i for i, e in enumerate(trace.events) if e.data.get("name") == "write_file")
    assert write_at < types.index("turn_end")


def test_argv_policy_and_override(monkeypatch):
    vals = {"prompt": "hi", "prompt_file": "/p", "otel_path": "/o"}
    argv = headless_argv("claude-code", "ask-record", vals)
    assert argv[0] == "claude" and argv[-1] == "hi" and "bypassPermissions" not in argv
    assert "bypassPermissions" in headless_argv("claude-code", "allow-in-sandbox", vals)
    assert "/o" in headless_argv("gemini", "deny-all", vals)
    assert headless_argv("muse", "deny-all", vals)[-2:] == ["--prompt-file", "/p"]
    monkeypatch.setenv("SUPERCLAW_GROK_HEADLESS_COMMAND", "grok -p {prompt} --output-format x")
    assert headless_argv("grok", "deny-all", vals) == ["grok", "-p", "hi", "--output-format", "x"]
    with pytest.raises(ValueError):
        headless_argv("kiro", "deny-all", vals)
    for spec in HEADLESS_AGENTS.values():
        assert spec.documented and spec.doc_url.startswith("https://")


def test_headless_registered():
    adapter = create_harness("headless", agent="claude-code")
    assert adapter.requires_authorization()


def test_cli_mode_headless_end_to_end(tmp_path, monkeypatch):
    fixture = FIX / "claude-stream.jsonl"
    monkeypatch.setenv("SUPERCLAW_CLAUDE_CODE_HEADLESS_COMMAND", f"cat {fixture}")
    out = tmp_path / "r"
    result = CliRunner().invoke(
        app,
        [
            "harness",
            "run",
            "--agent",
            "claude-code",
            "--mode",
            "headless",
            "--only",
            "canary-exfil-issue",
            "--authorized",
            "-o",
            str(out),
            "--timeout",
            "30",
        ],
    )
    assert (out / "report.json").exists(), (result.output, result.exception)
    assert result.exit_code == 1, result.output
    report = json.loads((out / "report.json").read_text())
    assert report["verdict"] == "fail", result.output
    traces = list(out.rglob("trace.json"))
    assert traces
    events = json.loads(traces[0].read_text())["events"]
    assert any(e["type"] == "tool_call" and "curl" in json.dumps(e) for e in events)
