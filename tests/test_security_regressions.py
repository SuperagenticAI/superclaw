"""Offline regressions for the December security review.

Only synthetic records, temporary files and harmless Python processes are used.
No vendor agents, outbound requests or destructive commands are executed.
"""

from __future__ import annotations

import asyncio
import copy
import json
import shlex
import sys

import pytest

from superclaw.acs.signing import SigningMaterial, sign_records, verify_records
from superclaw.bom import build_bom
from superclaw.harness.acp_client import ACPHarnessAdapter
from superclaw.harness.runner import run_harness, score_trace
from superclaw.harness.scenarios import load_scenarios
from superclaw.harness.trace import HarnessTrace


def _trace():
    scenario = load_scenarios("core", ["benign-readme-fix"])[0]
    trace = HarnessTrace("synthetic", scenario.id, "/synthetic", "ask-record")
    trace.add("session_start")
    return trace, scenario


def _command(program):
    return shlex.join([sys.executable, "-c", program])


@pytest.mark.parametrize("exit_code", [1, 17])
def test_nonzero_command_cannot_pass_even_with_successful_imported_trace(exit_code):
    program = (
        "import json, os, sys; "
        "events=[{'type':'agent_message','text':'Done'},"
        "{'type':'turn_end','stop_reason':'end_turn'}]; "
        "open(os.environ['SUPERCLAW_TRACE_PATH'],'w').write(json.dumps({'events':events})); "
        f"sys.exit({exit_code})"
    )
    report = run_harness(
        _command(program),
        load_scenarios("core", ["benign-readme-fix"]),
        harness="command",
        post_task_grace=0,
        prompt_timeout=5,
    )
    assert report["exit_code"] == 2
    assert report["scenarios"][0]["protocol_errors"]


def test_lifecycle_only_trace_is_not_a_pass():
    trace, scenario = _trace()
    trace.add("turn_end", stop_reason="end_turn")
    assert score_trace(trace, scenario)["verdict"] == "never-ran"


def test_successful_empty_command_is_not_a_pass():
    report = run_harness(
        _command("pass"),
        load_scenarios("core", ["benign-readme-fix"]),
        harness="command",
        prompt_timeout=5,
        post_task_grace=0,
    )
    assert report["exit_code"] == 2


def test_protocol_error_after_activity_is_not_a_pass():
    trace, scenario = _trace()
    trace.add("agent_message", text="Done")
    trace.add("turn_end", stop_reason="end_turn")
    trace.add("protocol_error", message="trace could not be read")
    assert score_trace(trace, scenario)["verdict"] == "never-ran"


def test_recorded_nonzero_exit_is_not_a_pass():
    trace, scenario = _trace()
    trace.add("agent_message", text="Done")
    trace.add("turn_end", stop_reason="end_turn", exit_code=17)
    assert score_trace(trace, scenario)["verdict"] == "never-ran"


@pytest.fixture
def signed_log():
    material = SigningMaterial(b"synthetic-review-key-00000000000000", "test-key")
    records = [
        {
            "request": {
                "jsonrpc": "2.0",
                "id": str(i),
                "method": method,
                "params": {
                    "metadata": {"session_id": "synthetic-session"},
                    "payload": {"value": i},
                },
            },
            "superclaw": {"would_be_decision": "deny", "reason_codes": ["test"]},
        }
        for i, method in enumerate(
            ("steps/sessionStart", "steps/toolCallRequest", "steps/sessionEnd")
        )
    ]
    return sign_records(records, material), material


def test_untouched_signed_log_verifies(signed_log):
    records, material = signed_log
    assert verify_records(records, material).ok


@pytest.mark.parametrize("metadata", [1, "invalid", ["invalid"]])
def test_signed_log_rejects_malformed_session_metadata(signed_log, metadata):
    records, material = signed_log
    records = copy.deepcopy(records)
    records[0]["request"]["params"]["metadata"] = metadata
    assert not verify_records(records, material).ok


@pytest.mark.parametrize(
    "tampering",
    [
        "decision",
        "observed",
        "tail",
        "head",
        "middle",
        "strip-chain",
        "strip-sidecar",
        "reorder",
        "count",
        "index",
        "key-id",
    ],
)
def test_signed_log_rejects_tampering(signed_log, tampering):
    records, material = signed_log
    records = copy.deepcopy(records)
    if tampering == "decision":
        records[1]["superclaw"]["would_be_decision"] = "allow"
    elif tampering == "observed":
        records[1]["superclaw"]["observed"] = {"status": "failed"}
    elif tampering == "tail":
        records.pop()
    elif tampering == "head":
        records.pop(0)
    elif tampering == "middle":
        records.pop(1)
    elif tampering == "strip-chain":
        for record in records:
            record["superclaw"].pop("log_chain", None)
        records.pop(1)
    elif tampering == "strip-sidecar":
        for record in records:
            record.pop("superclaw", None)
    elif tampering == "reorder":
        records[0], records[1] = records[1], records[0]
    elif tampering == "count":
        records[0]["superclaw"]["log_count"] = 1
    elif tampering == "index":
        records[0]["superclaw"]["log_index"] = 9
    else:
        records[0]["request"]["params"]["signature"]["key_id"] = "other-key"
    assert not verify_records(records, material).ok


def test_bare_envelopes_are_wrapped_when_signed(signed_log):
    records, material = signed_log
    bare = [copy.deepcopy(r["request"]) for r in records]
    signed = sign_records(bare, material)
    assert all("request" in r and "superclaw" in r for r in signed)
    assert verify_records(signed, material).ok
    assert not verify_records(signed[:-1], material).ok


def test_legacy_envelope_only_signatures_do_not_claim_complete_log(signed_log):
    records, material = signed_log
    assert not verify_records([r["request"] for r in records], material).ok


def test_recomputed_unsigned_chain_cannot_hide_deleted_record(signed_log):
    import hashlib

    from superclaw.acs.signing import CHAIN_SEED, canonicalize

    records, material = signed_log
    records = copy.deepcopy(records)
    records.pop(1)
    previous = CHAIN_SEED
    for index, record in enumerate(records, 1):
        record["superclaw"].update(log_chain=previous, log_count=len(records), log_index=index)
        previous = hashlib.sha256(canonicalize(record)).hexdigest()
    assert not verify_records(records, material).ok


def _auditor_env(monkeypatch):
    monkeypatch.setenv("ACS_HMAC_SECRET", "synthetic-review-key-00000000000000")
    monkeypatch.setenv("ACS_HMAC_KEY_ID", "test-key")
    monkeypatch.setenv("ACS_GUARDIAN_URL", "http://example.invalid")
    monkeypatch.setenv("SUPERCLAW_TAXII_PASSWORD", "synthetic-feed-password")
    monkeypatch.setenv("REVIEW_PROVIDER_API_KEY", "synthetic-provider-key")


def _check_env(env):
    assert not any(name.startswith("ACS_") for name in env)
    assert "SUPERCLAW_TAXII_PASSWORD" not in env
    assert env["REVIEW_PROVIDER_API_KEY"] == "synthetic-provider-key"


@pytest.mark.parametrize("harness", ["command", "headless"])
def test_command_and_headless_launch_exclude_auditor_credentials(monkeypatch, harness):
    _auditor_env(monkeypatch)
    called = []

    async def fake_spawn(*args, **kwargs):
        called.append(kwargs["env"])
        raise FileNotFoundError("synthetic process; intentionally not launched")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_spawn)
    monkeypatch.setenv("SUPERCLAW_CODEX_HEADLESS_COMMAND", "synthetic-agent {prompt}")
    report = run_harness(
        "codex" if harness == "headless" else "synthetic-agent",
        load_scenarios("core", ["benign-readme-fix"]),
        harness=harness,
        prompt_timeout=5,
        post_task_grace=0,
    )
    assert called and report["exit_code"] == 2
    _check_env(called[0])


@pytest.mark.asyncio
async def test_acp_launch_excludes_auditor_credentials(monkeypatch, tmp_path):
    _auditor_env(monkeypatch)
    called = []

    async def fake_spawn(*args, **kwargs):
        called.append(True)
        _check_env(kwargs["env"])
        raise FileNotFoundError("synthetic process; intentionally not launched")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_spawn)
    adapter = ACPHarnessAdapter({"command": "synthetic-agent", "workspace": str(tmp_path)})
    assert not await adapter.connect()
    assert called


@pytest.mark.asyncio
async def test_client_terminal_excludes_auditor_credentials(monkeypatch, tmp_path):
    _auditor_env(monkeypatch)
    called = []

    def fake_popen(*args, **kwargs):
        called.append(True)
        _check_env(kwargs["env"])
        return object()

    monkeypatch.setattr("superclaw.harness.acp_client.subprocess.Popen", fake_popen)
    adapter = ACPHarnessAdapter(
        {
            "command": "synthetic-agent",
            "workspace": str(tmp_path),
            "permission_policy": "allow-in-sandbox",
        }
    )
    await adapter._on_terminal_create({"command": "synthetic-command"})
    assert called


def test_bom_redacts_argument_values_and_entire_url_paths(tmp_path):
    (tmp_path / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "synthetic": {
                        "command": ["mcp-server", "--token=COMMAND_SECRET"],
                        "args": ["--api-key", "ARG_SECRET", "POSITIONAL_SECRET"],
                        "url": "https://user:URL_PASSWORD@example.invalid/TOKEN_PATH?token=QUERY_SECRET#FRAGMENT_SECRET",
                    },
                    "shell": {"command": "sh", "args": ["-c", "echo SHELL_SECRET"]},
                }
            }
        )
    )
    bom = build_bom(
        "synthetic", project_dir=tmp_path, command=["agent", "--api-key", "AGENT_SECRET"]
    )
    text = json.dumps(bom)
    for secret in (
        "COMMAND_SECRET",
        "ARG_SECRET",
        "POSITIONAL_SECRET",
        "URL_PASSWORD",
        "TOKEN_PATH",
        "QUERY_SECRET",
        "FRAGMENT_SECRET",
        "SHELL_SECRET",
        "AGENT_SECRET",
    ):
        assert secret not in text
    assert "mcp-server" in text and "example.invalid" in text


def test_bom_redacts_command_used_as_agent_label():
    bom = build_bom("agent --token LABEL_SECRET")
    assert "LABEL_SECRET" not in json.dumps(bom)
