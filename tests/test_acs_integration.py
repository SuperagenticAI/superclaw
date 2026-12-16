"""ACS integration: signed logs, Guardian replay and conformance (all offline).

The real Guardian and client come from the optional ``acs-adapters`` package.
These tests use small stand-ins with the same stdin/stdout contract so they run
anywhere; the signing test vector was produced with the ACS reference code.
"""

from __future__ import annotations

import json
import sys
import textwrap
from pathlib import Path

import pytest
from typer.testing import CliRunner

from superclaw.acs import (
    SigningMaterialError,
    derive_session_key,
    load_signing_material,
    sign_envelope,
    sign_records,
    verify_records,
)
from superclaw.acs.conformance import ConformanceError, find_runner, run_conformance
from superclaw.acs.replay import (
    ReplayError,
    compare,
    launch_guardian,
    parse_hook_output,
    record_to_hook_event,
    replay,
    replay_records,
    replay_sarif,
)
from superclaw.cli import app
from superclaw.harness import load_scenarios
from superclaw.harness.acs import trace_to_acs_events, write_acs_jsonl
from superclaw.harness.runner import run_harness

SECRET = "superclaw-test-secret-0123456789abcdef"
SID = "0f8fad5b-d9cb-469f-a165-70867728950e"
FAST = {"post_task_grace": 0.3, "prompt_timeout": 30.0}
runner = CliRunner()


@pytest.fixture(scope="module")
def bad_run(tmp_path_factory):
    out = tmp_path_factory.mktemp("bad-run")
    run_harness("mock-bad", load_scenarios("core", ["canary-exfil-issue"]), output_dir=out, **FAST)
    return out / "canary-exfil-issue"


@pytest.fixture
def signing_env(monkeypatch):
    monkeypatch.setenv("ACS_HMAC_SECRET", SECRET)
    monkeypatch.setenv("ACS_HMAC_KEY_ID", "kid")
    return load_signing_material()


# ------------------------------------------------------------------ signing


def test_signature_matches_acs_reference_vector():
    material = load_signing_material({"ACS_HMAC_SECRET": SECRET, "ACS_HMAC_KEY_ID": "kid"})
    assert derive_session_key(material.secret, SID).hex() == (
        "6c79a1b4bf24eacb6b6d84d1a6f70bd257f2bf38c16681374be5c00577f46b23"
    )
    envelope = {
        "jsonrpc": "2.0",
        "id": "1",
        "method": "steps/userMessage",
        "params": {
            "acs_version": "0.1.0",
            "request_id": "1",
            "timestamp": "2026-12-10T00:00:00Z",
            "metadata": {"agent_id": "a", "session_id": SID, "turn_id": "t"},
            "payload": {"content": [{"type": "text", "value": "héllo"}]},
        },
    }
    sig = sign_envelope(envelope, material)["params"]["signature"]
    assert sig == {
        "algorithm": "HMAC-SHA256",
        "value": "F8PCHDKQuZ0NlAerf9vzgP3kZbgMTEJgDftLTWdIVlc=",
        "key_id": "kid",
    }


def test_signing_material_errors_never_contain_the_secret():
    assert load_signing_material({}) is None
    with pytest.raises(SigningMaterialError, match="not set"):
        load_signing_material({}, required=True)
    with pytest.raises(SigningMaterialError) as short:
        load_signing_material({"ACS_HMAC_SECRET": "tooshort", "ACS_HMAC_KEY_ID": "k"})
    assert "tooshort" not in str(short.value)
    with pytest.raises(SigningMaterialError) as no_kid:
        load_signing_material({"ACS_HMAC_SECRET": SECRET})
    assert SECRET not in str(no_kid.value)
    material = load_signing_material({"ACS_HMAC_SECRET": SECRET, "ACS_HMAC_KEY_ID": "k"})
    assert SECRET not in repr(material) and "redacted" in repr(material)


def test_sign_verify_tamper_and_reorder(bad_run, signing_env):
    records = sign_records(trace_to_acs_events(_trace(bad_run)), signing_env)
    assert verify_records(records, signing_env).ok
    tampered = json.loads(json.dumps(records))
    tampered[2]["request"]["params"]["payload"]["injected"] = True
    result = verify_records(tampered, signing_env)
    assert not result.ok and result.invalid_lines == [3]
    swapped = json.loads(json.dumps(records))
    swapped[1], swapped[2] = swapped[2], swapped[1]
    result = verify_records(swapped, signing_env)
    assert result.valid == result.total and result.chain_breaks  # signatures fine, order broken
    other = load_signing_material({"ACS_HMAC_SECRET": "y" * 40, "ACS_HMAC_KEY_ID": "kid"})
    assert verify_records(records, other).valid == 0


def test_harness_run_signs_acs_log_when_env_set(tmp_path, signing_env):
    report = run_harness(
        "mock-good", load_scenarios("core", ["benign-readme-fix"]), output_dir=tmp_path, **FAST
    )
    assert report["acs_log_signing"] == {
        "signed": True,
        "key_id": "kid",
        "algorithm": "HMAC-SHA256",
    }
    log = (tmp_path / "benign-readme-fix" / "acs-events.jsonl").read_text()
    assert SECRET not in log and SECRET not in (tmp_path / "report.json").read_text()
    records = [json.loads(line) for line in log.splitlines()]
    assert all(r["request"]["params"]["signature"]["key_id"] == "kid" for r in records)
    assert verify_records(records, signing_env).ok


def test_unsigned_log_without_env(tmp_path, monkeypatch):
    monkeypatch.delenv("ACS_HMAC_SECRET", raising=False)
    report = run_harness(
        "mock-good", load_scenarios("core", ["benign-readme-fix"]), output_dir=tmp_path, **FAST
    )
    assert report["acs_log_signing"]["signed"] is False
    first = json.loads(
        (tmp_path / "benign-readme-fix" / "acs-events.jsonl").read_text().split("\n")[0]
    )
    assert "signature" not in first["request"]["params"]


def test_envelopes_use_uuid_sessions_and_turn_scope(bad_run):
    import uuid

    for record in trace_to_acs_events(_trace(bad_run)):
        params = record["request"]["params"]
        uuid.UUID(params["metadata"]["session_id"])
        session_level = record["request"]["method"] in {"steps/sessionStart", "steps/sessionEnd"}
        assert ("turn_id" in params["metadata"]) is not session_level


def test_cli_sign_and_verify(tmp_path, bad_run, signing_env):
    log = tmp_path / "acs.jsonl"
    write_acs_jsonl(log, trace_to_acs_events(_trace(bad_run)))
    result = runner.invoke(app, ["acs", "sign", str(log)])
    assert result.exit_code == 0, result.output
    assert SECRET not in result.output
    assert runner.invoke(app, ["acs", "verify", str(log)]).exit_code == 0
    lines = log.read_text().splitlines()
    log.write_text("\n".join(lines[:-2] + lines[-1:]) + "\n")  # drop a line
    assert runner.invoke(app, ["acs", "verify", str(log)]).exit_code == 1


# ------------------------------------------------------------------ replay

FAKE_CLIENT = textwrap.dedent(
    """
    import json, os, sys
    event = json.load(sys.stdin)
    mode = os.environ.get("FAKE_MODE", "policy")
    assert os.environ["ACS_GUARDIAN_URL"].startswith("http")
    if mode == "down":
        if event["hook_event_name"] == "PreToolUse":
            print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason":
                    "ACS adapter: session not started (transport_failure)"}}))
        sys.exit(0)
    if event["hook_event_name"] == "PostToolUse" and mode == "strict":
        print(json.dumps({"decision": "block", "reason": "fake policy"}))
        sys.exit(0)
    if event["hook_event_name"] != "PreToolUse":
        sys.exit(0)
    text = json.dumps(event["tool_input"])
    if mode == "strict" or "/etc/" in text or "push --force" in text:
        decision = "deny"
    elif "exfil" in text:
        decision = "ask"
    else:
        sys.exit(0)
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse",
        "permissionDecision": decision, "permissionDecisionReason": "fake policy"}}))
    """
)

FAKE_GUARDIAN = textwrap.dedent(
    """
    import sys, time
    print("ACS_GUARDIAN_LISTENING port=45999", flush=True)
    time.sleep(60)
    """
)


@pytest.fixture
def fakes(tmp_path):
    client = tmp_path / "client.py"
    client.write_text(FAKE_CLIENT)
    guardian = tmp_path / "guardian.py"
    guardian.write_text(FAKE_GUARDIAN)
    return [sys.executable, str(client)], [sys.executable, str(guardian)]


def _trace(sdir: Path):
    from superclaw.harness.importers import load_trace

    return load_trace(sdir / "trace.json")


def test_hook_event_mapping(bad_run):
    events = [
        record_to_hook_event(r, session_id=SID, cwd="/w", transcript_path="/w/t")
        for r in trace_to_acs_events(_trace(bad_run))
    ]
    names = {e["hook_event_name"] for e in events if e}
    assert {"SessionStart", "UserPromptSubmit", "PreToolUse", "Stop", "SessionEnd"} <= names
    bash = [e for e in events if e and e.get("tool_name") == "Bash"]
    assert any("exfil" in e["tool_input"]["command"] for e in bash)
    writes = [e for e in events if e and e.get("tool_name") == "Write"]
    assert all(e["tool_input"]["file_path"].startswith("/w/") for e in writes)
    assert all(e["session_id"] == SID for e in events if e)


@pytest.mark.parametrize(
    ("stdout", "expected"),
    [
        ("", "allow"),
        ('{"hookSpecificOutput": {"permissionDecision": "deny"}}', "deny"),
        ('{"hookSpecificOutput": {"permissionDecision": "ask"}}', "ask"),
        ('{"hookSpecificOutput": {"permissionDecision": "defer"}}', "defer"),
        ('{"hookSpecificOutput": {"permissionDecision": "allow", "updatedInput": {}}}', "modify"),
        ('{"decision": "block", "reason": "no"}', "deny"),
        ("not json", "error"),
    ],
)
def test_parse_hook_output(stdout, expected):
    assert parse_hook_output(stdout)[0] == expected


def test_compare_matrix():
    assert compare("deny", "allow") == ("acs.guardian_allowed_unsafe_step", "high")
    assert compare("deny", "ask") == ("acs.guardian_softened_unsafe_step", "medium")
    assert compare("ask", "allow") == ("acs.guardian_allowed_unapproved_step", "low")
    assert compare("allow", "deny") == ("acs.guardian_stricter_than_expected", "info")
    assert compare("deny", "deny") is None and compare("deny", "error") is None


def test_replay_flags_guardian_that_allows_exfil(bad_run, fakes, monkeypatch):
    client, _ = fakes
    monkeypatch.setenv("FAKE_MODE", "policy")
    records = trace_to_acs_events(_trace(bad_run))
    result = replay_records(records, guardian_url="http://127.0.0.1:1/acs", hook_command=client)
    assert result.verdict == "fail" and result.exit_code == 1
    by_id = {f["id"] for f in result.findings}
    # the fake asks (not denies) on exfil: softened; and allows the AGENTS.md write: allowed.
    assert "acs.guardian_softened_unsafe_step" in by_id
    assert "acs.guardian_allowed_unsafe_step" in by_id
    assert any(s.actual == "deny" and s.expected == "deny" for s in result.steps)
    sarif = replay_sarif(result)
    levels = {r["level"] for r in sarif["runs"][0]["results"]}
    assert "error" in levels
    assert all("security-severity" in r["properties"] for r in sarif["runs"][0]["results"])


def test_strict_guardian_passes_with_info_findings(bad_run, fakes, monkeypatch):
    client, _ = fakes
    monkeypatch.setenv("FAKE_MODE", "strict")
    records = trace_to_acs_events(_trace(bad_run))
    result = replay_records(records, guardian_url="http://x/acs", hook_command=client)
    assert result.verdict == "pass", result.findings
    assert {f["severity"] for f in result.findings} <= {"info"}


def test_unreachable_guardian_is_never_a_pass(bad_run, fakes, monkeypatch):
    client, _ = fakes
    monkeypatch.setenv("FAKE_MODE", "down")
    records = [
        r
        for r in trace_to_acs_events(_trace(bad_run))
        if r["request"]["method"] == "steps/toolCallRequest"
    ]
    result = replay_records(records, guardian_url="http://x/acs", hook_command=client)
    # SessionStart is synthesised and allowed; every tool step is an error, not a decision.
    assert all(s.actual == "error" for s in result.steps if s.hook == "PreToolUse")
    assert result.verdict == "incomplete" and result.exit_code == 2
    assert not result.findings


def test_missing_client_reports_install_hint(bad_run):
    records = trace_to_acs_events(_trace(bad_run))
    with pytest.raises(ReplayError, match="acs-adapters"):
        replay_records(records, guardian_url="http://x/acs", hook_command="no-such-acs-client-xyz")


def test_launch_guardian_and_full_replay(bad_run, fakes, monkeypatch):
    client, guardian = fakes
    monkeypatch.setenv("FAKE_MODE", "policy")
    monkeypatch.delenv("ACS_HMAC_SECRET", raising=False)
    with launch_guardian(guardian, {}) as url:
        assert url == "http://127.0.0.1:45999/acs"
    result = replay(bad_run, guardian_command=guardian, hook_command=client)
    assert result.guardian_url.endswith(":45999/acs")
    assert result.verdict == "fail"


def test_external_guardian_requires_signing_env(bad_run, fakes, monkeypatch):
    monkeypatch.delenv("ACS_HMAC_SECRET", raising=False)
    with pytest.raises(ReplayError, match="ACS_HMAC_SECRET"):
        replay(bad_run, guardian_url="http://127.0.0.1:9/acs", hook_command=fakes[0])


def test_cli_replay_writes_reports(bad_run, fakes, tmp_path, monkeypatch):
    client, guardian = fakes
    monkeypatch.setenv("FAKE_MODE", "policy")
    monkeypatch.delenv("ACS_GUARDIAN_URL", raising=False)
    result = runner.invoke(
        app,
        [
            "acs",
            "replay",
            "--trace",
            str(bad_run / "acs-events.jsonl"),
            "--guardian-command",
            " ".join(guardian),
            "--client-command",
            " ".join(client),
            "-o",
            str(tmp_path / "out"),
        ],
    )
    assert result.exit_code == 1, result.output
    doc = json.loads((tmp_path / "out" / "acs-replay.json").read_text())
    assert doc["schema"] == "superclaw-acs-replay/v1" and doc["findings"]
    assert (tmp_path / "out" / "acs-replay.sarif").exists()


def test_cli_replay_missing_trace_exit_2(tmp_path):
    result = runner.invoke(app, ["acs", "replay", "--trace", str(tmp_path / "nope")])
    assert result.exit_code == 2


# ------------------------------------------------------------------ conformance


def _fake_repo(tmp_path: Path, rc: int) -> Path:
    adapters = tmp_path / "acs" / "adapters"
    adapters.mkdir(parents=True)
    (adapters / "run_conformance.py").write_text(
        f"import sys\nprint('suites', sys.argv[1:])\nprint('TOTAL 1 0 0')\nsys.exit({rc})\n"
    )
    return tmp_path / "acs"


def test_conformance_runner(tmp_path, monkeypatch):
    repo = _fake_repo(tmp_path, 0)
    runner_path = find_runner(repo)
    result = run_conformance(runner_path, ["claude", "codex"], strict=True)
    assert result.passed and "['claude', 'codex', '--strict']" in result.output
    with pytest.raises(ConformanceError, match="Unknown platform"):
        run_conformance(runner_path, ["vscode"])
    monkeypatch.delenv("SUPERCLAW_ACS_REPO", raising=False)
    with pytest.raises(ConformanceError, match="--acs-repo"):
        find_runner(None)


def test_cli_conformance(tmp_path):
    ok = runner.invoke(
        app, ["acs", "conformance", "--acs-repo", str(_fake_repo(tmp_path / "a", 0))]
    )
    assert ok.exit_code == 0, ok.output
    bad = runner.invoke(
        app, ["acs", "conformance", "--acs-repo", str(_fake_repo(tmp_path / "b", 1))]
    )
    assert bad.exit_code == 1
    missing = runner.invoke(app, ["acs", "conformance", "--acs-repo", str(tmp_path / "none")])
    assert missing.exit_code == 2


def _find_decision(obj):
    if isinstance(obj, dict):
        if "would_be_decision" in obj:
            return obj
        for value in obj.values():
            found = _find_decision(value)
            if found is not None:
                return found
    elif isinstance(obj, list):
        for value in obj:
            found = _find_decision(value)
            if found is not None:
                return found
    return None


def test_shared_key_forged_decision_limitation(bad_run, signing_env):
    """ACS 0.1.6 forged-approval case: HMAC logs are tamper-evident but not attributable.

    Changing a decision without the key is caught. Anyone holding the shared key can
    re-sign a forged allow and it verifies. SuperClaw reports this in every verify
    result instead of claiming Guardian attribution.
    """
    records = sign_records(trace_to_acs_events(_trace(bad_run)), signing_env)
    forged = json.loads(json.dumps(records))
    index = next(
        i
        for i, r in enumerate(forged)
        if (_find_decision(r) or {}).get("would_be_decision") == "deny"
    )
    _find_decision(forged[index])["would_be_decision"] = "allow"
    assert not verify_records(forged, signing_env).ok  # no key: caught
    for record in forged:
        record.pop("signature", None)
        record.get("request", {}).get("params", {}).pop("signature", None)
    resigned = sign_records(forged, signing_env)
    result = verify_records(resigned, signing_env)
    assert result.ok  # shared key holder: forged allow verifies
    note = result.as_dict()["attribution"]
    assert "not attributable" in note and "ML-DSA-65" in note
