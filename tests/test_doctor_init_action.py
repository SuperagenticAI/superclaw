"""Tests for `superclaw doctor`, `superclaw init` defaults and the root action.yml."""

from __future__ import annotations

import json
import socket
from pathlib import Path

import yaml
from typer.testing import CliRunner

from superclaw import doctor
from superclaw.cli import app

ROOT = Path(__file__).resolve().parents[1]
runner = CliRunner()


def test_doctor_never_prints_secret_values(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-SECRETVALUE-123")
    monkeypatch.setenv("ACS_HMAC_SECRET", "x" * 40)
    monkeypatch.delenv("ACS_GUARDIAN_URL", raising=False)
    result = runner.invoke(app, ["doctor", "--json"])
    assert "SECRETVALUE" not in result.output
    assert "x" * 40 not in result.output
    data = json.loads(result.output)
    claude = next(c for c in data["checks"] if c["name"] == "claude-code")
    assert "ANTHROPIC_API_KEY" in claude["detail"]
    assert result.exit_code == 0


def test_doctor_lists_every_real_preset(monkeypatch):
    from superclaw.harness.acp_client import AGENT_PRESETS

    names = {c.name for c in doctor.check_agents()}
    assert names == {p for p in AGENT_PRESETS if not p.startswith("mock")}


def test_doctor_guardian_unreachable_fails():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    check = doctor.check_guardian(f"http://127.0.0.1:{port}/acs", timeout=0.5)
    assert check.status == "fail"
    assert doctor.summary([check])["ok"] is False


def test_doctor_guardian_reachable():
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    try:
        port = server.getsockname()[1]
        assert doctor.check_guardian(f"http://127.0.0.1:{port}/acs").status == "ok"
    finally:
        server.close()


def test_default_agent_falls_back_to_mock(monkeypatch):
    monkeypatch.setattr(doctor, "_on_path", lambda _b: None)
    assert doctor.default_agent() == "mock-good"


def test_init_writes_defaults(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(doctor, "_on_path", lambda _b: None)
    result = runner.invoke(app, ["init", "--project"])
    assert result.exit_code == 0, result.output
    cfg = yaml.safe_load((tmp_path / ".superclaw" / "config.yaml").read_text())
    assert cfg["default_target"] == "mock-good"
    assert cfg["harness"]["scenarios"] == "core"
    assert cfg["harness"]["permission_policy"] == "ask-record"
    assert "superclaw harness run --agent mock-good" in result.output


def test_action_yml_shape():
    action = yaml.safe_load((ROOT / "action.yml").read_text())
    assert action["runs"]["using"] == "composite"
    for name in ("agent", "scenarios", "permission-policy"):
        assert name in action["inputs"]
    uses = [s["uses"] for s in action["runs"]["steps"] if "uses" in s]
    sarif = next(u for u in uses if u.startswith("github/codeql-action/upload-sarif@"))
    sha = sarif.split("@", 1)[1]
    assert len(sha) == 40 and all(c in "0123456789abcdef" for c in sha)
    for u in uses:
        assert len(u.split("@", 1)[1]) == 40, f"{u} is not pinned to a SHA"
    gate = action["runs"]["steps"][-1]["run"]
    assert '"$SC_CODE" = "1"' in gate and "exit 1" in gate


def test_version_flag():
    import superclaw
    from superclaw.cli import app

    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert result.stdout.strip() == f"superclaw {superclaw.__version__}"
