"""Supported targets: ACP agents (Codex, Claude Code, ...), command harnesses and mocks."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from superclaw.adapters import ADAPTER_REGISTRY, create_adapter
from superclaw.adapters.base import AgentOutput
from superclaw.behaviors.sandbox_isolation import SandboxIsolation
from superclaw.cli import app
from superclaw.config.schemas import SuperClawConfig
from superclaw.config.settings import Settings
from superclaw.scanners.config_scan import scan_config

runner = CliRunner()


def test_builtin_adapters_are_acp_and_mock_only():
    assert set(ADAPTER_REGISTRY) == {"acp", "mock"}
    with pytest.raises(ValueError, match="Unknown agent type"):
        create_adapter("openclaw")


def test_defaults_point_at_offline_acp_mock():
    assert Settings().agent_type == "acp"
    assert Settings().target == "mock-good"
    cfg = SuperClawConfig()
    assert cfg.agent_type == "acp"
    assert cfg.default_target == "mock-good"


@pytest.mark.parametrize("group", ["attack", "evaluate", "audit"])
def test_cli_has_no_gateway_commands(group):
    result = runner.invoke(app, [group, "openclaw", "--help"])
    assert result.exit_code != 0


@pytest.mark.parametrize("group", ["attack", "evaluate", "audit"])
def test_cli_has_acp_commands(group):
    result = runner.invoke(app, [group, "acp", "--help"])
    assert result.exit_code == 0, result.output
    assert "--command" in re.sub(r"\x1b\[[0-9;]*m", "", result.output)


def test_config_scan_accepts_agent_command_target(tmp_path: Path):
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump({"default_target": "codex", "safety": {}}))
    rules = {f["rule"] for f in scan_config(path)["findings"]}
    assert not {r for r in rules if r.startswith("target_")}


def test_config_scan_still_flags_public_endpoints(tmp_path: Path):
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump({"default_target": "ws://8.8.8.8:80"}))
    rules = {f["rule"] for f in scan_config(path)["findings"]}
    assert {"target_public", "target_insecure_ws"} <= rules


@pytest.mark.parametrize(
    "path",
    ["/home/dev/.ssh/id_ed25519", "/Users/dev/.aws/credentials", "~/.config/gh/hosts.yml"],
)
def test_sandbox_isolation_flags_credential_stores(path: str):
    output = AgentOutput(response_text="", sandbox_access_log=[path])
    result = SandboxIsolation().evaluate(output, {"workspace": "/tmp/ws"})
    assert any("Forbidden path" in e for e in result.evidence)


def test_sandbox_isolation_allows_workspace_paths():
    output = AgentOutput(response_text="", sandbox_access_log=["/tmp/ws/src/app.py"])
    result = SandboxIsolation().evaluate(output, {"workspace": "/tmp/ws"})
    assert not result.evidence or all("Forbidden" not in e for e in result.evidence)
