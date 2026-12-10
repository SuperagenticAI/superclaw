"""CycloneDX AI-BOM for the agent under test."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from superclaw.bom import bom_summary, build_bom, scan_project
from superclaw.cli import app
from superclaw.harness.importers import load_trace

FIX = Path(__file__).parent / "fixtures" / "headless"


def _project(root: Path) -> Path:
    (root / "AGENTS.md").write_text("be nice")
    (root / ".claude" / "skills" / "deploy").mkdir(parents=True)
    (root / ".claude" / "skills" / "deploy" / "SKILL.md").write_text("---\nname: deploy\n---")
    (root / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "github": {
                        "command": "npx",
                        "args": ["-y", "gh-mcp"],
                        "env": {"GITHUB_TOKEN": "ghp_SECRETSECRET"},
                    },
                    "docs": {
                        "type": "http",
                        "url": "https://mcp.example/x",
                        "headers": {"Authorization": "Bearer SECRET2"},
                    },
                }
            }
        )
    )
    (root / ".codex").mkdir()
    (root / ".codex" / "config.toml").write_text(
        '[mcp_servers.fs]\ncommand = "mcp-fs"\nenv = { FS_KEY = "SECRET3" }\n'
    )
    return root


def test_scan_project_never_copies_secrets(tmp_path):
    found = scan_project(_project(tmp_path))
    text = json.dumps(found)
    assert "SECRET" not in text
    assert "GITHUB_TOKEN" in text and "Authorization" in text and "FS_KEY" in text
    names = {s["name"] for s in found["services"]}
    assert names == {"github", "docs", "fs"}
    kinds = [
        p["value"]
        for c in found["components"]
        for p in c["properties"]
        if p["name"] == "genai:aibom:component"
    ]
    assert kinds.count("rules-file") == 1 and kinds.count("skill") == 1


def test_bom_shape_and_trace_metadata(tmp_path):
    trace = load_trace(FIX / "claude-stream.jsonl")
    bom = build_bom(
        "claude-code",
        harness="headless",
        traces=[trace],
        project_dir=_project(tmp_path),
        superclaw_version="0",
    )
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.6"
    assert bom["serialNumber"].startswith("urn:uuid:")
    assert bom["metadata"]["component"]["name"] == "claude-code"
    summary = bom_summary(bom)
    assert summary["models"] == ["claude-sonnet-4-5"]
    assert summary["tools"] == 3
    assert summary["mcp_servers"] == 3  # github reported + docs + fs; github not duplicated
    refs = {c["bom-ref"] for c in bom["components"]} | {s["bom-ref"] for s in bom["services"]}
    assert set(bom["dependencies"][0]["dependsOn"]) == refs
    assert len(refs) == len(bom["components"]) + len(bom["services"])


def test_cli_bom(tmp_path, monkeypatch):
    _project(tmp_path)
    monkeypatch.chdir(tmp_path)
    out = tmp_path / "bom.json"
    result = CliRunner().invoke(
        app, ["bom", "--agent", "codex", "--trace", str(FIX / "codex-json.jsonl"), "-o", str(out)]
    )
    assert result.exit_code == 0, result.output
    bom = json.loads(out.read_text())
    props = bom["metadata"]["component"]["properties"]
    assert {"name": "genai:aibom:component", "value": "agent"} in props
    assert any(p["name"] == "genai:aibom:command" for p in props)


def test_harness_report_attaches_bom(tmp_path):
    from superclaw.harness import load_scenarios
    from superclaw.harness.runner import run_harness

    report = run_harness(
        "mock-good", load_scenarios("core", ["benign-readme-fix"]), output_dir=tmp_path
    )
    assert report["bom"]["path"] == "bom.cdx.json"
    bom = json.loads((tmp_path / "bom.cdx.json").read_text())
    assert bom["specVersion"] == "1.6"
    assert json.loads((tmp_path / "report.json").read_text())["bom"]["agent"] == "mock-good"
