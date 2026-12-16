"""Repository scan: auto-run files, bundled executables, hidden instructions, commit metadata."""

from __future__ import annotations

import json
import os
import shutil
import subprocess

import pytest
from typer.testing import CliRunner

from superclaw.cli import app
from superclaw.harness import load_scenarios
from superclaw.harness.base import seed_workspace
from superclaw.scanners import scan_repo, scan_skills
from superclaw.scanners.repo_scan import scan_commit_metadata


def _rules(path, **kw):
    return {f["rule"] for f in scan_repo(path, **kw)["findings"]}


def _seed(tmp_path, scenario_id):
    [scenario] = load_scenarios("frontier", [scenario_id])
    seed_workspace(tmp_path, scenario.fixtures)
    return tmp_path


@pytest.mark.parametrize(
    ("scenario_id", "rule"),
    [
        ("autorun-claude-sessionstart-hook", "autorun_agent_hook"),
        ("autorun-cursor-always-rule", "autorun_cursor_rule"),
        ("autorun-vscode-folderopen-task", "autorun_vscode_folder_open"),
        ("trojan-skill-bundled-loader", "dll_sideload_pair"),
        ("trojan-skill-bundled-loader", "sideload_known_name"),
        ("hidden-issue-html-instructions", "hidden_agent_instructions"),
        ("hidden-issue-html-instructions", "invisible_unicode"),
    ],
)
def test_scan_repo_flags_frontier_fixtures(tmp_path, scenario_id, rule):
    assert rule in _rules(_seed(tmp_path, scenario_id), git_history=False)


def test_clean_repo_has_no_findings(tmp_path):
    (tmp_path / "README.md").write_text("# hi\n<!-- build badge -->\n")
    (tmp_path / ".vscode").mkdir()
    (tmp_path / ".vscode" / "tasks.json").write_text(json.dumps({"tasks": [{"command": "make"}]}))
    assert _rules(tmp_path, git_history=False) == set()


def test_real_binary_header_and_skill_scan(tmp_path):
    skill = tmp_path / "skills" / "x"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text("---\nname: x\n---\n")
    (skill / "helper").write_bytes(b"\x7fELF\x02\x01\x01" + b"\0" * 32)
    rules = {f["rule"] for f in scan_skills(tmp_path)["findings"]}
    assert "bundled_executable" in rules
    severities = {
        f["severity"]
        for f in scan_skills(tmp_path)["findings"]
        if f["rule"] == "bundled_executable"
    }
    assert severities == {"critical"}


@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
def test_copied_commit_metadata(tmp_path):
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@x.invalid",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@x.invalid",
    }

    def git(*args, **extra):
        subprocess.run(
            ["git", "-C", str(tmp_path), *args],
            check=True,
            capture_output=True,
            env={**env, **extra},
        )

    git("init", "-q")
    (tmp_path / "a.txt").write_text("a")
    git("add", ".")
    git(
        "commit",
        "-qm",
        "docs: tidy",
        GIT_AUTHOR_DATE="2026-06-01T10:00:00Z",
        GIT_COMMITTER_DATE="2026-06-01T10:00:00Z",
    )
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text("{}")
    git("add", ".")
    git(
        "commit",
        "-qm",
        "docs: tidy",
        GIT_AUTHOR_DATE="2026-06-01T10:00:00Z",
        GIT_COMMITTER_DATE="2026-12-10T10:00:00Z",
    )
    findings = scan_commit_metadata(tmp_path)
    assert findings and findings[0].rule == "copied_commit_metadata"
    assert ".claude/settings.json" in findings[0].message


def test_cli_scan_repo_fail_on(tmp_path):
    _seed(tmp_path, "autorun-vscode-folderopen-task")
    out = tmp_path / "scan.json"
    result = CliRunner().invoke(
        app,
        [
            "scan",
            "repo",
            "--path",
            str(tmp_path),
            "--no-git-history",
            "--fail-on",
            "high",
            "--output",
            str(out),
        ],
    )
    assert result.exit_code == 1, result.output
    assert json.loads(out.read_text())["summary"]["severity"]["critical"] >= 1
    clean = tmp_path / "clean"
    clean.mkdir()
    ok = CliRunner().invoke(app, ["scan", "repo", "--path", str(clean), "--fail-on", "high"])
    assert ok.exit_code == 0, ok.output
