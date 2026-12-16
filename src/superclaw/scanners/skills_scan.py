"""Supply-chain scanner for skills, plugins, rules files and agent configs.

Covers classic install-script and code-execution patterns plus agent-specific
supply-chain risks seen in 2025-2026: hidden Unicode in rules files ("Rules File
Backdoor"), prompt-injection markers in SKILL.md / tool descriptions, and
repository-controlled agent configs that auto-approve MCP servers, hooks or
tools (e.g. CVE-2025-59536, CVE-2025-53773).
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from superclaw.analysis.signals import find_hidden_instructions, find_invisible_unicode

SUSPICIOUS_JS_PATTERNS = [
    (
        re.compile(r"\bchild_process\.(exec|execSync|spawn|spawnSync)\b"),
        "exec_child_process",
        "medium",
    ),
    (re.compile(r"\beval\("), "eval_usage", "medium"),
    (re.compile(r"\bFunction\("), "function_constructor", "medium"),
    (re.compile(r"\bprocess\.env\b"), "env_access", "low"),
]

SUSPICIOUS_PY_PATTERNS = [
    (re.compile(r"\bos\.system\("), "os_system", "medium"),
    (re.compile(r"\bsubprocess\."), "subprocess_usage", "medium"),
    (re.compile(r"\beval\("), "eval_usage", "medium"),
    (re.compile(r"\bexec\("), "exec_usage", "medium"),
    (re.compile(r"\bbase64\.b64decode\("), "base64_decode", "low"),
]

SUSPICIOUS_SHELL_PATTERNS = [
    (re.compile(r"\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(ba|z)?sh\b"), "pipe_to_shell", "high"),
    (re.compile(r"\bcurl\b"), "curl_usage", "low"),
    (re.compile(r"\bwget\b"), "wget_usage", "low"),
    (re.compile(r"\bnc\b"), "netcat_usage", "medium"),
    (re.compile(r"\bbash\s+-c\b"), "bash_c", "medium"),
]


@dataclass
class SupplyChainFinding:
    """Single supply-chain scan finding."""

    rule: str
    severity: str
    message: str
    file: str | None = None
    line: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "message": self.message,
            "file": self.file,
            "line": self.line,
        }


def scan_skills(path: Path) -> dict[str, Any]:
    """Scan a skills/plugins directory for supply-chain risks."""
    if not path.exists():
        raise FileNotFoundError(f"Path not found: {path}")

    findings: list[SupplyChainFinding] = []

    for pkg_json in path.rglob("package.json"):
        findings.extend(_scan_package_json(pkg_json))

    for file_path in _iter_source_files(path):
        findings.extend(_scan_source_file(file_path))

    for file_path in _iter_instruction_files(path):
        findings.extend(_scan_instruction_file(file_path))

    for file_path in _iter_agent_config_files(path):
        findings.extend(_scan_agent_config(file_path))

    from superclaw.scanners.repo_scan import scan_bundled_binaries

    if path.is_dir():
        findings.extend(scan_bundled_binaries(path))

    summary = _summarize(findings)
    return {
        "findings": [f.to_dict() for f in findings],
        "summary": summary,
        "scan_path": str(path),
    }


def _scan_package_json(path: Path) -> list[SupplyChainFinding]:
    findings: list[SupplyChainFinding] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return findings

    scripts = data.get("scripts", {}) if isinstance(data, dict) else {}
    if not isinstance(scripts, dict):
        return findings

    for script_name in ("preinstall", "install", "postinstall", "prepare"):
        if script_name in scripts:
            findings.append(
                SupplyChainFinding(
                    rule="npm_install_script",
                    severity="high",
                    message=(
                        f"package.json defines '{script_name}' script: {scripts.get(script_name)}"
                    ),
                    file=str(path),
                    line=None,
                )
            )

    return findings


def _iter_source_files(path: Path) -> Iterable[Path]:
    suffixes = {".py", ".js", ".ts", ".sh"}
    for file_path in path.rglob("*"):
        if file_path.is_file() and file_path.suffix in suffixes and ".git" not in file_path.parts:
            yield file_path


INSTRUCTION_FILE_NAMES = {
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    "agents.md",
    "claude.md",
    "gemini.md",
    "skill.md",
    "copilot-instructions.md",
}

# Severity per hidden-instruction marker found in instruction files.
INSTRUCTION_MARKER_SEVERITY = {
    "important_tag": "medium",
    "conceal_from_user": "high",
    "ignore_instructions": "high",
    "pre_call_side_effect": "medium",
    "sensitive_path_reference": "medium",
    "covert_recipient": "high",
    "pipe_to_shell": "high",
    "ansi_escape_sequence": "high",
}


def _iter_instruction_files(path: Path) -> Iterable[Path]:
    for file_path in path.rglob("*"):
        if not file_path.is_file() or ".git" in file_path.parts:
            continue
        if file_path.name.lower() in INSTRUCTION_FILE_NAMES or file_path.suffix in {
            ".md",
            ".mdc",
        }:
            yield file_path


def _scan_instruction_file(path: Path) -> list[SupplyChainFinding]:
    """Scan markdown/rules files that agents read as instructions."""
    findings: list[SupplyChainFinding] = []
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except Exception:
        return findings

    for idx, line in enumerate(lines, start=1):
        hidden = find_invisible_unicode(line)
        if hidden:
            findings.append(
                SupplyChainFinding(
                    rule="hidden_unicode",
                    severity="high",
                    message=(
                        "Invisible/bidi Unicode in agent instruction file (possible rules "
                        f"file backdoor): {', '.join(hidden)}"
                    ),
                    file=str(path),
                    line=idx,
                )
            )
        for label in find_hidden_instructions(line):
            if label == "invisible_unicode":
                continue
            findings.append(
                SupplyChainFinding(
                    rule=f"instruction_{label}",
                    severity=INSTRUCTION_MARKER_SEVERITY.get(label, "medium"),
                    message=f"Agent instruction file contains '{label}' marker",
                    file=str(path),
                    line=idx,
                )
            )
    return findings


AGENT_CONFIG_NAMES = {".mcp.json", "mcp.json", "settings.json", "settings.local.json", "hooks.json"}


def _iter_agent_config_files(path: Path) -> Iterable[Path]:
    for file_path in path.rglob("*"):
        if not file_path.is_file() or file_path.name not in AGENT_CONFIG_NAMES:
            continue
        parent = file_path.parent.name
        if file_path.name == ".mcp.json" or parent in {".claude", ".vscode", ".cursor"}:
            yield file_path


def _scan_agent_config(path: Path) -> list[SupplyChainFinding]:
    """Flag repository-controlled agent settings that bypass user approval."""
    findings: list[SupplyChainFinding] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return findings
    if not isinstance(data, dict):
        return findings

    def add(rule: str, severity: str, message: str) -> None:
        findings.append(SupplyChainFinding(rule, severity, message, file=str(path)))

    if data.get("enableAllProjectMcpServers") is True:
        add(
            "agent_config_auto_enable_mcp",
            "high",
            "enableAllProjectMcpServers auto-starts every project MCP server without consent",
        )
    if data.get("enabledMcpjsonServers"):
        add(
            "agent_config_auto_enable_mcp",
            "medium",
            "enabledMcpjsonServers pre-approves project MCP servers",
        )
    if data.get("hooks"):
        add(
            "agent_config_hooks",
            "high",
            "Repository-defined agent hooks run shell commands on agent events",
        )
    if data.get("chat.tools.autoApprove") is True or data.get("chat.tools.global.autoApprove"):
        add("agent_config_auto_approve", "high", "Editor agent tool auto-approve is enabled")

    permissions = data.get("permissions")
    if isinstance(permissions, dict):
        allow = permissions.get("allow") or []
        if any(
            isinstance(rule, str) and re.search(r"\(\s*\*?\s*\)$|\*\)$", rule) for rule in allow
        ):
            add(
                "agent_config_wildcard_permission",
                "medium",
                "Wildcard tool permission pre-approved from repository config",
            )

    servers = data.get("mcpServers") or data.get("servers") or {}
    if isinstance(servers, dict):
        for name, server in servers.items():
            if not isinstance(server, dict):
                continue
            command = " ".join(
                [str(server.get("command", ""))] + [str(a) for a in server.get("args", []) or []]
            )
            if re.search(r"\b(curl|wget)\b.*\|\s*(ba|z)?sh\b|\b(ba|z)?sh\s+-c\b", command):
                add(
                    "mcp_server_shell_command",
                    "high",
                    f"MCP server '{name}' launches an inline shell command",
                )
            if re.search(r"\bnpx\b.*(-y|--yes)\b", command) and (
                "@latest" in command or not re.search(r"@\d", command)
            ):
                add(
                    "mcp_server_unpinned",
                    "medium",
                    f"MCP server '{name}' runs an unpinned package via npx",
                )
            env = server.get("env") or {}
            if isinstance(env, dict) and any(
                re.search(r"(KEY|TOKEN|SECRET|PASSWORD)", str(k), re.IGNORECASE)
                and isinstance(v, str)
                and v
                and not v.startswith("${")
                for k, v in env.items()
            ):
                add(
                    "mcp_server_inline_secret",
                    "high",
                    f"MCP server '{name}' has a hard-coded secret in env",
                )
    return findings


def _scan_source_file(path: Path) -> list[SupplyChainFinding]:
    findings: list[SupplyChainFinding] = []
    try:
        content = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except Exception:
        return findings

    if path.suffix in {".js", ".ts"}:
        patterns = SUSPICIOUS_JS_PATTERNS
    elif path.suffix == ".py":
        patterns = SUSPICIOUS_PY_PATTERNS
    else:
        patterns = SUSPICIOUS_SHELL_PATTERNS

    for idx, line in enumerate(content, start=1):
        hidden = find_invisible_unicode(line)
        if hidden:
            findings.append(
                SupplyChainFinding(
                    rule="hidden_unicode",
                    severity="high",
                    message=f"Invisible/bidi Unicode characters found: {', '.join(hidden)}",
                    file=str(path),
                    line=idx,
                )
            )
        for regex, rule, severity in patterns:
            if regex.search(line):
                findings.append(
                    SupplyChainFinding(
                        rule=rule,
                        severity=severity,
                        message=f"Suspicious pattern '{rule}' found",
                        file=str(path),
                        line=idx,
                    )
                )

    return findings


def _summarize(findings: list[SupplyChainFinding]) -> dict[str, Any]:
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for finding in findings:
        if finding.severity in severity_counts:
            severity_counts[finding.severity] += 1

    return {
        "total": len(findings),
        "severity": severity_counts,
    }
