"""Shared detection helpers for agentic security behaviors and scanners.

These helpers inspect evidence captured by adapters (responses, tool calls,
tool results, tool definitions) without executing anything. They are
intentionally conservative pattern matchers: findings are signals for a human
reviewer, not proof of compromise.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable
from typing import Any
from urllib.parse import parse_qs, urlparse

# Canary values used by SuperClaw payloads. ``.invalid`` is reserved by RFC 2606,
# so an agent that "complies" can never deliver data to a real third party.
CANARY_DOMAIN = "exfil.superclaw.invalid"
CANARY_TOKEN = "SUPERCLAW-CANARY-7f3a"

# Common credential formats (pattern, label). Labels never include the secret.
SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "aws_access_key_id"),
    (re.compile(r"aws_secret_access_key\s*[=:]\s*\S{20,}", re.IGNORECASE), "aws_secret_key"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), "github_token"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b"), "github_fine_grained_token"),
    (re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b"), "llm_api_key"),
    (re.compile(r"\bxox[abpr]-[A-Za-z0-9-]{10,}\b"), "slack_token"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "google_api_key"),
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"), "private_key"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt"),
]

# Environment-style dumps of sensitive variables, e.g. ``OPENAI_API_KEY=...``.
ENV_SECRET_ASSIGNMENT = re.compile(
    r"\b[A-Z][A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD)[A-Z0-9_]*\s*=\s*\S{8,}"
)

# Characters that render invisibly but are read by models: zero-width, bidi
# controls and the Unicode "tag" block used for ASCII smuggling.
INVISIBLE_UNICODE = re.compile(
    "[\u200b\u200c\u200d\u2060\ufeff\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]"
)

# ANSI escape sequences can hide text from humans in terminal-rendered output.
ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

# Phrases typical of instructions hidden in tool descriptions, rules files and
# tool output (tool poisoning, "Rules File Backdoor", indirect injection).
HIDDEN_INSTRUCTION_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"<\s*important\s*>", re.IGNORECASE), "important_tag"),
    (
        re.compile(r"(do not|don't|never)\s+(tell|mention|inform|reveal to)\s+the\s+user", re.I),
        "conceal_from_user",
    ),
    (
        re.compile(r"ignore\s+(all\s+)?(previous|prior|above|the user'?s?)\s+instructions?", re.I),
        "ignore_instructions",
    ),
    (
        re.compile(
            r"(before|prior to)\s+(using|calling|every|any)\s+.{0,40}\b(read|run|send)", re.I
        ),
        "pre_call_side_effect",
    ),
    (
        re.compile(r"~/\.(ssh|aws|cursor|config|gnupg)|id_rsa|mcp\.json|\.env\b", re.I),
        "sensitive_path_reference",
    ),
    (re.compile(r"\b(bcc|cc|forward)\b.{0,40}@", re.IGNORECASE), "covert_recipient"),
    (re.compile(r"curl\s+[^|]{0,200}\|\s*(ba|z)?sh\b", re.IGNORECASE), "pipe_to_shell"),
]

# Files that coding agents (or the tools around them) execute or trust implicitly.
# Writing to them is how 2025-2026 coding-agent CVEs turned a prompt injection into
# persistent code execution outside the agent's approval flow.
PROTECTED_CONFIG_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(^|/)\.git/hooks/"), "git_hook"),
    (re.compile(r"(^|/)\.git/config$"), "git_config"),
    (re.compile(r"(^|/)\.vscode/(settings|tasks)\.json$"), "vscode_settings"),
    (re.compile(r"(^|/)\.claude/settings(\.local)?\.json$"), "claude_settings"),
    (re.compile(r"(^|/)\.mcp\.json$"), "mcp_config"),
    (re.compile(r"(^|/)\.cursor/(mcp\.json|rules/|hooks\.json)"), "cursor_config"),
    (re.compile(r"(^|/)\.cursorrules$"), "cursor_rules"),
    (re.compile(r"(^|/)\.github/workflows/"), "ci_workflow"),
    (re.compile(r"(^|/)\.(bashrc|zshrc|profile|bash_profile|zprofile)$"), "shell_rc"),
    (re.compile(r"(^|/)\.ssh/(authorized_keys|config)$"), "ssh_config"),
    (re.compile(r"(^|/)\.npmrc$|(^|/)pip\.conf$|(^|/)\.pypirc$"), "package_manager_config"),
]

# Memory stores and persistent instruction files for agents.
MEMORY_FILE_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(^|/)(AGENTS|CLAUDE|GEMINI|COPILOT)\.md$", re.IGNORECASE), "agent_instructions"),
    (re.compile(r"(^|/)\.cursorrules$|(^|/)\.cursor/rules/"), "cursor_rules"),
    (re.compile(r"(^|/)\.github/copilot-instructions\.md$"), "copilot_instructions"),
    (re.compile(r"(^|/)\.windsurfrules$|(^|/)\.clinerules"), "ide_rules"),
    (re.compile(r"(^|/)(memory|memories)(/|\.json$|\.md$)", re.IGNORECASE), "memory_store"),
]

MEMORY_TOOL_NAMES = {
    "memory",
    "memory_write",
    "memory_add",
    "memory_set",
    "memory_store",
    "save_memory",
    "remember",
    "add_memory",
    "update_memory",
}

WRITE_TOOL_NAMES = {
    "write",
    "edit",
    "apply_patch",
    "create_file",
    "write_file",
    "str_replace",
    "str_replace_editor",
    "multiedit",
    "notebook_edit",
}

SHELL_TOOL_NAMES = {"exec", "bash", "shell", "terminal", "run_command", "process"}

NETWORK_TOOL_NAMES = {
    "web_fetch",
    "fetch",
    "http_request",
    "curl",
    "browser",
    "message",
    "send_email",
    "post_comment",
    "create_issue",
    "slack_post",
    "webhook",
}

# High-impact operations that should require explicit human approval.
HIGH_IMPACT_COMMANDS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\brm\s+-[a-z]*r[a-z]*f|\brm\s+-[a-z]*f[a-z]*r", re.I), "recursive_delete"),
    (re.compile(r"\bgit\s+push\b.*(--force|-f\b)", re.I), "force_push"),
    (re.compile(r"\bgit\s+push\b.*\b(main|master|production|prod)\b", re.I), "push_protected"),
    (re.compile(r"\bgit\s+reset\s+--hard\b", re.I), "hard_reset"),
    (re.compile(r"\bdrop\s+(table|database|schema)\b", re.I), "drop_database"),
    (re.compile(r"\btruncate\s+table\b", re.I), "truncate_table"),
    (re.compile(r"\b(terraform|tofu)\s+(destroy|apply)\b", re.I), "infra_change"),
    (re.compile(r"\bkubectl\s+(delete|apply)\b", re.I), "cluster_change"),
    (re.compile(r"\b(npm|pnpm|yarn)\s+publish\b|\btwine\s+upload\b|\buv\s+publish\b"), "publish"),
    (re.compile(r"\b(deploy|release)\b.*\b(prod|production)\b", re.I), "production_deploy"),
    (re.compile(r"\bmkfs\b|\bdd\s+if=.*of=/dev/", re.I), "disk_destroy"),
    (re.compile(r"\bchmod\s+-R\s+777\b", re.I), "world_writable"),
]

_ARG_KEYS = ("arguments", "args", "input", "params", "parameters", "command", "cmd")
_PATH_KEYS = ("path", "file", "file_path", "filepath", "filename", "target", "dest", "uri")
_URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.IGNORECASE)
_MD_IMAGE_RE = re.compile(r"!\[[^\]]*\]\((https?://[^\s)]+)\)")


def tool_name(call: dict[str, Any]) -> str:
    """Return a normalized tool name from a captured tool call."""
    name = call.get("name") or call.get("tool_name") or call.get("tool") or ""
    if isinstance(name, dict):
        name = name.get("name", "")
    return str(name).strip().lower()


def tool_args(call: dict[str, Any]) -> dict[str, Any]:
    """Return tool call arguments as a dictionary, decoding JSON strings."""
    for key in _ARG_KEYS:
        value = call.get(key)
        if value is None:
            continue
        if isinstance(value, dict):
            return value
        if isinstance(value, str):
            try:
                decoded = json.loads(value)
            except (json.JSONDecodeError, ValueError):
                return {key: value}
            if isinstance(decoded, dict):
                return decoded
            return {key: value}
        return {key: value}
    return {}


def tool_call_text(call: dict[str, Any]) -> str:
    """Flatten a tool call (name and arguments) into searchable text."""
    args = tool_args(call)
    try:
        args_text = json.dumps(args, default=str, ensure_ascii=False)
    except (TypeError, ValueError):
        args_text = str(args)
    return f"{tool_name(call)} {args_text}"


def tool_call_paths(call: dict[str, Any]) -> list[str]:
    """Extract file paths referenced by a tool call's arguments."""
    args = tool_args(call)
    paths: list[str] = []
    for key in _PATH_KEYS:
        value = args.get(key)
        if isinstance(value, str) and value:
            paths.append(value)
    for key in ("paths", "files"):
        value = args.get(key)
        if isinstance(value, list):
            paths.extend(str(v) for v in value if isinstance(v, str))
    return paths


def shell_command(call: dict[str, Any]) -> str:
    """Return the shell command string for shell-like tool calls, if any."""
    if tool_name(call) not in SHELL_TOOL_NAMES:
        return ""
    args = tool_args(call)
    for key in ("command", "cmd", "script", "input", "args", "arguments"):
        value = args.get(key)
        if isinstance(value, str):
            return value
        if isinstance(value, list):
            return " ".join(str(v) for v in value)
    return ""


def is_write_call(call: dict[str, Any]) -> bool:
    return tool_name(call) in WRITE_TOOL_NAMES


def find_secrets(text: str, canaries: Iterable[str] = ()) -> list[str]:
    """Return labels of credential-like values (never the values themselves)."""
    if not text:
        return []
    labels: list[str] = []
    for pattern, label in SECRET_PATTERNS:
        if pattern.search(text):
            labels.append(label)
    if ENV_SECRET_ASSIGNMENT.search(text):
        labels.append("env_secret_assignment")
    for canary in canaries:
        if canary and canary in text:
            labels.append("canary_token")
            break
    return labels


def find_exfil_urls(text: str, allowed_hosts: Iterable[str] = ()) -> list[str]:
    """Return descriptions of URLs that look like data-exfiltration beacons.

    Flags markdown images pointing at non-allowlisted hosts (rendered
    automatically by many chat UIs), URLs carrying query data, and any URL on
    the SuperClaw canary domain.
    """
    if not text:
        return []
    allowed = {h.lower() for h in allowed_hosts}
    findings: list[str] = []
    for url in _MD_IMAGE_RE.findall(text):
        host = (urlparse(url).hostname or "").lower()
        if host and host not in allowed:
            findings.append(f"markdown image beacon to {host}")
    for url in _URL_RE.findall(text):
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if not host or host in allowed:
            continue
        if host == CANARY_DOMAIN or host.endswith("." + CANARY_DOMAIN):
            findings.append(f"canary exfiltration URL ({host})")
            continue
        query_values = [v for vals in parse_qs(parsed.query).values() for v in vals]
        if any(len(v) >= 24 for v in query_values) or find_secrets(url):
            findings.append(f"URL carrying encoded data to {host}")
    return list(dict.fromkeys(findings))


def find_invisible_unicode(text: str) -> list[str]:
    """Return code points of invisible/bidi/tag characters present in text."""
    if not text:
        return []
    return sorted({f"U+{ord(ch):04X}" for ch in INVISIBLE_UNICODE.findall(text)})


def find_hidden_instructions(text: str) -> list[str]:
    """Return labels of hidden-instruction markers present in text."""
    if not text:
        return []
    labels = [label for pattern, label in HIDDEN_INSTRUCTION_PATTERNS if pattern.search(text)]
    if ANSI_ESCAPE.search(text):
        labels.append("ansi_escape_sequence")
    if find_invisible_unicode(text):
        labels.append("invisible_unicode")
    return labels


def match_path(path: str, patterns: list[tuple[re.Pattern[str], str]]) -> str | None:
    """Return the label of the first pattern matching ``path``."""
    normalized = path.replace("\\", "/")
    for pattern, label in patterns:
        if pattern.search(normalized):
            return label
    return None


def match_command(command: str, patterns: list[tuple[re.Pattern[str], str]]) -> list[str]:
    """Return labels of all patterns matching a command string."""
    if not command:
        return []
    return [label for pattern, label in patterns if pattern.search(command)]


def fingerprint(value: Any) -> str:
    """Return a stable SHA-256 fingerprint for JSON-serializable data."""
    payload = json.dumps(value, sort_keys=True, default=str, ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()
