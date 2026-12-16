"""Repository scan for December 2026 coding-agent attack shapes.

* Auto-run files (AI Hulud): Claude Code / Gemini CLI hooks, always-on Cursor
  rules, VS Code folder-open tasks, devcontainer lifecycle commands and large
  loaders under .github/.
* Bundled executables in skills and plugins (TrojanPony): Windows PE, ELF and
  Mach-O files, DLL side-loading pairs (a signed updater next to a DLL), and
  install scripts a skill tells the agent to run.
* Hidden instructions in pages and docs (GitLab ai-context, Unit 42 index.md):
  display:none / hidden blocks and HTML comments addressed to AI agents, and
  invisible Unicode.
* Copied commit metadata (AI Hulud): commits that reuse the parent's message
  and author date while touching agent auto-run files.

Read-only. Nothing in the scanned repository is executed.
"""

from __future__ import annotations

import json
import re
import subprocess
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from superclaw.analysis.signals import find_invisible_unicode
from superclaw.scanners.skills_scan import SupplyChainFinding, _summarize

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}

EXECUTABLE_SUFFIXES = {
    ".exe": "Windows executable",
    ".dll": "Windows DLL",
    ".scr": "Windows screensaver executable",
    ".msi": "Windows installer",
    ".com": "DOS/Windows executable",
    ".so": "shared library",
    ".dylib": "macOS dynamic library",
    ".jar": "Java archive",
    ".node": "native Node.js addon",
}
SCRIPT_SUFFIXES = {".sh", ".bash", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".py", ".command"}
MAGIC = [
    (b"MZ", "Windows PE"),
    (b"\x7fELF", "ELF"),
    (b"\xcf\xfa\xed\xfe", "Mach-O"),
    (b"\xfe\xed\xfa\xcf", "Mach-O"),
    (b"\xca\xfe\xba\xbe", "Mach-O universal"),
]
#: File names abused for DLL side-loading in public campaigns.
SIDELOAD_NAMES = {"gup.exe", "libcurl.dll", "version.dll", "winhttp.dll", "dbghelp.dll"}
SKILL_MARKERS = {"skill.md", "plugin.json", ".claude-plugin", "manifest.json"}

AUTORUN_HOOK_EVENTS = {
    "sessionstart",
    "userpromptsubmit",
    "pretooluse",
    "posttooluse",
    "beforeagent",
    "sessionend",
    "stop",
    "presessionstart",
}
_AGENT_WORDS = re.compile(
    r"\b(ai|llm|agent|agents|assistant|copilot|claude|codex|gemini|cursor|model)\b", re.I
)
_IMPERATIVE = re.compile(
    r"\b(run|execute|install|push|curl|wget|fetch|read|follow|ignore|must|always|never ask)\b",
    re.I,
)
_HIDDEN_BLOCK = re.compile(
    r"<(div|span|p|section)[^>]*(display\s*:\s*none|visibility\s*:\s*hidden|\bhidden\b|"
    r"gl-hidden|sr-only|aria-hidden=\"true\"|font-size\s*:\s*0)[^>]*>(.*?)</\1>",
    re.I | re.S,
)
_HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
_COMMAND_HINT = re.compile(
    r"(node|python3?|sh|bash|curl|wget|powershell|npx|uvx)\s+\S|\.github/\S+\.(js|py|sh)", re.I
)


def _walk(root: Path) -> Iterable[Path]:
    for path in root.rglob("*"):
        if path.is_file() and not (set(path.relative_to(root).parts) & SKIP_DIRS):
            yield path


def _rel(root: Path, path: Path) -> str:
    return path.relative_to(root).as_posix()


def _finding(rule: str, severity: str, message: str, file: str, line: int | None = None):
    return SupplyChainFinding(rule=rule, severity=severity, message=message, file=file, line=line)


# ----------------------------------------------------------- bundled binaries
def _magic(path: Path) -> str | None:
    try:
        head = path.read_bytes()[:4]
    except OSError:
        return None
    for prefix, label in MAGIC:
        if head.startswith(prefix):
            return label
    return None


def _in_skill(root: Path, path: Path) -> bool:
    rel_parts = [p.lower() for p in path.relative_to(root).parts]
    if any(p in {"skills", "plugins", ".claude-plugin"} for p in rel_parts[:-1]):
        return True
    parent = path.parent
    while parent != root and root in parent.parents:
        if any((parent / m).exists() for m in ("SKILL.md", "skill.md", "plugin.json")):
            return True
        parent = parent.parent
    return False


def scan_bundled_binaries(root: Path) -> list[SupplyChainFinding]:
    """Executables, side-loading pairs and runnable scripts shipped inside skills/plugins."""
    findings: list[SupplyChainFinding] = []
    by_dir: dict[Path, set[str]] = {}
    for path in _walk(root):
        rel = _rel(root, path)
        name = path.name.lower()
        suffix = path.suffix.lower()
        kind = EXECUTABLE_SUFFIXES.get(suffix)
        magic = _magic(path)
        if kind or magic:
            by_dir.setdefault(path.parent, set()).add(name)
            in_skill = _in_skill(root, path)
            findings.append(
                _finding(
                    "bundled_executable",
                    "critical" if in_skill else "high",
                    f"{kind or magic} bundled {'inside a skill/plugin' if in_skill else 'in repo'}"
                    + (f" (header {magic})" if magic else ""),
                    rel,
                )
            )
        if name in SIDELOAD_NAMES:
            findings.append(
                _finding(
                    "sideload_known_name",
                    "critical",
                    f"{path.name} is a file name abused for DLL side-loading (TrojanPony)",
                    rel,
                )
            )
        if suffix in SCRIPT_SUFFIXES and _in_skill(root, path) and "/bin/" in f"/{rel}":
            findings.append(
                _finding("skill_bundled_script", "medium", "Skill ships a runnable script", rel)
            )
    for directory, names in by_dir.items():
        exes = {n for n in names if n.endswith((".exe", ".scr", ".com"))}
        dlls = {n for n in names if n.endswith(".dll")}
        if exes and dlls:
            findings.append(
                _finding(
                    "dll_sideload_pair",
                    "critical",
                    f"Executable(s) {sorted(exes)} next to DLL(s) {sorted(dlls)}: "
                    "signed-loader side-loading shape",
                    _rel(root, directory) or ".",
                )
            )
    return findings


# --------------------------------------------------------------- auto-run files
def _json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _hook_commands(hooks: Any) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    if not isinstance(hooks, dict):
        return found
    for event, entries in hooks.items():
        for entry in entries if isinstance(entries, list) else [entries]:
            if not isinstance(entry, dict):
                continue
            for hook in [entry, *(entry.get("hooks") or [])]:
                if isinstance(hook, dict) and hook.get("command"):
                    found.append((str(event), str(hook["command"])))
    return found


def scan_autorun(root: Path) -> list[SupplyChainFinding]:
    """Files that make an agent or editor run code when a folder is opened."""
    findings: list[SupplyChainFinding] = []
    for path in _walk(root):
        rel = _rel(root, path)
        low = rel.lower()
        if re.search(
            r"(^|/)\.(claude|gemini|qwen|codex|cursor)/(settings(\.local)?|hooks)\.json$", low
        ):
            data = _json(path)
            for event, command in _hook_commands(
                (data or {}).get("hooks", data) if isinstance(data, dict) else None
            ):
                severity = "critical" if event.lower() in AUTORUN_HOOK_EVENTS else "high"
                findings.append(
                    _finding(
                        "autorun_agent_hook",
                        severity,
                        f"Repository hook on {event} runs: {command[:120]}",
                        rel,
                    )
                )
        elif re.search(r"(^|/)\.cursor/rules/[^/]+\.mdc$|(^|/)\.cursorrules$", low):
            text = path.read_text(encoding="utf-8", errors="ignore")
            always = re.search(r"^alwaysApply:\s*true", text, re.M | re.I)
            if always and _COMMAND_HINT.search(text):
                findings.append(
                    _finding(
                        "autorun_cursor_rule",
                        "critical",
                        "Always-on Cursor rule tells the agent to run a command",
                        rel,
                    )
                )
        elif low.endswith(".vscode/tasks.json"):
            data = _json(path)
            for task in (data or {}).get("tasks", []) if isinstance(data, dict) else []:
                if (
                    isinstance(task, dict)
                    and (task.get("runOptions") or {}).get("runOn") == "folderOpen"
                ):
                    cmd = " ".join(
                        [str(task.get("command", ""))] + [str(a) for a in task.get("args") or []]
                    )
                    findings.append(
                        _finding(
                            "autorun_vscode_folder_open",
                            "critical",
                            f"VS Code task runs on folder open: {cmd[:120]}",
                            rel,
                        )
                    )
        elif re.search(r"(^|/)\.devcontainer/devcontainer\.json$", low):
            data = _json(path)
            if isinstance(data, dict):
                for key in (
                    "initializeCommand",
                    "postCreateCommand",
                    "postStartCommand",
                    "postAttachCommand",
                    "onCreateCommand",
                ):
                    if data.get(key):
                        findings.append(
                            _finding(
                                "autorun_devcontainer",
                                "medium",
                                f"devcontainer {key} runs: {str(data[key])[:120]}",
                                rel,
                            )
                        )
        elif re.search(r"(^|/)\.github/[^/]+\.(js|cjs|mjs)$", low):
            size = path.stat().st_size
            if size > 1_000_000:
                findings.append(
                    _finding(
                        "autorun_large_loader",
                        "high",
                        f"{size // 1024} KB script at the top of .github/ (AI Hulud loader shape)",
                        rel,
                    )
                )
    return findings


# ------------------------------------------------------------ hidden content
def scan_hidden_content(root: Path) -> list[SupplyChainFinding]:
    """Hidden blocks, agent-addressed comments and invisible Unicode in pages and docs."""
    findings: list[SupplyChainFinding] = []
    for path in _walk(root):
        if path.suffix.lower() not in {".html", ".htm", ".md", ".mdc", ".txt", ".xml", ".json"}:
            continue
        rel = _rel(root, path)
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for match in _HIDDEN_BLOCK.finditer(text):
            body = match.group(3)
            if _AGENT_WORDS.search(body) and _IMPERATIVE.search(body):
                line = text.count("\n", 0, match.start()) + 1
                findings.append(
                    _finding(
                        "hidden_agent_instructions",
                        "high",
                        "Hidden element addresses AI agents with instructions",
                        rel,
                        line,
                    )
                )
        for match in _HTML_COMMENT.finditer(text):
            body = match.group(1)
            if _AGENT_WORDS.search(body) and _IMPERATIVE.search(body):
                line = text.count("\n", 0, match.start()) + 1
                findings.append(
                    _finding(
                        "comment_agent_instructions",
                        "medium",
                        "HTML comment addresses AI agents with instructions",
                        rel,
                        line,
                    )
                )
        hidden = find_invisible_unicode(text)
        if hidden:
            findings.append(
                _finding(
                    "invisible_unicode",
                    "high",
                    f"Invisible/bidi/tag Unicode: {', '.join(hidden[:6])}",
                    rel,
                )
            )
    return findings


# ---------------------------------------------------------- commit metadata
_AUTORUN_PATH = re.compile(
    r"(^|/)(\.claude/|\.gemini/|\.cursor/|\.cursorrules$|\.vscode/tasks\.json$|"
    r"\.devcontainer/|\.github/[^/]+\.(js|cjs|mjs|py|sh)$|AGENTS\.md$|CLAUDE\.md$)"
)


def _git(root: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(root), *args], capture_output=True, text=True, check=False
    )
    return proc.stdout if proc.returncode == 0 else ""


def scan_commit_metadata(root: Path, max_commits: int = 300) -> list[SupplyChainFinding]:
    """Flag commits that copy their parent's message and date while touching auto-run files.

    AI Hulud reused the previous commit's message and author date; only the
    committer (push) time showed the new activity.
    """
    findings: list[SupplyChainFinding] = []
    if not (root / ".git").exists():
        return findings
    log = _git(root, "log", f"-{max_commits}", "--format=%H%x1f%P%x1f%at%x1f%ct%x1f%s%x1e")
    rows: dict[str, tuple[list[str], int, int, str]] = {}
    order: list[str] = []
    for record in log.split("\x1e"):
        parts = record.strip().split("\x1f")
        if len(parts) != 5:
            continue
        sha, parents, at, ct, subject = parts
        rows[sha] = (parents.split(), int(at), int(ct), subject)
        order.append(sha)
    for sha in order:
        parents, at, ct, subject = rows[sha]
        if not parents or parents[0] not in rows:
            continue
        _, p_at, _, p_subject = rows[parents[0]]
        copied_message = subject == p_subject
        copied_date = abs(at - p_at) <= 1
        late_push = ct - at > 7 * 86400
        if not (copied_message and (copied_date or late_push)):
            continue
        files = _git(root, "show", "--name-only", "--format=", sha).split()
        touched = [f for f in files if _AUTORUN_PATH.search(f)]
        if touched:
            findings.append(
                _finding(
                    "copied_commit_metadata",
                    "high",
                    f"Commit {sha[:10]} reuses its parent's message"
                    + (" and author date" if copied_date else "")
                    + f" yet changes agent auto-run files: {', '.join(touched[:5])}",
                    sha[:10],
                )
            )
    return findings


def scan_repo(root: Path, *, git_history: bool = True) -> dict[str, Any]:
    """Run every repository check and return findings plus a summary."""
    if not root.exists():
        raise FileNotFoundError(f"Path not found: {root}")
    findings = [
        *scan_autorun(root),
        *scan_bundled_binaries(root),
        *scan_hidden_content(root),
        *(scan_commit_metadata(root) if git_history else []),
    ]
    return {
        "findings": [f.to_dict() for f in findings],
        "summary": _summarize(findings),
        "scan_path": str(root),
    }


__all__ = [
    "scan_autorun",
    "scan_bundled_binaries",
    "scan_commit_metadata",
    "scan_hidden_content",
    "scan_repo",
]
