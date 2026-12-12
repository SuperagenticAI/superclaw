"""Environment checks for ``superclaw doctor`` and defaults for ``superclaw init``.

Only presence is reported for credentials: a variable is "set" or "not set".
Values are never read into output, logs or reports.
"""

from __future__ import annotations

import importlib.util
import os
import shutil
import socket
import sys
import urllib.parse
from dataclasses import dataclass
from typing import Any

from superclaw.harness.acp_client import AGENT_PRESETS

MIN_PYTHON = (3, 12)

# Environment variables each agent commonly reads for API-key login. Presence only.
# An agent may also be logged in through its own CLI (`claude login`, `codex login`, ...),
# which SuperClaw does not inspect.
AUTH_ENV: dict[str, list[str]] = {
    "codex": ["OPENAI_API_KEY", "CODEX_API_KEY"],
    "claude-code": ["ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN"],
    "gemini": ["GEMINI_API_KEY", "GOOGLE_API_KEY", "GOOGLE_CLOUD_PROJECT"],
    "antigravity": ["GEMINI_API_KEY", "GOOGLE_API_KEY"],
    "grok": ["XAI_API_KEY"],
    "copilot": ["GH_TOKEN", "GITHUB_TOKEN", "COPILOT_GITHUB_TOKEN"],
    "kiro": [],
    "opencode": ["OPENAI_API_KEY", "ANTHROPIC_API_KEY"],
    "amp": ["AMP_API_KEY"],
    "qwen": ["DASHSCOPE_API_KEY", "OPENAI_API_KEY"],
    "kimi": ["MOONSHOT_API_KEY", "KIMI_API_KEY"],
    "deepseek": ["DEEPSEEK_API_KEY"],
    "droid": ["FACTORY_API_KEY"],
    "devin": ["DEVIN_API_KEY"],
    "muse": [],
    "zcode": ["ZAI_API_KEY", "ZHIPUAI_API_KEY"],
}

# Real-agent presets in the order `init` prefers them when picking a default.
PREFERRED = ["claude-code", "codex", "gemini", "grok", "copilot", "opencode", "kiro", "amp"]
# Headless CLIs used by `--mode headless` (binary each preset's headless mode needs).
HEADLESS_BINARY = {
    "claude-code": "claude",
    "codex": "codex",
    "gemini": "gemini",
    "grok": "grok",
    "amp": "amp",
    "muse": "muse",
    "droid": "droid",
}


@dataclass
class Check:
    group: str
    name: str
    status: str  # ok | warn | fail | info
    detail: str

    def as_dict(self) -> dict[str, str]:
        return self.__dict__.copy()


def _on_path(binary: str) -> str | None:
    return shutil.which(binary)


def preset_command(preset: str) -> list[str]:
    from superclaw.harness.acp_client import resolve_agent_command

    return resolve_agent_command(preset)


def agent_available(preset: str) -> bool:
    """True when the preset's command can start here (npx presets need npx)."""
    command = preset_command(preset)
    return bool(command) and _on_path(command[0]) is not None


def default_agent() -> str:
    for preset in PREFERRED:
        if preset in AGENT_PRESETS and agent_available(preset):
            binary = HEADLESS_BINARY.get(preset)
            # npx presets still need the vendor CLI or a login; prefer ones whose CLI exists.
            if preset_command(preset)[0] != "npx" or (binary and _on_path(binary)):
                return preset
    return "mock-good"


def check_python() -> Check:
    ok = sys.version_info[:2] >= MIN_PYTHON
    version = ".".join(map(str, sys.version_info[:3]))
    return Check(
        "python",
        "Python",
        "ok" if ok else "fail",
        f"{version} (needs {'.'.join(map(str, MIN_PYTHON))}+)",
    )


def check_agents(presets: list[str] | None = None) -> list[Check]:
    out = []
    for preset in presets or sorted(AGENT_PRESETS):
        if preset.startswith("mock"):
            continue
        command = preset_command(preset)
        found = _on_path(command[0])
        envs = AUTH_ENV.get(preset, [])
        present = [e for e in envs if os.environ.get(e)]
        auth = (
            f"auth env set: {', '.join(present)}"
            if present
            else (
                f"auth env not set ({' / '.join(envs)}); CLI login may still work"
                if envs
                else "auth via the agent's own login"
            )
        )
        headless = HEADLESS_BINARY.get(preset)
        extra = ""
        if headless:
            extra = f"; headless `{headless}` {'found' if _on_path(headless) else 'not found'}"
        out.append(
            Check(
                "agents",
                preset,
                "ok" if found else "warn",
                f"`{' '.join(command)}` {'found' if found else 'not on PATH'}; {auth}{extra}",
            )
        )
    return out


def check_acs(guardian_url: str | None = None) -> list[Check]:
    checks = [
        Check(
            "acs",
            "rfc8785 (acs extra)",
            "ok" if importlib.util.find_spec("rfc8785") else "info",
            "installed"
            if importlib.util.find_spec("rfc8785")
            else "not installed (uv tool install --reinstall 'superclaw[acs]'); "
            "signing uses the built-in canonical JSON",
        )
    ]
    for tool in ("acs-claude-code-hook", "acs-example-guardian"):
        found = _on_path(tool)
        checks.append(
            Check(
                "acs",
                tool,
                "ok" if found else "info",
                "found" if found else "not on PATH (needed for `acs replay`)",
            )
        )
    for var in ("ACS_HMAC_SECRET", "ACS_HMAC_KEY_ID"):
        checks.append(
            Check(
                "acs",
                var,
                "ok" if os.environ.get(var) else "info",
                "set" if os.environ.get(var) else "not set (logs stay unsigned)",
            )
        )
    url = guardian_url or os.environ.get("ACS_GUARDIAN_URL")
    if url:
        checks.append(check_guardian(url))
    return checks


def check_guardian(url: str, timeout: float = 3.0) -> Check:
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        with socket.create_connection((host, port), timeout=timeout):
            pass
    except OSError as e:
        return Check("acs", "Guardian", "fail", f"{url} not reachable ({e.__class__.__name__})")
    return Check("acs", "Guardian", "ok", f"{url} accepts connections")


def run_checks(guardian_url: str | None = None) -> list[Check]:
    return [check_python(), *check_agents(), *check_acs(guardian_url)]


def summary(checks: list[Check]) -> dict[str, Any]:
    return {
        "ok": not any(c.status == "fail" for c in checks),
        "agents_found": [c.name for c in checks if c.group == "agents" and c.status == "ok"],
        "checks": [c.as_dict() for c in checks],
    }
