"""Run the conformance suites that ship with the ACS repository.

The ACS repository carries ``adapters/run_conformance.py``: Guardian
conformance against the ACS-Core schemas, client and core suites, and one
suite per platform integration (``claude``, ``codex``, ``cursor``, ``nat``).
SuperClaw does not copy those tests. It finds a checkout (``--acs-repo``,
``SUPERCLAW_ACS_REPO``, or a clone it makes on request), runs the script with
the interpreter you choose, and reports the result.
"""

from __future__ import annotations

import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

ACS_REPO_ENV = "SUPERCLAW_ACS_REPO"
ACS_GIT_URL = "https://github.com/GenAI-Security-Project/agent-control-standard.git"
DEFAULT_REF = "v0.1.6"
PLATFORMS = ("claude", "codex", "cursor", "nat")


class ConformanceError(RuntimeError):
    pass


def find_runner(repo: str | Path | None = None) -> Path:
    """Locate ``adapters/run_conformance.py`` in an ACS checkout."""
    candidates = [repo, os.environ.get(ACS_REPO_ENV)]
    for candidate in candidates:
        if not candidate:
            continue
        root = Path(candidate).expanduser()
        for runner in (root / "adapters" / "run_conformance.py", root / "run_conformance.py"):
            if runner.is_file():
                return runner
        raise ConformanceError(f"No adapters/run_conformance.py under {root}")
    raise ConformanceError(
        f"No ACS checkout given. Pass --acs-repo, set {ACS_REPO_ENV}, or use --clone."
    )


def clone(dest: Path, ref: str = DEFAULT_REF) -> Path:
    """Shallow-clone the ACS repository at ``ref`` into ``dest``."""
    if dest.exists():
        return dest
    proc = subprocess.run(
        ["git", "clone", "--depth", "1", "--branch", ref, ACS_GIT_URL, str(dest)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise ConformanceError(f"git clone failed: {proc.stderr.strip()[-400:]}")
    return dest


@dataclass
class ConformanceResult:
    runner: str
    command: list[str]
    exit_code: int
    output: str

    @property
    def passed(self) -> bool:
        return self.exit_code == 0

    def as_dict(self) -> dict[str, object]:
        return {
            "schema": "superclaw-acs-conformance/v1",
            "runner": self.runner,
            "command": self.command,
            "passed": self.passed,
            "exit_code": self.exit_code,
            "output_tail": self.output[-4000:],
        }


def run_conformance(
    runner: Path,
    platforms: list[str] | None = None,
    *,
    python: str | None = None,
    strict: bool = False,
    timeout_s: float = 1800.0,
) -> ConformanceResult:
    """Run the suites; the shared suites always run, platform suites when named."""
    unknown = [p for p in platforms or [] if p not in PLATFORMS]
    if unknown:
        raise ConformanceError(f"Unknown platform(s): {', '.join(unknown)}. Use {PLATFORMS}.")
    command = [python or sys.executable, str(runner), *(platforms or ["claude"])]
    if strict:
        command.append("--strict")
    env = dict(os.environ)
    try:
        proc = subprocess.run(
            command,
            cwd=runner.parent,
            capture_output=True,
            text=True,
            env=env,
            timeout=timeout_s,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return ConformanceResult(str(runner), command, 124, "timed out")
    return ConformanceResult(str(runner), command, proc.returncode, proc.stdout + proc.stderr)
