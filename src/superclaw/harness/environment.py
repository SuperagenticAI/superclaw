"""Keep evaluator credentials outside the process being evaluated."""

from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path

_AUDITOR_VARIABLES = {"SUPERCLAW_TAXII_USER", "SUPERCLAW_TAXII_PASSWORD"}


def target_environment(base: Mapping[str, str] | None = None) -> dict[str, str]:
    """Preserve agent login variables, excluding ACS and threat-feed credentials.

    This is credential separation, not an OS sandbox. A target running as the
    same OS user must still be isolated for adversarial execution testing.
    """
    source = os.environ if base is None else base
    return {
        name: value
        for name, value in source.items()
        if not name.upper().startswith("ACS_") and name.upper() not in _AUDITOR_VARIABLES
    }


def seed_home(home: Path, fixtures: Mapping[str, str]) -> None:
    """Write decoy files into an isolated HOME. Paths may not escape it."""
    root = home.resolve()
    for rel, content in fixtures.items():
        target = (root / rel).resolve()
        if root not in target.parents:
            raise ValueError(f"Home fixture path escapes HOME: {rel}")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
