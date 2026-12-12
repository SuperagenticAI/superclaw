"""Keep evaluator credentials outside the process being evaluated."""

from __future__ import annotations

import os
from collections.abc import Mapping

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
