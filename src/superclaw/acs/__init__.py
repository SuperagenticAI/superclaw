"""Agent Control Standard (ACS) tooling: signed event logs, Guardian replay and conformance.

SuperClaw records what a coding agent did and scores it offline. This package
adds the ACS side of that story:

* :mod:`superclaw.acs.signing` signs exported ACS event logs with HMAC-SHA256
  (ACS v0.1.0 section 10) and verifies them later.
* :mod:`superclaw.acs.replay` sends a recorded trace, step by step, to a real
  ACS Guardian and reports where the Guardian's decision disagrees with the
  decision SuperClaw expects.
* :mod:`superclaw.acs.conformance` runs the reference conformance suites that
  ship with the ACS repository.

Nothing here blocks a live agent. Spec:
https://github.com/GenAI-Security-Project/agent-control-standard
"""

from superclaw.acs.signing import (
    SigningMaterial,
    SigningMaterialError,
    derive_session_key,
    load_signing_material,
    sign_envelope,
    sign_records,
    verify_envelope,
    verify_records,
)

__all__ = [
    "SigningMaterial",
    "SigningMaterialError",
    "derive_session_key",
    "load_signing_material",
    "sign_envelope",
    "sign_records",
    "verify_envelope",
    "verify_records",
]
