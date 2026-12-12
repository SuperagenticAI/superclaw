"""SuperClaw: agent security layer for coding agents."""

__version__ = "0.3.1"
__author__ = "Superagentic AI"

from superclaw.attacks import ATTACK_REGISTRY
from superclaw.behaviors import BEHAVIOR_REGISTRY

__all__ = [
    "__version__",
    "BEHAVIOR_REGISTRY",
    "ATTACK_REGISTRY",
]
