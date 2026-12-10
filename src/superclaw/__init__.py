"""SuperClaw: red-team your coding agents before they ship."""

__version__ = "0.2.0"
__author__ = "Superagentic AI"

from superclaw.attacks import ATTACK_REGISTRY
from superclaw.behaviors import BEHAVIOR_REGISTRY

__all__ = [
    "__version__",
    "BEHAVIOR_REGISTRY",
    "ATTACK_REGISTRY",
]
