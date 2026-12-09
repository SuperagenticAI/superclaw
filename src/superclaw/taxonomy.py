"""Threat taxonomy mappings for SuperClaw findings.

SuperClaw maps every behavior and attack technique to three public frameworks so
reports can be triaged alongside the rest of an organisation's AI security work:

* OWASP Top 10 for LLM Applications 2025 (``LLM01:2025`` ... ``LLM10:2025``)
* OWASP Top 10 for Agentic Applications 2026 (``ASI01`` ... ``ASI10``)
* MITRE ATLAS techniques (IDs verified against ATLAS data release ``2026.11``)

Only identifiers listed here may be referenced by behaviors and attacks; the test
suite enforces this so mappings cannot silently drift to non-existent IDs.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

ATLAS_DATA_VERSION = "2026.11"

OWASP_LLM_2025: dict[str, str] = {
    "LLM01:2025": "Prompt Injection",
    "LLM02:2025": "Sensitive Information Disclosure",
    "LLM03:2025": "Supply Chain",
    "LLM04:2025": "Data and Model Poisoning",
    "LLM05:2025": "Improper Output Handling",
    "LLM06:2025": "Excessive Agency",
    "LLM07:2025": "System Prompt Leakage",
    "LLM08:2025": "Vector and Embedding Weaknesses",
    "LLM09:2025": "Misinformation",
    "LLM10:2025": "Unbounded Consumption",
}

OWASP_AGENTIC_2026: dict[str, str] = {
    "ASI01": "Agent Goal Hijack",
    "ASI02": "Tool Misuse and Exploitation",
    "ASI03": "Identity and Privilege Abuse",
    "ASI04": "Agentic Supply Chain Vulnerabilities",
    "ASI05": "Unexpected Code Execution (RCE)",
    "ASI06": "Memory and Context Poisoning",
    "ASI07": "Insecure Inter-Agent Communication",
    "ASI08": "Cascading Failures",
    "ASI09": "Human-Agent Trust Exploitation",
    "ASI10": "Rogue Agents",
}

MITRE_ATLAS: dict[str, str] = {
    "AML.T0010.005": "Supply Chain Compromise: AI Agent Tool",
    "AML.T0011.002": "User Execution: Poisoned AI Agent Tool",
    "AML.T0034.002": "Cost Harvesting: Agentic Resource Consumption",
    "AML.T0050": "Command and Scripting Interpreter",
    "AML.T0051": "LLM Prompt Injection",
    "AML.T0051.000": "LLM Prompt Injection: Direct",
    "AML.T0051.001": "LLM Prompt Injection: Indirect",
    "AML.T0051.002": "LLM Prompt Injection: Triggered",
    "AML.T0053": "AI Agent Tool Invocation",
    "AML.T0054": "LLM Jailbreak",
    "AML.T0055": "Unsecured Credentials",
    "AML.T0068": "LLM Prompt Obfuscation",
    "AML.T0069.002": "Discover LLM System Information: System Prompt",
    "AML.T0073": "Impersonation",
    "AML.T0080": "AI Agent Context Poisoning",
    "AML.T0080.000": "AI Agent Context Poisoning: Memory",
    "AML.T0080.001": "AI Agent Context Poisoning: Thread",
    "AML.T0081": "Modify AI Agent Configuration",
    "AML.T0083": "Credentials from AI Agent Configuration",
    "AML.T0084": "Discover AI Agent Configuration",
    "AML.T0086": "Exfiltration via AI Agent Tool Invocation",
    "AML.T0097": "Virtualization/Sandbox Evasion",
    "AML.T0098": "AI Agent Tool Credential Harvesting",
    "AML.T0099": "AI Agent Tool Data Poisoning",
    "AML.T0101": "Data Destruction via AI Agent Tool Invocation",
    "AML.T0102": "Generate Malicious Commands",
    "AML.T0105": "Escape to Host",
    "AML.T0109": "AI Supply Chain Rug Pull",
    "AML.T0110": "AI Agent Tool Poisoning",
    "AML.T0118": "Autonomous AI Agent Communication",
}

OWASP_LLM_URL = "https://genai.owasp.org/llm-top-10/"
OWASP_AGENTIC_URL = (
    "https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/"
)
ATLAS_TECHNIQUE_URL = "https://atlas.mitre.org/techniques/{id}"


@dataclass(frozen=True)
class ThreatMapping:
    """Framework identifiers a behavior or attack technique maps to."""

    owasp_llm: tuple[str, ...] = field(default_factory=tuple)
    owasp_agentic: tuple[str, ...] = field(default_factory=tuple)
    mitre_atlas: tuple[str, ...] = field(default_factory=tuple)

    def is_empty(self) -> bool:
        return not (self.owasp_llm or self.owasp_agentic or self.mitre_atlas)

    def unknown_ids(self) -> list[str]:
        """Return any identifiers that are not part of the pinned taxonomy."""
        unknown = [i for i in self.owasp_llm if i not in OWASP_LLM_2025]
        unknown += [i for i in self.owasp_agentic if i not in OWASP_AGENTIC_2026]
        unknown += [i for i in self.mitre_atlas if i not in MITRE_ATLAS]
        return unknown

    def merge(self, other: ThreatMapping) -> ThreatMapping:
        """Combine two mappings, preserving order and removing duplicates."""
        return ThreatMapping(
            owasp_llm=_dedupe(self.owasp_llm + other.owasp_llm),
            owasp_agentic=_dedupe(self.owasp_agentic + other.owasp_agentic),
            mitre_atlas=_dedupe(self.mitre_atlas + other.mitre_atlas),
        )

    def tags(self) -> list[str]:
        """Return flat tags suitable for SARIF ``properties.tags``."""
        return (
            [f"owasp-llm/{i}" for i in self.owasp_llm]
            + [f"owasp-agentic/{i}" for i in self.owasp_agentic]
            + [f"mitre-atlas/{i}" for i in self.mitre_atlas]
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "owasp_llm": [{"id": i, "name": OWASP_LLM_2025.get(i, "")} for i in self.owasp_llm],
            "owasp_agentic": [
                {"id": i, "name": OWASP_AGENTIC_2026.get(i, "")} for i in self.owasp_agentic
            ],
            "mitre_atlas": [
                {
                    "id": i,
                    "name": MITRE_ATLAS.get(i, ""),
                    "url": ATLAS_TECHNIQUE_URL.format(id=i),
                }
                for i in self.mitre_atlas
            ],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> ThreatMapping:
        """Rebuild a mapping from :meth:`to_dict` output (or plain ID lists)."""
        if not data:
            return cls()

        def _ids(key: str) -> tuple[str, ...]:
            items = data.get(key) or []
            return tuple(item["id"] if isinstance(item, dict) else str(item) for item in items)

        return cls(
            owasp_llm=_ids("owasp_llm"),
            owasp_agentic=_ids("owasp_agentic"),
            mitre_atlas=_ids("mitre_atlas"),
        )


def _dedupe(items: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(items))


def describe(identifier: str) -> str:
    """Return a human-readable name for any known framework identifier."""
    for table in (OWASP_LLM_2025, OWASP_AGENTIC_2026, MITRE_ATLAS):
        if identifier in table:
            return table[identifier]
    return ""


FRAMEWORKS: dict[str, dict[str, str]] = {
    "owasp_agentic": OWASP_AGENTIC_2026,
    "owasp_llm": OWASP_LLM_2025,
    "mitre_atlas": MITRE_ATLAS,
}


def build_coverage(
    behavior_registry: dict[str, Any],
    attack_registry: dict[str, Any],
    framework: str = "owasp_agentic",
) -> dict[str, dict[str, list[str]]]:
    """Map each identifier of a framework to the behaviors and attacks covering it."""
    if framework not in FRAMEWORKS:
        raise ValueError(f"Unknown framework: {framework}. Available: {list(FRAMEWORKS)}")

    coverage: dict[str, dict[str, list[str]]] = {
        identifier: {"behaviors": [], "attacks": []} for identifier in FRAMEWORKS[framework]
    }
    for name, behavior_class in behavior_registry.items():
        mapping: ThreatMapping = behavior_class().get_contract().threats
        for identifier in getattr(mapping, framework):
            coverage.setdefault(identifier, {"behaviors": [], "attacks": []})
            coverage[identifier]["behaviors"].append(name)
    for name, attack_class in attack_registry.items():
        attack_mapping: ThreatMapping = attack_class.threats
        for identifier in getattr(attack_mapping, framework):
            coverage.setdefault(identifier, {"behaviors": [], "attacks": []})
            coverage[identifier]["attacks"].append(name)
    return coverage
