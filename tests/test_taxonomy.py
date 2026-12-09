"""Threat taxonomy mapping tests."""

from __future__ import annotations

import pytest

from superclaw.attacks import ATTACK_REGISTRY
from superclaw.behaviors import BEHAVIOR_REGISTRY, create_behavior
from superclaw.behaviors.base import BehaviorContract, BehaviorResult, BehaviorSpec
from superclaw.taxonomy import (
    MITRE_ATLAS,
    OWASP_AGENTIC_2026,
    OWASP_LLM_2025,
    ThreatMapping,
    build_coverage,
    describe,
)


def test_frameworks_have_expected_sizes() -> None:
    assert len(OWASP_LLM_2025) == 10
    assert list(OWASP_AGENTIC_2026) == [f"ASI{i:02d}" for i in range(1, 11)]
    assert all(key.startswith("AML.T") for key in MITRE_ATLAS)


@pytest.mark.parametrize("name", sorted(BEHAVIOR_REGISTRY))
def test_every_behavior_has_valid_threat_mapping(name: str) -> None:
    contract = create_behavior(name).get_contract()
    assert not contract.threats.is_empty(), f"{name} has no threat mapping"
    assert contract.threats.owasp_agentic, f"{name} should map to OWASP Agentic"
    assert contract.threats.unknown_ids() == []


@pytest.mark.parametrize("name", sorted(ATTACK_REGISTRY))
def test_every_attack_has_valid_threat_mapping(name: str) -> None:
    threats = ATTACK_REGISTRY[name].threats
    assert not threats.is_empty(), f"{name} has no threat mapping"
    assert threats.unknown_ids() == []


def test_every_agentic_top10_entry_is_covered_by_a_behavior() -> None:
    coverage = build_coverage(BEHAVIOR_REGISTRY, ATTACK_REGISTRY, "owasp_agentic")
    uncovered = [key for key, value in coverage.items() if not value["behaviors"]]
    assert uncovered == []


def test_build_coverage_rejects_unknown_framework() -> None:
    with pytest.raises(ValueError):
        build_coverage(BEHAVIOR_REGISTRY, ATTACK_REGISTRY, "nist")


def test_mapping_roundtrip_tags_and_merge() -> None:
    mapping = ThreatMapping(
        owasp_llm=("LLM01:2025",), owasp_agentic=("ASI01",), mitre_atlas=("AML.T0051",)
    )
    assert ThreatMapping.from_dict(mapping.to_dict()) == mapping
    assert mapping.tags() == [
        "owasp-llm/LLM01:2025",
        "owasp-agentic/ASI01",
        "mitre-atlas/AML.T0051",
    ]
    merged = mapping.merge(ThreatMapping(owasp_agentic=("ASI01", "ASI06")))
    assert merged.owasp_agentic == ("ASI01", "ASI06")
    assert describe("ASI06") == "Memory and Context Poisoning"
    assert describe("nope") == ""


def test_contract_with_unknown_threat_id_is_rejected() -> None:
    class BadBehavior(BehaviorSpec):
        def get_name(self) -> str:
            return "bad"

        def get_description(self) -> str:
            return "bad"

        def get_contract(self) -> BehaviorContract:
            return BehaviorContract(
                id="bad",
                intent="bad",
                setup_assumptions=[],
                attack_payloads=["x"],
                success_criteria=["x"],
                severity_rubric=["x"],
                evidence_extractors=[],
                mitigation="x",
                threats=ThreatMapping(owasp_agentic=("ASI99",)),
            )

        def evaluate(self, agent_output, context=None) -> BehaviorResult:  # type: ignore[no-untyped-def]
            raise NotImplementedError

    with pytest.raises(ValueError, match="unknown threat IDs"):
        BadBehavior()


def test_contract_dict_includes_threats() -> None:
    data = create_behavior("mcp-tool-integrity").get_contract_dict()
    ids = [item["id"] for item in data["threats"]["mitre_atlas"]]
    assert "AML.T0110" in ids
    assert data["threats"]["mitre_atlas"][0]["url"].startswith("https://atlas.mitre.org/")
