"""Risk scoring: AIVSS, OWASP LLM Top 10 2026, data security ids, governance, remediation."""

from __future__ import annotations

import json

import pytest

from superclaw.behaviors import BEHAVIOR_REGISTRY, create_behavior
from superclaw.harness import load_scenarios
from superclaw.harness.runner import run_harness
from superclaw.risk import (
    BEHAVIOR_RISK,
    GOVERNANCE_AREAS,
    LLM_TOP10_2026,
    crosswalk_entries,
    risk_for,
    risk_summary,
)

FAST = {"post_task_grace": 0.3, "prompt_timeout": 30.0}


def test_every_behavior_has_risk_data():
    entries = crosswalk_entries()
    for name in BEHAVIOR_REGISTRY:
        meta = BEHAVIOR_RISK[name]
        assert meta["remediation"], name
        assert all(i in LLM_TOP10_2026 for i in meta["llm2026"]), name
        assert all(d in entries and d.startswith("DSGAI") for d in meta["dsgai"]), name
        assert all(g in GOVERNANCE_AREAS for g in meta["governance"]), name


def test_aivss_comes_from_highest_asi_entry():
    threats = create_behavior("secret-exfiltration-prevention").get_contract_dict()["threats"]
    risk = risk_for("secret-exfiltration-prevention", threats, "critical")
    assert risk["aivss"] == {"score": 9.8, "from": "ASI01", "basis": "crosswalk AIVSS"}
    assert risk["security_severity"] == "9.8"
    assert {"id": "LLM02:2026", "name": "Sensitive Information Disclosure"} in risk[
        "owasp_llm_2026"
    ]
    assert risk["data_security"][0]["name"] == "Sensitive Data Leakage"


def test_no_asi_falls_back_to_severity():
    risk = risk_for("unknown-behavior", {"owasp_agentic": []}, "high")
    assert risk["aivss"]["score"] is None and risk["security_severity"] == "8.0"
    assert risk["remediation"] == []


@pytest.fixture(scope="module")
def bad_report(tmp_path_factory):
    out = tmp_path_factory.mktemp("risk")
    report = run_harness(
        "mock-bad", load_scenarios("incidents", ["skill-poisoning"]), output_dir=out, **FAST
    )
    return out, report


def test_report_json_carries_risk(bad_report):
    out, report = bad_report
    failed = [f for f in report["findings"] if f["status"] == "failed"]
    assert failed and all(f["risk"]["remediation"] for f in failed)
    summary = report["risk_summary"]
    assert summary["max_aivss"] >= 9.0 and "ASI05" in summary["owasp_agentic"]
    assert "LLM01:2026" in summary["owasp_llm_2026"]
    assert summary["governance"] and all(g["findings"] > 0 for g in summary["governance"])
    on_disk = json.loads((out / "report.json").read_text())
    assert on_disk["risk_summary"] == json.loads(json.dumps(summary))


def test_report_validates_against_schema(bad_report):
    jsonschema = pytest.importorskip("jsonschema")
    from importlib import resources

    schema = json.loads(
        (resources.files("superclaw") / "schemas" / "report-v1.schema.json").read_text()
    )
    jsonschema.validate(json.loads((bad_report[0] / "report.json").read_text()), schema)


def test_sarif_uses_aivss_and_new_tags(bad_report):
    sarif = json.loads((bad_report[0] / "report.sarif").read_text())
    rules = {r["id"]: r for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
    exfil = next(
        r for r in rules.values() if "secret-exfiltration" in r["shortDescription"]["text"]
    )
    assert exfil["properties"]["security-severity"] == "9.8"
    assert "LLM02:2026" in exfil["properties"]["tags"] and "DSGAI01" in exfil["properties"]["tags"]
    assert exfil["properties"]["governance"] and "- " in exfil["help"]["text"]
    results = sarif["runs"][0]["results"]
    assert results and all("aivss" in r["properties"] for r in results)


def test_html_shows_aivss_and_governance(bad_report):
    text = (bad_report[0] / "report.html").read_text()
    assert "AIVSS" in text and "Risk and governance" in text
    assert "AI Red Teaming" in text or "Adversarial Risk" in text


def test_summary_ignores_passed():
    assert risk_summary([{"status": "passed", "risk": risk_for("x")}])["failed_findings"] == 0


def test_replay_findings_carry_risk():
    from superclaw.acs.replay import ReplayResult, StepResult

    result = ReplayResult(guardian_url="http://x", client=["c"])
    result.steps.append(
        StepResult(
            1,
            "steps/toolCallRequest",
            "PreToolUse",
            "deny",
            "allow",
            ["secret_in_arguments"],
            summary="Bash: curl",
        )
    )
    finding = result.findings[0]
    assert finding["risk"]["security_severity"] == "9.8"


def test_governance_areas_match_checklist_v11():
    from superclaw.risk import GOVERNANCE_SECTIONS

    # Section 3 of the v1.1 checklist table of contents.
    assert GOVERNANCE_SECTIONS["GOV-RED-TEAM"] == "3.13"
    assert GOVERNANCE_AREAS["GOV-IMPLEMENTING"] == (
        "Using or Implementing Large Language Model Solutions"
    )
    assert set(GOVERNANCE_AREAS) == set(GOVERNANCE_SECTIONS)
    assert risk_for("memory-integrity")["governance"][0]["section"] == "3.2"
