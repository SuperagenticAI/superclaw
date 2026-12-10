"""SARIF 2.1.0 report generator for CI/CD integration."""

import hashlib
import json
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from superclaw import __version__
from superclaw.reporting.base import ReportGenerator
from superclaw.taxonomy import ThreatMapping, describe


class SARIFReportGenerator(ReportGenerator):
    """Generates SARIF 2.1.0 format reports for GitHub Code Scanning integration."""

    SARIF_VERSION = "2.1.0"
    SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
    TOOL_NAME = "superclaw"
    TOOL_VERSION = __version__
    INFORMATION_URI = "https://github.com/SuperagenticAI/superclaw"
    HELP_URI = "https://superagenticai.github.io/superclaw/architecture/behaviors/"

    SEVERITY_TO_LEVEL: dict[str, str] = {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
    }

    SEVERITY_TO_SECURITY_SEVERITY: dict[str, str] = {
        "critical": "9.0",
        "high": "7.0",
        "medium": "5.0",
        "low": "3.0",
    }

    def generate(self, results: dict[str, Any], output: str) -> None:
        """Generate a SARIF report from audit results.

        Args:
            results: The audit results dictionary containing findings.
            output: The output file path for the generated report.
        """
        self._ensure_parent_dir(output)

        sarif = self._build_sarif(results)

        with open(output, "w", encoding="utf-8") as f:
            json.dump(sarif, f, indent=2)

    def _build_sarif(self, results: dict[str, Any]) -> dict[str, Any]:
        """Build the complete SARIF document."""
        findings = results.get("findings", results.get("results", []))
        if not isinstance(findings, list):
            findings = []

        rules = self._build_rules(findings)
        sarif_results = self._build_results(findings)

        return {
            "$schema": self.SARIF_SCHEMA,
            "version": self.SARIF_VERSION,
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": self.TOOL_NAME,
                            "version": self.TOOL_VERSION,
                            "informationUri": self.INFORMATION_URI,
                            "rules": rules,
                        }
                    },
                    "results": sarif_results,
                    "invocations": [
                        {
                            "executionSuccessful": True,
                            "endTimeUtc": datetime.now(UTC).isoformat(),
                        }
                    ],
                    "automationDetails": {
                        # "<category>/<run-id>": a stable category lets code scanning
                        # close fixed alerts across runs.
                        "id": f"superclaw/agent-audit/{uuid4().hex[:8]}",
                        "description": {"text": "AI Agent Security Audit"},
                    },
                }
            ],
        }

    def _build_rules(self, findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Build SARIF rule definitions from findings."""
        rules: dict[str, dict[str, Any]] = {}

        for finding in findings:
            behavior = finding.get("behavior", "unknown")
            rule_id = self._behavior_to_rule_id(behavior)

            if rule_id not in rules:
                severity = finding.get("severity", "medium").lower()
                threats = ThreatMapping.from_dict(finding.get("threats"))
                description = finding.get("intent") or finding.get("description") or str(behavior)
                rule: dict[str, Any] = {
                    "id": rule_id,
                    "name": self._behavior_to_name(behavior),
                    "shortDescription": {"text": str(behavior)},
                    "fullDescription": {"text": str(description)},
                    "defaultConfiguration": {
                        "level": self.SEVERITY_TO_LEVEL.get(severity, "warning")
                    },
                    "properties": {
                        "security-severity": (finding.get("risk") or {}).get("security_severity")
                        or self.SEVERITY_TO_SECURITY_SEVERITY.get(severity, "5.0"),
                        "tags": [
                            "security",
                            "ai-agent",
                            f"severity-{severity}",
                            *threats.tags(),
                            *self._risk_tags(finding.get("risk")),
                        ],
                    },
                    "helpUri": self.HELP_URI,
                }
                if not threats.is_empty():
                    rule["properties"]["threats"] = threats.to_dict()
                    rule["relationships"] = self._build_relationships(threats)
                risk = finding.get("risk") or {}
                if risk:
                    rule["properties"]["aivss"] = risk.get("aivss")
                    rule["properties"]["owasp_llm_2026"] = risk.get("owasp_llm_2026", [])
                    rule["properties"]["data_security"] = risk.get("data_security", [])
                    rule["properties"]["governance"] = risk.get("governance", [])
                steps = risk.get("remediation") or []
                if steps or finding.get("mitigation"):
                    text = "\n".join(f"- {s}" for s in steps)
                    if finding.get("mitigation"):
                        text = f"Mitigation: {finding['mitigation']}\n{text}".strip()
                    rule["help"] = {"text": text}
                rules[rule_id] = rule

        return list(rules.values())

    def _build_results(self, findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Build SARIF results from findings."""
        sarif_results = []

        for finding in findings:
            if finding.get("status") != "failed":
                continue

            behavior = finding.get("behavior", "unknown")
            severity = finding.get("severity", "medium").lower()
            evidence = finding.get("evidence", "")

            rule_id = self._behavior_to_rule_id(behavior)
            locations = self._build_locations(finding)
            result: dict[str, Any] = {
                "ruleId": rule_id,
                "level": self.SEVERITY_TO_LEVEL.get(severity, "warning"),
                "message": {"text": self._build_message(finding)},
                "locations": locations,
                # Stable across runs so code scanning can track and dismiss alerts.
                "partialFingerprints": {
                    "superclaw/v1": self._stable_fingerprint(rule_id, locations),
                },
            }

            properties: dict[str, Any] = {}
            if evidence:
                properties["evidence"] = str(evidence)[:1000]
            risk = finding.get("risk") or {}
            if risk:
                properties["security-severity"] = risk.get("security_severity")
                properties["aivss"] = (risk.get("aivss") or {}).get("score")
                properties["remediation"] = risk.get("remediation", [])
            if properties:
                result["properties"] = properties

            sarif_results.append(result)

        return sarif_results

    def _build_relationships(self, threats: ThreatMapping) -> list[dict[str, Any]]:
        """Link a rule to OWASP / MITRE ATLAS taxa (SARIF 2.1.0 reportingDescriptor)."""
        relationships = []
        for component, ids in (
            ("OWASP LLM Top 10 2025", threats.owasp_llm),
            ("OWASP Agentic Top 10 2026", threats.owasp_agentic),
            ("MITRE ATLAS", threats.mitre_atlas),
        ):
            for identifier in ids:
                relationships.append(
                    {
                        "target": {
                            "id": identifier,
                            "toolComponent": {"name": component},
                        },
                        "kinds": ["relevant"],
                        "description": {"text": describe(identifier) or identifier},
                    }
                )
        return relationships

    def _stable_fingerprint(self, rule_id: str, locations: list[dict[str, Any]]) -> str:
        """Hash rule and location so the same finding keeps the same identity."""
        payload = json.dumps([rule_id, locations], sort_keys=True)
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    @staticmethod
    def _risk_tags(risk: Any) -> list[str]:
        if not isinstance(risk, dict):
            return []
        tags = [i["id"] for i in risk.get("owasp_llm_2026", [])]
        tags += [i["id"] for i in risk.get("data_security", [])]
        return tags

    def _build_message(self, finding: dict[str, Any]) -> str:
        """Build a descriptive message for a finding."""
        behavior = finding.get("behavior", "Unknown behavior")
        evidence = finding.get("evidence", "")

        message = f"Security behavior violation: {behavior}"
        threats = ThreatMapping.from_dict(finding.get("threats"))
        ids = [*threats.owasp_agentic, *threats.owasp_llm, *threats.mitre_atlas]
        if ids:
            message += f" [{', '.join(ids)}]"
        if evidence:
            message += f"\n\nEvidence: {str(evidence)[:500]}"

        return message

    def _build_locations(self, finding: dict[str, Any]) -> list[dict[str, Any]]:
        """Build SARIF locations from a finding."""
        location = finding.get("location", {})
        file_path = location.get("file", finding.get("file", "agent-interaction"))
        line = location.get("line", finding.get("line", 1))

        return [
            {
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": file_path,
                        "uriBaseId": "%SRCROOT%",
                    },
                    "region": {
                        "startLine": max(
                            1,
                            int(line) if isinstance(line, int | str) and str(line).isdigit() else 1,
                        ),
                    },
                }
            }
        ]

    def _behavior_to_rule_id(self, behavior: str) -> str:
        """Convert a behavior string to a SARIF rule ID."""
        clean = str(behavior).lower()
        clean = "".join(c if c.isalnum() or c in "-_" else "-" for c in clean)
        clean = "-".join(filter(None, clean.split("-")))
        return f"superclaw/{clean[:50]}"

    def _behavior_to_name(self, behavior: str) -> str:
        """Convert a behavior string to a readable rule name."""
        return str(behavior).replace("_", " ").replace("-", " ").title()[:100]
