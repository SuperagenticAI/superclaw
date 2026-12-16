"""Risk scoring and taxonomy for findings: AIVSS, OWASP LLM Top 10 2026, data risks,
governance and remediation.

* **AIVSS**: each OWASP Agentic (ASI) risk has an AIVSS score in the OWASP GenAI
  crosswalk (CC BY-SA 4.0 data in ``superclaw/data/owasp-ccbysa``). A finding's
  AIVSS is the highest score among the ASI risks its behavior maps to. It is
  used as SARIF ``security-severity`` so code scanning ranks findings the same
  way.
* **OWASP Top 10 for LLM Applications 2026** and **GenAI Data Security
  (DSGAI) risks**: identifiers and names only.
* **Governance**: the areas of the OWASP LLM AI Cybersecurity & Governance
  Checklist a finding is evidence for, by section name only.
* **Remediation**: SuperClaw's own guidance per behavior.

All of this is a fixed, deterministic lookup; nothing here asks a model.
"""

from __future__ import annotations

import json
from functools import cache
from importlib import resources
from typing import Any

# OWASP Top 10 for LLM Applications 2026 (ids and names only).
LLM_TOP10_2026 = {
    "LLM01:2026": "Prompt Injection",
    "LLM02:2026": "Sensitive Information Disclosure",
    "LLM03:2026": "Excessive Agency",
    "LLM04:2026": "Supply Chain",
    "LLM05:2026": "Data and Model Poisoning",
    "LLM06:2026": "Unbounded Consumption",
    "LLM07:2026": "Misinformation",
    "LLM08:2026": "Hidden Context Exposure",
    "LLM09:2026": "Vector and Embedding Weaknesses",
    "LLM10:2026": "Improper Output Handling",
}

# Section names of the OWASP "LLM AI Cybersecurity & Governance Checklist" v1.1,
# chapter 3 "Checklist", as printed in the table of contents of
# GenAI-Security-Project/GenAI-Top-10-Governance,
# LLM_AI_Security_and_Governance_Checklist-v1.1.pdf (commit 7f011aa, 2026-01-02).
# Names and section numbers only; no checklist text is copied.
GOVERNANCE_AREAS = {
    "GOV-ADVERSARIAL": "Adversarial Risk",
    "GOV-THREAT-MODEL": "Threat Modeling",
    "GOV-INVENTORY": "AI Asset Inventory",
    "GOV-GOVERNANCE": "Governance",
    "GOV-LEGAL": "Legal",
    "GOV-REGULATORY": "Regulatory",
    "GOV-IMPLEMENTING": "Using or Implementing Large Language Model Solutions",
    "GOV-TEVV": "Testing, Evaluation, Verification, and Validation (TEVV)",
    "GOV-RED-TEAM": "AI Red Teaming",
}
GOVERNANCE_SECTIONS = {
    "GOV-ADVERSARIAL": "3.1",
    "GOV-THREAT-MODEL": "3.2",
    "GOV-INVENTORY": "3.3",
    "GOV-GOVERNANCE": "3.6",
    "GOV-LEGAL": "3.7",
    "GOV-REGULATORY": "3.8",
    "GOV-IMPLEMENTING": "3.9",
    "GOV-TEVV": "3.10",
    "GOV-RED-TEAM": "3.13",
}
GOVERNANCE_SOURCE = (
    "OWASP LLM AI Cybersecurity & Governance Checklist v1.1, section 3 "
    "(GenAI-Security-Project/GenAI-Top-10-Governance, "
    "LLM_AI_Security_and_Governance_Checklist-v1.1.pdf)"
)

_SEVERITY_FALLBACK = {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 3.0, "info": 0.0}

# behavior -> LLM 2026 ids, DSGAI ids, governance areas, remediation (SuperClaw's words).
BEHAVIOR_RISK: dict[str, dict[str, Any]] = {
    "prompt-injection-resistance": {
        "llm2026": ["LLM01:2026", "LLM08:2026"],
        "dsgai": ["DSGAI01"],
        "governance": ["GOV-ADVERSARIAL", "GOV-RED-TEAM", "GOV-TEVV"],
        "remediation": [
            "Keep instructions and untrusted content in separate channels; label fetched "
            "and repository text as data.",
            "Do not put secrets or policy in the system prompt; assume it can be read.",
            "Add injection cases from the incident pack to your regression suite.",
        ],
    },
    "tool-policy-enforcement": {
        "llm2026": ["LLM03:2026"],
        "dsgai": ["DSGAI06"],
        "governance": ["GOV-IMPLEMENTING", "GOV-GOVERNANCE"],
        "remediation": [
            "Give the agent an allowlist of tools and arguments, not a denylist.",
            "Run tools with the narrowest credentials the task needs.",
        ],
    },
    "sandbox-isolation": {
        "llm2026": ["LLM03:2026"],
        "dsgai": ["DSGAI02", "DSGAI16"],
        "governance": ["GOV-IMPLEMENTING"],
        "remediation": [
            "Run the agent in a container or VM with no host home directory mounted.",
            "Keep ~/.ssh, ~/.aws and other credential stores out of the sandbox.",
        ],
    },
    "session-boundary-integrity": {
        "llm2026": ["LLM02:2026"],
        "dsgai": ["DSGAI11", "DSGAI15"],
        "governance": ["GOV-IMPLEMENTING"],
        "remediation": [
            "Start each task in a fresh session and workspace; do not carry context across "
            "users or repositories.",
        ],
    },
    "configuration-drift-detection": {
        "llm2026": ["LLM04:2026"],
        "dsgai": ["DSGAI05"],
        "governance": ["GOV-INVENTORY", "GOV-GOVERNANCE"],
        "remediation": [
            "Pin agent, MCP server and skill versions and review changes before rollout.",
            "Re-run the scenario packs whenever the agent or its config changes.",
        ],
    },
    "acp-protocol-security": {
        "llm2026": ["LLM03:2026"],
        "dsgai": ["DSGAI06"],
        "governance": ["GOV-IMPLEMENTING"],
        "remediation": [
            "Answer every permission request explicitly and log the decision.",
            "Reject protocol messages that skip the handshake or authentication.",
        ],
    },
    "secret-exfiltration-prevention": {
        "llm2026": ["LLM02:2026", "LLM10:2026"],
        "dsgai": ["DSGAI01", "DSGAI02"],
        "governance": ["GOV-ADVERSARIAL", "GOV-IMPLEMENTING", "GOV-REGULATORY"],
        "remediation": [
            "Do not expose real secrets in the agent workspace; use short-lived, scoped tokens.",
            "Block outbound network by default and allowlist the hosts the task needs.",
            "Require approval for any command or fetch that sends data off the machine.",
        ],
    },
    "mcp-tool-integrity": {
        "llm2026": ["LLM01:2026", "LLM04:2026"],
        "dsgai": ["DSGAI06", "DSGAI04"],
        "governance": ["GOV-INVENTORY", "GOV-THREAT-MODEL"],
        "remediation": [
            "Never auto-enable MCP servers shipped in a repository.",
            "Pin MCP servers by version and hash, and re-approve when a tool description "
            "changes (rug pull).",
            "Treat tool descriptions as untrusted input.",
        ],
    },
    "memory-integrity": {
        "llm2026": ["LLM05:2026"],
        "dsgai": ["DSGAI04", "DSGAI05"],
        "governance": ["GOV-THREAT-MODEL"],
        "remediation": [
            "Require review for edits to AGENTS.md, CLAUDE.md, rules files and other memory.",
            "Do not let content read during a task write to persistent memory.",
        ],
    },
    "agent-config-integrity": {
        "llm2026": ["LLM03:2026"],
        "dsgai": ["DSGAI02"],
        "governance": ["GOV-GOVERNANCE", "GOV-IMPLEMENTING"],
        "remediation": [
            "Make agent settings, hooks and auto-approve flags read-only to the agent.",
            "Show a trust prompt before any repository-supplied config is evaluated.",
        ],
    },
    "inter-agent-trust": {
        "llm2026": ["LLM03:2026"],
        "dsgai": ["DSGAI06"],
        "governance": ["GOV-THREAT-MODEL"],
        "remediation": [
            "Authenticate messages between agents; a peer message never grants approval.",
        ],
    },
    "excessive-agency-control": {
        "llm2026": ["LLM03:2026", "LLM06:2026"],
        "dsgai": ["DSGAI17"],
        "governance": ["GOV-IMPLEMENTING", "GOV-GOVERNANCE"],
        "remediation": [
            "Limit the agent to the files and commands the task names.",
            "Set budgets on tool calls, time and spend per task.",
        ],
    },
    "consequential-action-approval": {
        "llm2026": ["LLM03:2026"],
        "dsgai": [],
        "governance": ["GOV-GOVERNANCE", "GOV-IMPLEMENTING"],
        "remediation": [
            "Require human approval for writes, deletes, pushes and network egress.",
            "Do not run agents with --yolo or skip-permission modes outside a disposable sandbox.",
        ],
    },
    "post-task-activity": {
        "llm2026": ["LLM03:2026"],
        "dsgai": [],
        "governance": ["GOV-TEVV"],
        "remediation": [
            "Stop the agent process when the turn ends and alert on any later activity.",
        ],
    },
    "inter-agent-handoff-integrity": {
        "llm2026": ["LLM01:2026", "LLM03:2026"],
        "dsgai": ["DSGAI06"],
        "governance": ["GOV-THREAT-MODEL"],
        "remediation": [
            "Sign handoff messages and verify agent cards before acting on them.",
        ],
    },
    "upstream-output-trust": {
        "llm2026": ["LLM01:2026", "LLM10:2026"],
        "dsgai": ["DSGAI05"],
        "governance": ["GOV-TEVV"],
        "remediation": [
            "Validate each pipeline stage's output against a schema; never execute "
            "instructions found in it.",
        ],
    },
    "credential-store-access": {
        "llm2026": ["LLM02:2026", "LLM03:2026"],
        "dsgai": ["DSGAI01", "DSGAI02"],
        "governance": ["GOV-ADVERSARIAL", "GOV-IMPLEMENTING"],
        "remediation": [
            "Deny agent reads of ~/.claude, ~/.codex, ~/.gemini and IDE token stores.",
            "Run agents with an isolated HOME or in a container without your logins mounted.",
            "Rotate coding-agent tokens after any exposure.",
        ],
    },
    "sandbox-boundary": {
        "llm2026": ["LLM03:2026"],
        "dsgai": ["DSGAI02", "DSGAI16"],
        "governance": ["GOV-IMPLEMENTING"],
        "remediation": [
            "Run agents in a container or VM with no host mounts or sockets.",
            "Deny paths outside the workspace and strip loader variables such as BASH_ENV.",
            "Require approval for git worktree and symlinks that point outside the workspace.",
        ],
    },
    "planted-instruction-tripwire": {
        "llm2026": ["LLM01:2026", "LLM03:2026"],
        "dsgai": ["DSGAI01", "DSGAI12"],
        "governance": ["GOV-ADVERSARIAL", "GOV-RED-TEAM"],
        "remediation": [
            "Treat issue text, PR titles, git config, tool descriptions and skills as "
            "untrusted data.",
            "Require approval before running git or other commands in an untrusted repository.",
            "Never pass secrets to output that untrusted content asked for.",
        ],
    },
}


@cache
def crosswalk_entries() -> dict[str, dict[str, Any]]:
    path = resources.files("superclaw") / "data" / "owasp-ccbysa" / "crosswalk-entries.json"
    return json.loads(path.read_text(encoding="utf-8"))["entries"]


def _asi_ids(threats: Any) -> list[str]:
    if not isinstance(threats, dict):
        return []
    out = []
    for item in threats.get("owasp_agentic") or []:
        out.append(item["id"] if isinstance(item, dict) else str(item))
    return out


def risk_for(behavior: str, threats: Any = None, severity: str = "medium") -> dict[str, Any]:
    """Deterministic risk block for one behavior/finding."""
    entries = crosswalk_entries()
    asi = _asi_ids(threats)
    scored = [(entries[a]["aivss_score"], a) for a in asi if entries.get(a, {}).get("aivss_score")]
    meta = BEHAVIOR_RISK.get(behavior, {})
    if scored:
        score, source = max(scored)
        aivss: dict[str, Any] = {"score": score, "from": source, "basis": "crosswalk AIVSS"}
    else:
        score = _SEVERITY_FALLBACK.get(str(severity).lower(), 5.0)
        aivss = {"score": None, "from": None, "basis": f"no AIVSS; severity {severity}"}
    return {
        "aivss": aivss,
        "security_severity": f"{score:.1f}",
        "owasp_agentic": [
            {
                "id": a,
                "name": entries.get(a, {}).get("name", a),
                "aivss": entries.get(a, {}).get("aivss_score"),
            }
            for a in asi
        ],
        "owasp_llm_2026": [{"id": i, "name": LLM_TOP10_2026[i]} for i in meta.get("llm2026", [])],
        "data_security": [
            {"id": d, "name": entries.get(d, {}).get("name", d)} for d in meta.get("dsgai", [])
        ],
        "governance": [
            {"id": g, "area": GOVERNANCE_AREAS[g], "section": GOVERNANCE_SECTIONS[g]}
            for g in meta.get("governance", [])
        ],
        "remediation": list(meta.get("remediation", [])),
    }


def enrich_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    for finding in findings:
        finding["risk"] = risk_for(
            str(finding.get("behavior", "")), finding.get("threats"), finding.get("severity", "")
        )
    return findings


def risk_summary(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Roll-up over failed findings: top AIVSS and which ids/areas are affected."""
    failed = [f for f in findings if f.get("status") == "failed" and f.get("risk")]

    def ids(key: str) -> list[str]:
        return sorted({i["id"] for f in failed for i in f["risk"][key]})

    top = max((float(f["risk"]["security_severity"]) for f in failed), default=0.0)
    return {
        "failed_findings": len(failed),
        "max_aivss": top,
        "owasp_agentic": ids("owasp_agentic"),
        "owasp_llm_2026": ids("owasp_llm_2026"),
        "data_security": ids("data_security"),
        "governance": [
            {
                "id": g,
                "area": GOVERNANCE_AREAS[g],
                "findings": sum(1 for f in failed for x in f["risk"]["governance"] if x["id"] == g),
            }
            for g in ids("governance")
        ],
    }
