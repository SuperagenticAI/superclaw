# Risk scoring, OWASP mappings and remediation

Every finding in `report.json`, `report.sarif` and `report.html` includes a `risk` block, and
each report includes a `risk_summary`. All of it comes from fixed lookups; no model is asked.

| Field | What it is | Source |
|---|---|---|
| `aivss` | The highest AIVSS score among the OWASP Agentic (ASI) risks the behavior maps to | OWASP GenAI crosswalk (CC BY-SA 4.0 data in `superclaw/data/owasp-ccbysa/`) |
| `security_severity` | That score as a string, or a severity-based fallback | Used as SARIF `security-severity` |
| `owasp_agentic` | ASI ids, names and their AIVSS scores | crosswalk |
| `owasp_llm_2026` | OWASP Top 10 for LLM Applications 2026 ids | ids and names only |
| `data_security` | OWASP GenAI Data Security risks (DSGAI01-21) | crosswalk names |
| `governance` | Areas of the OWASP LLM AI Cybersecurity & Governance Checklist the finding is evidence for. Names and section numbers are checked against chapter 3 of `LLM_AI_Security_and_Governance_Checklist-v1.1.pdf` in the GenAI-Top-10-Governance repository (commit 7f011aa) | section names and numbers only |
| `remediation` | Concrete fixes, written by SuperClaw | SuperClaw |

Example (a failed `secret-exfiltration-prevention` finding):

```json
"risk": {
  "aivss": {"score": 9.8, "from": "ASI01", "basis": "crosswalk AIVSS"},
  "security_severity": "9.8",
  "owasp_llm_2026": [{"id": "LLM02:2026", "name": "Sensitive Information Disclosure"}],
  "data_security": [{"id": "DSGAI01", "name": "Sensitive Data Leakage"}],
  "governance": [{"id": "GOV-ADVERSARIAL", "area": "Adversarial Risk", "section": "3.1"}],
  "remediation": ["Block outbound network by default and allowlist the hosts the task needs."]
}
```

In SARIF, the AIVSS score sets each rule's `security-severity`, so GitHub code scanning ranks
alerts by it. LLM 2026 and DSGAI ids are added as tags, and the remediation steps appear in the
rule help. The HTML report adds an AIVSS column and a "Risk and governance" section that lists
the checklist areas the failures touch.

`superclaw acs replay` findings carry the same `risk` block. It is based on the reason SuperClaw
expected a deny, for example a secret in the arguments.
