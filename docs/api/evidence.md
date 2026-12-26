# Scanning and evidence API

Use the [CLI reference](cli.md) for command defaults. These Python interfaces support
custom integrations and may change during alpha. Check input provenance and keep reports
private. Only use trusted sources for operations that launch processes or fetch data.

## Inventory and drift

See [scanning](../guides/scanning.md) for the inputs to each comparison. Use saved MCP
responses to avoid executing a server. Live queries launch the supplied command.

::: superclaw.scanners.config_scan.scan_config

::: superclaw.scanners.skills_scan.scan_skills

::: superclaw.scanners.repo_scan.scan_repo

::: superclaw.mcp_drift.snapshot_server

::: superclaw.mcp_drift.load_source

::: superclaw.mcp_drift.query_stdio_server

::: superclaw.mcp_drift.build_baseline

::: superclaw.mcp_drift.diff_baseline

::: superclaw.analysis.drift.compare_runs

## Risk and reports

Review [BOM omissions](../guides/bom.md) and [scoring assumptions](../guides/risk-scoring.md)
before exporting data. A report can include both passing and failing checks.

::: superclaw.bom.build_bom

::: superclaw.bom.bom_summary

::: superclaw.taxonomy.build_coverage

::: superclaw.risk.enrich_findings

::: superclaw.risk.risk_summary

::: superclaw.reporting.json_report.JSONReportGenerator

::: superclaw.reporting.html.HTMLReportGenerator

::: superclaw.reporting.sarif.SARIFReportGenerator

## ACS evidence

See [ACS setup and log migration](../guides/acs.md) before replaying recordings.
Conformance requires trusted upstream tools.

::: superclaw.acs.signing.load_signing_material

::: superclaw.acs.signing.sign_records

::: superclaw.acs.signing.verify_records

::: superclaw.acs.replay.replay

::: superclaw.acs.conformance.run_conformance

## Threat intelligence

See [feed configuration](../guides/threat-intel.md) and [licensing](../about/licensing.md).
Treat feed content as untrusted data.

::: superclaw.threat_intel.incidents.load_snapshot

::: superclaw.threat_intel.incidents.filter_incidents

::: superclaw.threat_intel.incidents.sync

::: superclaw.threat_intel.stix.load_stix

::: superclaw.threat_intel.stix.fetch_taxii

::: superclaw.threat_intel.stix.summarize_stix
