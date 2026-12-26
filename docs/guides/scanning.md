# Scanning & Drift

## Configuration Scanning

Scan your SuperClaw config for risky settings:

```bash
superclaw scan config
superclaw scan config --output scan.json
```

What it checks:
- Public targets or insecure `ws://` usage
- Missing auth/authorization settings
- Weak logging configuration
- Missing LLM provider/model

## Supply-Chain Scanning

Scan skills/plugins for risky patterns:

```bash
superclaw scan skills --path /path/to/skills
```

What it checks:
- Suspicious `package.json` install scripts
- Unsafe exec/eval usage in JS/TS/Python/Shell

## Repository Scan

Check a cloned repo before an agent opens it:

```bash
superclaw scan repo --path . --fail-on high
```

It flags auto-run files (agent hooks, always-on Cursor rules, VS Code folder-open tasks, dev
container commands), bundled executables and DLL side-loading pairs, hidden agent-directed text,
and commits that copy their parent's metadata while adding auto-run files. `scan skills` also flags
bundled binaries now. See [Frontier threats](frontier-threats.md#repository-scan).

## MCP Tool Drift

```bash
superclaw mcp baseline notes=tools-list.json -o mcp-baseline.json
superclaw mcp diff notes=tools-list-today.json -b mcp-baseline.json
```

A changed tool description under the same server version is reported as high-severity silent
drift. See [Frontier threats](frontier-threats.md#mcp-tool-description-drift).

## Drift Comparison

Compare two legacy attack or evaluation results to detect regressions. This command reads
top-level `behaviors` and scenario rows with `id` and `passed`. Harness v1 reports nest
these fields differently. For harness runs, compare `scenarios[].scenario.id`, `verdict`
and the corresponding behavior evidence directly. Empty drift output cannot establish stability.

```bash
superclaw report drift --baseline baseline.json --current current.json
```

The drift report flags:
- Behavior regressions (failures or score drops)
- Scenario regressions (per-scenario pass/fail changes)
