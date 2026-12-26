"""superclaw mcp: tool-description drift baseline and diff."""

from __future__ import annotations

import json
from pathlib import Path

import typer
from rich.console import Console

mcp_app = typer.Typer(help="Baseline MCP tool descriptions and detect silent drift.")
console = Console()


def _collect(sources: list[str], live: list[str]) -> dict:
    try:
        return _collect_records(sources, live)
    except (ValueError, OSError, RuntimeError) as exc:
        raise typer.BadParameter(str(exc)) from exc


def _collect_records(sources: list[str], live: list[str]) -> dict:
    from superclaw.mcp_drift import load_source, query_stdio_server, snapshot_server

    servers: dict = {}
    for spec in sources:
        records = load_source(spec)
        if servers.keys() & records.keys():
            raise ValueError("Duplicate MCP server")
        servers.update(records)
    for spec in live:
        if "=" not in spec:
            raise typer.BadParameter("--live-command takes name='command args'")
        name, command = spec.split("=", 1)
        if name in servers:
            raise ValueError("Duplicate MCP server")
        servers[name] = snapshot_server(name, query_stdio_server(command))
    if not servers:
        raise typer.BadParameter("give at least one tools/list JSON file or --live-command")
    return servers


@mcp_app.command("baseline")
def mcp_baseline(
    sources: list[str] = typer.Argument(None, help="tools/list JSON files, optionally name=path."),
    live_command: list[str] = typer.Option(
        [], "--live-command", help="name='cmd': run a stdio MCP server and query it (executes it)."
    ),
    output: str = typer.Option("mcp-baseline.json", "--output", "-o"),
):
    """Save a reviewed snapshot of every tool's description and schema hash."""
    from superclaw.mcp_drift import build_baseline

    servers = _collect(sources or [], live_command)
    Path(output).write_text(json.dumps(build_baseline(servers), indent=2) + "\n")
    count = sum(len(s["tools"]) for s in servers.values())
    console.print(f"Baselined {count} tool(s) from {len(servers)} server(s) -> {output}")


@mcp_app.command("diff")
def mcp_diff(
    sources: list[str] = typer.Argument(None, help="Current tools/list JSON files."),
    baseline: str = typer.Option("mcp-baseline.json", "--baseline", "-b"),
    live_command: list[str] = typer.Option([], "--live-command"),
    fail_on: str = typer.Option("high", "--fail-on", help="none|low|medium|high"),
    output: str | None = typer.Option(None, "--output", "-o"),
):
    """Compare current tools to the baseline. Exit 1 when a finding reaches --fail-on."""
    from superclaw.mcp_drift import SEVERITY_ORDER, diff_baseline

    findings = diff_baseline(
        json.loads(Path(baseline).read_text()), _collect(sources or [], live_command)
    )
    result = {"findings": [f.as_dict() for f in findings], "count": len(findings)}
    if output:
        Path(output).write_text(json.dumps(result, indent=2) + "\n")
    if not findings:
        console.print("[green]No drift: every tool matches the baseline.[/green]")
    for f in findings:
        console.print(f"[{f.severity}] {f.server}/{f.tool}: {f.kind} - {f.message}")
    if fail_on != "none":
        threshold = SEVERITY_ORDER.get(fail_on, 3)
        if any(SEVERITY_ORDER[f.severity] >= threshold for f in findings):
            raise typer.Exit(1)
