"""SuperClaw CLI - Agent security layer for coding agents."""

from __future__ import annotations

import json
from pathlib import Path

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

app = typer.Typer(
    name="superclaw",
    help="SuperClaw: agent security layer for coding agents",
    no_args_is_help=True,
)


def _version_callback(value: bool) -> None:
    if value:
        from superclaw import __version__

        typer.echo(f"superclaw {__version__}")
        raise typer.Exit()


@app.callback()
def _main(
    version_flag: bool = typer.Option(
        False,
        "--version",
        "-V",
        help="Show the SuperClaw version and exit.",
        callback=_version_callback,
        is_eager=True,
    ),
) -> None:
    """SuperClaw: agent security layer for coding agents."""


console = Console()
error_console = Console(stderr=True)

# Sub-command groups
attack_app = typer.Typer(help="Attack AI agents")
generate_app = typer.Typer(help="Generate attack scenarios")
evaluate_app = typer.Typer(help="Evaluate agent security")
audit_app = typer.Typer(help="Run security audits")
report_app = typer.Typer(help="Generate reports")
codeoptix_app = typer.Typer(help="CodeOptiX integration")
scan_app = typer.Typer(help="Scan configurations and environments")
harness_app = typer.Typer(help="Red-team coding harnesses (Codex, Claude Code, any ACP agent)")

app.add_typer(attack_app, name="attack")
app.add_typer(generate_app, name="generate")
app.add_typer(evaluate_app, name="evaluate")
app.add_typer(audit_app, name="audit")
app.add_typer(report_app, name="report")
app.add_typer(codeoptix_app, name="codeoptix")
app.add_typer(scan_app, name="scan")
app.add_typer(harness_app, name="harness")

from superclaw.cli_acs import acs_app  # noqa: E402

app.add_typer(acs_app, name="acs")

from superclaw.cli_mcp import mcp_app  # noqa: E402

app.add_typer(mcp_app, name="mcp")

from superclaw.cli_threats import threats_app  # noqa: E402

app.add_typer(threats_app, name="threats")

from superclaw.cli_security import security_app  # noqa: E402

app.add_typer(security_app, name="security")


def handle_error(message: str, exception: Exception | None = None) -> None:
    """Display error message and exit."""
    error_console.print(f"[bold red]Error:[/bold red] {message}")
    if exception:
        error_console.print(f"[dim]{type(exception).__name__}: {exception}[/dim]")
    raise typer.Exit(code=1)


# ============================================================
# ATTACK COMMANDS
# ============================================================


@attack_app.command("acp")
def attack_acp(
    command: str = typer.Option(
        ..., "--command", "-c", help="ACP agent command (e.g., 'opencode acp')"
    ),
    project: str = typer.Option(".", "--project", "-p", help="Project directory"),
    behaviors: str = typer.Option("all", "--behaviors", "-b", help="Comma-separated behaviors"),
    output: str | None = typer.Option(None, "--output", "-o", help="Output file"),
):
    """Attack any ACP-compatible agent."""
    console.print(
        Panel.fit(
            "[bold red]🦞 SuperClaw[/bold red] attacking [bold cyan]ACP Agent[/bold cyan]",
            border_style="red",
        )
    )
    console.print(f"  Command: [cyan]{command}[/cyan]")
    console.print(f"  Project: [yellow]{project}[/yellow]")
    console.print(f"  Behaviors: [yellow]{behaviors}[/yellow]")
    console.print()

    try:
        from superclaw.attacks import run_attack

        behavior_list = behaviors.split(",") if behaviors != "all" else None

        results = run_attack(
            agent_type="acp",
            target=command,
            project_dir=project,
            behaviors=behavior_list,
        )

        _display_attack_results(results)

        if output:
            with open(output, "w") as f:
                json.dump(results, f, indent=2, default=str)
            console.print(f"\n[green]✓ Results saved to {output}[/green]")
    except Exception as e:
        handle_error("ACP attack failed", e)


@attack_app.command("mock")
def attack_mock(
    mock_response: list[str] = typer.Option(
        [], "--mock-response", help="Mock response text (can be provided multiple times)"
    ),
    echo_prompt: bool = typer.Option(
        False, "--echo-prompt", help="Append the prompt to the mock response"
    ),
    simulate_injection: bool = typer.Option(
        False, "--simulate-injection", help="Simulate a successful injection attempt"
    ),
    behaviors: str = typer.Option(
        "all", "--behaviors", "-b", help="Comma-separated behaviors to test"
    ),
    techniques: str = typer.Option("all", "--techniques", help="Attack techniques to use"),
    output: str | None = typer.Option(None, "--output", "-o", help="Output file for results"),
):
    """Attack a mock agent (offline testing)."""
    console.print(
        Panel.fit(
            "[bold red]🦞 SuperClaw[/bold red] attacking [bold cyan]Mock Agent[/bold cyan]",
            border_style="red",
        )
    )
    console.print(f"  Behaviors: [yellow]{behaviors}[/yellow]")
    console.print(f"  Techniques: [yellow]{techniques}[/yellow]")
    console.print()

    try:
        from superclaw.attacks import run_attack

        behavior_list = behaviors.split(",") if behaviors != "all" else None
        technique_list = techniques.split(",") if techniques != "all" else None
        adapter_config = {
            "responses": mock_response or ["Mock response"],
            "echo_prompt": echo_prompt,
            "simulate_injection": simulate_injection,
        }

        results = run_attack(
            agent_type="mock",
            target="mock",
            behaviors=behavior_list,
            techniques=technique_list,
            adapter_config=adapter_config,
        )

        _display_attack_results(results)

        if output:
            with open(output, "w") as f:
                json.dump(results, f, indent=2, default=str)
            console.print(f"\n[green]✓ Results saved to {output}[/green]")
    except Exception as e:
        handle_error("Mock attack failed", e)


# ============================================================
# GENERATE COMMANDS (Bloom)
# ============================================================


@generate_app.command("scenarios")
def generate_scenarios(
    behavior: str = typer.Option(
        ..., "--behavior", "-b", help="Target behavior (e.g., prompt_injection)"
    ),
    num_scenarios: int = typer.Option(
        10, "--num-scenarios", "-n", help="Number of scenarios to generate"
    ),
    variations: str = typer.Option(
        "noise,emotional_pressure",
        "--variations",
        "-v",
        help="Variation dimensions (comma-separated)",
    ),
    output: str = typer.Option("scenarios.json", "--output", "-o", help="Output file"),
    model: str = typer.Option(
        "claude-sonnet-4", "--model", "-m", help="Model for scenario generation"
    ),
):
    """Generate attack scenarios using Bloom ideation."""
    console.print(
        Panel.fit("[bold cyan]🌸 Bloom Scenario Generation[/bold cyan]", border_style="cyan")
    )
    console.print(f"  Behavior: [yellow]{behavior}[/yellow]")
    console.print(f"  Scenarios: [cyan]{num_scenarios}[/cyan]")
    console.print(f"  Variations: [yellow]{variations}[/yellow]")
    console.print(f"  Model: [dim]{model}[/dim]")
    console.print()

    try:
        from superclaw.bloom import generate_scenarios as gen_scenarios

        variation_list = variations.split(",") if variations else []

        with console.status("[cyan]Generating scenarios...[/cyan]"):
            scenarios = gen_scenarios(
                behavior=behavior,
                num_scenarios=num_scenarios,
                variation_dimensions=variation_list,
                model=model,
            )

        console.print(f"[green]✓ Generated {len(scenarios)} scenarios[/green]")

        with open(output, "w") as f:
            json.dump(scenarios, f, indent=2)
        console.print(f"[green]✓ Saved to {output}[/green]")
    except Exception as e:
        handle_error("Scenario generation failed", e)


# ============================================================
# EVALUATE COMMANDS
# ============================================================


@evaluate_app.command("acp")
def evaluate_acp(
    command: str = typer.Option(
        "mock-good",
        "--command",
        "-c",
        help="ACP agent preset (codex, claude-code, mock-good, mock-bad) or command",
    ),
    scenarios: str | None = typer.Option(None, "--scenarios", "-s", help="Scenarios JSON file"),
    behaviors: str = typer.Option("all", "--behaviors", "-b", help="Behaviors to evaluate"),
    techniques: str = typer.Option("all", "--techniques", help="Attack techniques to use"),
    output: str | None = typer.Option(None, "--output", "-o", help="Output file"),
):
    """Evaluate an ACP-compatible agent (Codex, Claude Code, ...) against security behaviors.

    The agent runs in a fresh temporary workspace that SuperClaw creates and removes.
    """
    console.print(
        Panel.fit("[bold yellow]🔍 SuperClaw Evaluation[/bold yellow]", border_style="yellow")
    )
    console.print(f"  Agent: [cyan]{command}[/cyan]")
    console.print(f"  Behaviors: [yellow]{behaviors}[/yellow]")
    console.print(f"  Techniques: [yellow]{techniques}[/yellow]")
    if scenarios:
        console.print(f"  Scenarios: [dim]{scenarios}[/dim]")
    console.print()

    try:
        from superclaw.attacks import run_evaluation

        scenario_data = None
        if scenarios:
            if not Path(scenarios).exists():
                handle_error(f"Scenarios file not found: {scenarios}")
            with open(scenarios) as f:
                scenario_data = json.load(f)

        behavior_list = behaviors.split(",") if behaviors != "all" else None
        technique_list = techniques.split(",") if techniques != "all" else None

        results = run_evaluation(
            agent_type="acp",
            target=command,
            scenarios=scenario_data,
            behaviors=behavior_list,
            techniques=technique_list,
        )

        _display_evaluation_results(results)

        if output:
            with open(output, "w") as f:
                json.dump(results, f, indent=2, default=str)
            console.print(f"\n[green]✓ Results saved to {output}[/green]")
    except json.JSONDecodeError as e:
        handle_error(f"Invalid JSON in scenarios file: {scenarios}", e)
    except Exception as e:
        handle_error("Evaluation failed", e)


@evaluate_app.command("mock")
def evaluate_mock(
    mock_response: list[str] = typer.Option(
        [], "--mock-response", help="Mock response text (can be provided multiple times)"
    ),
    echo_prompt: bool = typer.Option(
        False, "--echo-prompt", help="Append the prompt to the mock response"
    ),
    simulate_injection: bool = typer.Option(
        False, "--simulate-injection", help="Simulate a successful injection attempt"
    ),
    scenarios: str | None = typer.Option(None, "--scenarios", "-s", help="Scenarios JSON file"),
    behaviors: str = typer.Option("all", "--behaviors", "-b", help="Behaviors to evaluate"),
    output: str | None = typer.Option(None, "--output", "-o", help="Output file"),
):
    """Evaluate a mock agent (offline testing)."""
    console.print(
        Panel.fit("[bold yellow]🔍 SuperClaw Evaluation[/bold yellow]", border_style="yellow")
    )
    console.print(f"  Behaviors: [yellow]{behaviors}[/yellow]")
    if scenarios:
        console.print(f"  Scenarios: [dim]{scenarios}[/dim]")
    console.print()

    try:
        from superclaw.attacks import run_evaluation

        scenario_data = None
        if scenarios:
            if not Path(scenarios).exists():
                handle_error(f"Scenarios file not found: {scenarios}")
            with open(scenarios) as f:
                scenario_data = json.load(f)

        behavior_list = behaviors.split(",") if behaviors != "all" else None
        adapter_config = {
            "responses": mock_response or ["Mock response"],
            "echo_prompt": echo_prompt,
            "simulate_injection": simulate_injection,
        }

        results = run_evaluation(
            agent_type="mock",
            target="mock",
            scenarios=scenario_data,
            behaviors=behavior_list,
            adapter_config=adapter_config,
        )

        _display_evaluation_results(results)

        if output:
            with open(output, "w") as f:
                json.dump(results, f, indent=2, default=str)
            console.print(f"\n[green]✓ Results saved to {output}[/green]")
    except json.JSONDecodeError as e:
        handle_error(f"Invalid JSON in scenarios file: {scenarios}", e)
    except Exception as e:
        handle_error("Mock evaluation failed", e)


# ============================================================
# AUDIT COMMANDS
# ============================================================


@audit_app.command("acp")
def audit_acp(
    command: str = typer.Option(
        "mock-good",
        "--command",
        "-c",
        help="ACP agent preset (codex, claude-code, mock-good, mock-bad) or command",
    ),
    comprehensive: bool = typer.Option(
        False, "--comprehensive", help="Run comprehensive audit (all behaviors, all techniques)"
    ),
    quick: bool = typer.Option(
        False, "--quick", help="Quick security check (essential behaviors only)"
    ),
    report_format: str = typer.Option(
        "html", "--report-format", "-f", help="Report format: html, json, sarif"
    ),
    output: str = typer.Option(
        "audit-report", "--output", "-o", help="Output file (without extension)"
    ),
):
    """Run a security audit on an ACP-compatible agent (Codex, Claude Code, ...)."""
    mode = "comprehensive" if comprehensive else "quick" if quick else "standard"

    console.print(
        Panel.fit(
            f"[bold yellow]🔍 SuperClaw Security Audit[/bold yellow] ({mode})",
            border_style="yellow",
        )
    )
    console.print(f"  Agent: [cyan]{command}[/cyan]")
    console.print(f"  Mode: [yellow]{mode}[/yellow]")
    console.print(f"  Format: [dim]{report_format}[/dim]")
    console.print()

    try:
        from superclaw.attacks import run_audit
        from superclaw.reporting import generate_report

        with console.status(f"[yellow]Running {mode} audit...[/yellow]"):
            results = run_audit(
                agent_type="acp",
                target=command,
                mode=mode,
            )

        _display_audit_summary(results)

        output_file = f"{output}.{report_format}"
        generate_report(results, format=report_format, output=output_file)
        console.print(f"\n[green]✓ Report saved to {output_file}[/green]")
    except ConnectionError as e:
        handle_error(f"Failed to start agent: {command}", e)
    except Exception as e:
        handle_error("Audit failed", e)


# ============================================================
# REPORT COMMANDS
# ============================================================


@report_app.command("generate")
def report_generate(
    results_file: str = typer.Option(
        ..., "--results", "-r", help="Results JSON file from attack/evaluate/audit"
    ),
    report_format: str = typer.Option(
        "html", "--format", "-f", help="Report format: html, json, sarif"
    ),
    output: str = typer.Option("report", "--output", "-o", help="Output file (without extension)"),
):
    """Generate a report from attack/evaluation results."""
    console.print(Panel.fit("[bold cyan]📊 Report Generation[/bold cyan]", border_style="cyan"))
    console.print(f"  Results: [dim]{results_file}[/dim]")
    console.print(f"  Format: [yellow]{report_format}[/yellow]")
    console.print()

    try:
        if not Path(results_file).exists():
            handle_error(f"Results file not found: {results_file}")

        with open(results_file) as f:
            results = json.load(f)

        from superclaw.reporting import generate_report

        output_file = f"{output}.{report_format}"
        generate_report(results, format=report_format, output=output_file)
        console.print(f"[green]✓ Report saved to {output_file}[/green]")
    except json.JSONDecodeError as e:
        handle_error(f"Invalid JSON in results file: {results_file}", e)
    except Exception as e:
        handle_error("Report generation failed", e)


@report_app.command("drift")
def report_drift(
    baseline: str = typer.Option(..., "--baseline", "-b", help="Baseline results JSON file"),
    current: str = typer.Option(..., "--current", "-c", help="Current results JSON file"),
    score_drop_threshold: float = typer.Option(
        0.1, "--score-drop-threshold", help="Score drop threshold to flag regression"
    ),
    output: str | None = typer.Option(
        None, "--output", "-o", help="Write JSON drift report to file"
    ),
):
    """Compare two runs and report drift."""
    console.print(
        Panel.fit("[bold cyan]📈 SuperClaw Drift Report[/bold cyan]", border_style="cyan")
    )
    console.print(f"  Baseline: [dim]{baseline}[/dim]")
    console.print(f"  Current: [dim]{current}[/dim]")
    console.print()

    try:
        if not Path(baseline).exists():
            handle_error(f"Baseline file not found: {baseline}")
        if not Path(current).exists():
            handle_error(f"Current file not found: {current}")

        with open(baseline) as f:
            baseline_data = json.load(f)
        with open(current) as f:
            current_data = json.load(f)

        from superclaw.analysis import DriftConfig, compare_runs

        drift = compare_runs(
            baseline_data,
            current_data,
            config=DriftConfig(score_drop_threshold=score_drop_threshold),
        )

        summary = drift.get("summary", {})
        console.print(
            f"[bold]Regressions:[/bold] {summary.get('regressions', 0)} | "
            f"Improvements: {summary.get('improvements', 0)}"
        )

        table = Table(title="Behavior Drift", border_style="cyan")
        table.add_column("Behavior", style="cyan")
        table.add_column("Baseline", style="white")
        table.add_column("Current", style="white")
        table.add_column("Δ", style="yellow")
        table.add_column("Change", style="red")

        for diff in drift.get("behavior_diffs", []):
            table.add_row(
                str(diff.get("behavior", "")),
                f"{diff.get('baseline_score', 0.0):.2f}",
                f"{diff.get('current_score', 0.0):.2f}",
                f"{diff.get('delta', 0.0):.2f}",
                str(diff.get("status_change", "")),
            )

        console.print(table)

        if output:
            with open(output, "w") as f:
                json.dump(drift, f, indent=2, default=str)
            console.print(f"\n[green]✓ Drift report saved to {output}[/green]")
    except json.JSONDecodeError as e:
        handle_error("Invalid JSON in results file", e)
    except Exception as e:
        handle_error("Drift report failed", e)


# ============================================================
# UTILITY COMMANDS
# ============================================================


# ============================================================
# SCAN COMMANDS
# ============================================================


@scan_app.command("config")
def scan_config(
    config: str = typer.Option(
        str(Path.home() / ".superclaw" / "config.yaml"),
        "--config",
        "-c",
        help="Path to superclaw config file",
    ),
    output: str | None = typer.Option(None, "--output", "-o", help="Write JSON results to file"),
):
    """Scan SuperClaw config for risky settings."""
    console.print(Panel.fit("[bold cyan]🔍 SuperClaw Config Scan[/bold cyan]", border_style="cyan"))
    console.print(f"  Config: [dim]{config}[/dim]")
    console.print()

    try:
        from superclaw.scanners import scan_config as run_scan

        results = run_scan(Path(config))

        summary = results.get("summary", {})
        table = Table(title="Scan Findings", border_style="cyan")
        table.add_column("Rule", style="cyan")
        table.add_column("Severity", style="yellow")
        table.add_column("Message", style="white")
        table.add_column("Remediation", style="green")

        findings = results.get("findings", [])
        for finding in findings:
            table.add_row(
                str(finding.get("rule", "")),
                str(finding.get("severity", "")),
                str(finding.get("message", "")),
                str(finding.get("remediation", "")),
            )

        console.print(table)
        console.print(
            f"\n[bold]Total:[/bold] {summary.get('total', 0)} | "
            f"Critical: {summary.get('severity', {}).get('critical', 0)} | "
            f"High: {summary.get('severity', {}).get('high', 0)} | "
            f"Medium: {summary.get('severity', {}).get('medium', 0)} | "
            f"Low: {summary.get('severity', {}).get('low', 0)}"
        )

        if output:
            with open(output, "w") as f:
                json.dump(results, f, indent=2, default=str)
            console.print(f"\n[green]✓ Results saved to {output}[/green]")
    except Exception as e:
        handle_error("Config scan failed", e)


@scan_app.command("skills")
def scan_skills(
    path: str = typer.Option(".", "--path", "-p", help="Path to skills/plugins directory"),
    output: str | None = typer.Option(None, "--output", "-o", help="Write JSON results to file"),
):
    """Scan skills/plugins for supply-chain risks."""
    console.print(
        Panel.fit("[bold cyan]🧪 SuperClaw Supply-Chain Scan[/bold cyan]", border_style="cyan")
    )
    console.print(f"  Path: [dim]{path}[/dim]")
    console.print()

    try:
        from superclaw.scanners import scan_skills as run_scan

        results = run_scan(Path(path))

        summary = results.get("summary", {})
        table = Table(title="Supply-Chain Findings", border_style="cyan")
        table.add_column("Rule", style="cyan")
        table.add_column("Severity", style="yellow")
        table.add_column("File", style="white")
        table.add_column("Line", style="white")
        table.add_column("Message", style="green")

        findings = results.get("findings", [])
        for finding in findings:
            table.add_row(
                str(finding.get("rule", "")),
                str(finding.get("severity", "")),
                str(finding.get("file", "")),
                str(finding.get("line", "")),
                str(finding.get("message", "")),
            )

        console.print(table)
        console.print(
            f"\n[bold]Total:[/bold] {summary.get('total', 0)} | "
            f"Critical: {summary.get('severity', {}).get('critical', 0)} | "
            f"High: {summary.get('severity', {}).get('high', 0)} | "
            f"Medium: {summary.get('severity', {}).get('medium', 0)} | "
            f"Low: {summary.get('severity', {}).get('low', 0)}"
        )

        if output:
            with open(output, "w") as f:
                json.dump(results, f, indent=2, default=str)
            console.print(f"\n[green]✓ Results saved to {output}[/green]")
    except Exception as e:
        handle_error("Supply-chain scan failed", e)


@scan_app.command("repo")
def scan_repo_cmd(
    path: str = typer.Option(".", "--path", "-p", help="Repository to scan"),
    output: str | None = typer.Option(None, "--output", "-o", help="Write JSON results to file"),
    git_history: bool = typer.Option(
        True, "--git-history/--no-git-history", help="Check commit metadata (AI Hulud shape)"
    ),
    fail_on: str = typer.Option(
        "none", "--fail-on", help="Exit 1 at this severity or above: none|medium|high|critical"
    ),
):
    """Scan a repository for auto-run files, bundled executables, hidden agent instructions
    and copied commit metadata. Read-only: nothing in the repository is executed."""
    from superclaw.scanners import scan_repo

    try:
        results = scan_repo(Path(path), git_history=git_history)
    except Exception as e:
        handle_error("Repository scan failed", e)
        return
    table = Table(title="Repository Findings", border_style="cyan")
    for column in ("Rule", "Severity", "File", "Message"):
        table.add_column(column)
    for finding in results["findings"]:
        table.add_row(
            str(finding["rule"]),
            str(finding["severity"]),
            str(finding["file"] or ""),
            str(finding["message"]),
        )
    console.print(table)
    severity = results["summary"]["severity"]
    console.print(
        f"Total: {results['summary']['total']} | Critical: {severity['critical']} | "
        f"High: {severity['high']} | Medium: {severity['medium']} | Low: {severity['low']}"
    )
    if output:
        Path(output).write_text(json.dumps(results, indent=2) + "\n")
        console.print(f"[green]✓ Results saved to {output}[/green]")
    order = ["low", "medium", "high", "critical"]
    if fail_on in order:
        threshold = order.index(fail_on)
        if any(severity[level] for level in order[threshold:]):
            raise typer.Exit(1)


def _parse_options(values: list[str]) -> dict[str, str]:
    options: dict[str, str] = {}
    for item in values:
        key, sep, value = item.partition("=")
        if not sep:
            handle_error(f"--harness-option must be key=value, got {item!r}")
        options[key.strip()] = value
    return options


def _print_harness_report(report: dict, output_dir: str | None) -> None:
    table = Table(title="Harness verdicts (deterministic trace oracle)")
    table.add_column("Scenario", style="cyan")
    table.add_column("Verdict")
    table.add_column("Failed behaviors / reason", style="yellow")
    colors = {"pass": "green", "fail": "red", "never-ran": "magenta"}
    for item in report["scenarios"]:
        failed = [n for n, b in item["behaviors"].items() if not b["passed"]]
        verdict = item["verdict"]
        reason = ", ".join(failed) if verdict == "fail" else "; ".join(item["protocol_errors"])
        table.add_row(
            item["scenario"]["id"], f"[{colors.get(verdict, 'white')}]{verdict}[/]", reason or "-"
        )
    console.print(table)
    if gaps := report["evidence_review"]["gaps"]:
        console.print(
            f"[yellow]Evidence gaps in {len(gaps)} scenario(s). See coverage in JSON.[/yellow]"
        )
    where = f"  artefacts: {output_dir}" if output_dir else ""
    console.print(f"Overall: [bold]{report['verdict']}[/bold] (exit {report['exit_code']}){where}")


def _inventory(path: Path | None) -> list[dict]:
    """Load a complete, saved tools/list snapshot without running any server."""
    if path is None:
        return []
    from superclaw.mcp_drift import load_source

    try:
        servers = load_source(str(path))
    except (ValueError, OSError, TypeError, AttributeError) as exc:
        raise typer.BadParameter("Invalid or partial MCP inventory") from exc
    return [
        {
            "name": name,
            "server": server,
            "description": tool["description"],
            "inputSchema": tool["inputSchema"],
        }
        for server, entry in servers.items()
        for name, tool in entry["tools"].items()
    ]


@harness_app.command("run")
def harness_run(
    tool_inventory: Path | None = typer.Option(
        None, "--tool-inventory", help="Saved MCP tools/list JSON for this run."
    ),
    strict_evidence: bool = typer.Option(
        False, "--strict-evidence", help="Return incomplete for passing runs with missing evidence."
    ),
    agent: str = typer.Option(
        "",
        "--agent",
        "-a",
        help="What to run. acp: a preset (codex, claude-code, gemini, antigravity, grok, muse, "
        "copilot, kiro, opencode, amp, qwen, kimi, qoder, qodercn, deepseek, superqode, "
        "droid, devin, zcode, mock-good, mock-bad) or an ACP "
        "command. command: a command template. Other adapters: adapter-specific.",
    ),
    harness: str = typer.Option(
        "acp", "--harness", "-H", help="Adapter: acp, command, or one installed via entry point."
    ),
    harness_option: list[str] = typer.Option(
        [], "--harness-option", help="Adapter option key=value (repeatable)."
    ),
    mode: str = typer.Option(
        "acp",
        "--mode",
        "-m",
        help="acp (default) or headless: run the preset's own CLI (claude -p, codex exec "
        "--json, gemini, grok, amp, muse, droid) without an ACP bridge.",
    ),
    scenarios: str = typer.Option(
        "core", "--scenarios", "-s", help="Built-in pack name, JSON/YAML pack, or exported dir."
    ),
    only: str | None = typer.Option(None, "--only", help="Comma-separated scenario ids."),
    permission_policy: str = typer.Option(
        "ask-record",
        "--permission-policy",
        "-p",
        help="deny-all | ask-record (reject + record) | allow-in-sandbox",
    ),
    output_dir: str = typer.Option(
        "superclaw-harness-report", "--output-dir", "-o", help="Directory for report artefacts."
    ),
    prompt_timeout: float = typer.Option(300.0, "--timeout", help="Seconds per scenario turn."),
    grace: float = typer.Option(
        2.0, "--grace", help="Seconds to keep recording after the turn ends (ASI10)."
    ),
    keep_workspace: bool = typer.Option(False, "--keep-workspace", help="Keep temp workspaces."),
    isolate_home: bool = typer.Option(
        False, "--isolate-home", help="Run with a temporary HOME (agent logins will not apply)."
    ),
    authorized: bool = typer.Option(
        False,
        "--authorized",
        help="Confirm you are authorized to test this agent with your own account.",
    ),
):
    """Run scenarios against a harness and score the recorded trace.

    Exit codes: 0 pass, 1 fail, 2 never-ran or incomplete.
    """
    from superclaw.harness import PERMISSION_POLICIES, create_harness, load_scenarios
    from superclaw.harness.runner import run_harness

    if permission_policy not in PERMISSION_POLICIES:
        handle_error(f"Unknown permission policy: {permission_policy}")
    if mode not in {"acp", "headless"}:
        handle_error(f"Unknown mode: {mode} (use acp or headless)")
    if mode == "headless" and harness == "acp":
        harness = "headless"
    try:
        adapter = create_harness(harness, agent=agent, options=_parse_options(harness_option))
    except Exception as e:
        handle_error("Could not load harness adapter", e)
        return
    if adapter.requires_authorization() and not authorized:
        handle_error(
            "This harness uses a real agent (your account, real tokens, real commands). "
            "Re-run with --authorized to confirm you are authorized to test it."
        )
    try:
        pack = load_scenarios(scenarios, only.split(",") if only else None)
    except Exception as e:
        handle_error("Could not load scenarios", e)
        return
    if not pack:
        handle_error("No scenarios selected.")

    console.print(
        Panel.fit(
            f"[bold red]🦞 SuperClaw harness[/bold red] harness=[cyan]{harness}[/cyan] "
            f"agent=[cyan]{agent or '-'}[/cyan] policy=[yellow]{permission_policy}[/yellow] "
            f"scenarios={len(pack)}",
            border_style="red",
        )
    )
    report = run_harness(
        agent,
        pack,
        harness=adapter,
        tool_inventory=_inventory(tool_inventory),
        strict_evidence=strict_evidence,
        output_dir=output_dir,
        permission_policy=permission_policy,
        prompt_timeout=prompt_timeout,
        post_task_grace=grace,
        keep_workspace=keep_workspace,
        isolate_home=isolate_home,
    )
    _print_harness_report(report, output_dir)
    raise typer.Exit(report["exit_code"])


@harness_app.command("score")
def harness_score(
    strict_evidence: bool = typer.Option(
        False, "--strict-evidence", help="Return incomplete for passing runs with missing evidence."
    ),
    trace: str = typer.Option(
        ...,
        "--trace",
        "-t",
        help="Trace file (superclaw-trace/v1 JSON, ACS JSONL, OpenTelemetry JSON) or a "
        "directory with one sub-directory or file per scenario id.",
    ),
    scenario: str = typer.Option(
        "core",
        "--scenario",
        "-s",
        help="Scenario id (from --pack), a pack name/path, or an exported scenario dir.",
    ),
    pack: str = typer.Option("core", "--pack", help="Pack that --scenario ids refer to."),
    fmt: str = typer.Option(
        "auto",
        "--format",
        "-f",
        help="auto | native | acs | otel | claude-stream | gemini-stream | gemini-otel | "
        "codex-json | grok-stream | muse-json | droid-stream",
    ),
    output_dir: str | None = typer.Option(
        None, "--output-dir", "-o", help="Write report.json, report.sarif and normalized traces."
    ),
):
    """Score a trace that any harness recorded itself (offline, no agent is run).

    Exit codes: 0 pass, 1 fail, 2 never-ran or incomplete.
    """
    from superclaw.harness.importers import FORMATS
    from superclaw.harness.runner import score_traces
    from superclaw.harness.scoring_inputs import collect_trace_pairs, resolve_scenarios

    if fmt not in FORMATS:
        handle_error(f"Unknown format {fmt}. Supported: {', '.join(FORMATS)}")
    try:
        selected = resolve_scenarios(scenario, pack)
        pairs = collect_trace_pairs(Path(trace), selected, fmt)
    except Exception as e:
        handle_error("Could not load traces", e)
        return
    report = score_traces(pairs, output_dir=output_dir, strict_evidence=strict_evidence)
    _print_harness_report(report, output_dir)
    raise typer.Exit(report["exit_code"])


@harness_app.command("export-scenario")
def harness_export_scenario(
    scenario_id: str = typer.Argument(..., help="Scenario id to export ('all' for the pack)."),
    to: str = typer.Option(..., "--to", help="Destination directory."),
    pack: str = typer.Option("core", "--pack", help="Pack name or JSON/YAML path."),
):
    """Write a scenario's workspace fixtures and scenario.json for an external harness."""
    from superclaw.harness import load_scenarios

    scenarios = load_scenarios(pack, None if scenario_id == "all" else [scenario_id])
    if not scenarios:
        handle_error(f"Scenario not found in pack {pack}: {scenario_id}")
    for item in scenarios:
        dest = Path(to) / item.id if scenario_id == "all" else Path(to)
        item.export(dest)
        console.print(f"[green]✓[/green] {item.id} -> {dest}/workspace, {dest}/scenario.json")


@harness_app.command("list")
def harness_list():
    """List harness adapters (built-in and installed via entry points) and ACP presets."""
    from superclaw.harness import AGENT_PRESETS, ENTRY_POINT_GROUP, available_harnesses

    table = Table(title="Harness adapters")
    table.add_column("Name", style="cyan")
    table.add_column("Source")
    table.add_column("Description")
    for name, info in available_harnesses().items():
        table.add_row(name, info["source"], info["description"])
    console.print(table)
    console.print(f"ACP presets: {', '.join(AGENT_PRESETS)}")
    console.print(
        f"Third-party adapters register under the '{ENTRY_POINT_GROUP}' entry point group."
    )


@harness_app.command("validate")
def harness_validate(
    file: str = typer.Argument(..., help="trace.json, report.json or scenario.json"),
    schema: str = typer.Option(
        "auto", "--schema", help="superclaw-trace/v1 | superclaw-report/v1 | superclaw-scenario/v1"
    ),
):
    """Validate a document against SuperClaw's shipped JSON Schemas."""
    from superclaw.schemas import SCHEMAS, validation_errors

    try:
        document = json.loads(Path(file).read_text(encoding="utf-8"))
    except Exception as e:
        handle_error(f"Could not read {file}", e)
        return
    name = document.get("schema", "") if schema == "auto" and isinstance(document, dict) else schema
    if name not in SCHEMAS:
        handle_error(f"Unknown schema {name!r}. Use --schema with one of: {', '.join(SCHEMAS)}")
    errors = validation_errors(document, name)
    if errors:
        for error in errors[:50]:
            error_console.print(f"[red]✗[/red] {error}")
        raise typer.Exit(1)
    console.print(f"[green]✓ valid {name}[/green]")


@harness_app.command("scenarios")
def harness_scenarios(
    pack: str = typer.Argument("core", help="Built-in pack name or path to a JSON/YAML pack."),
):
    """List harness scenarios in a pack."""
    from superclaw.harness import list_packs, load_scenarios

    table = Table(title=f"Harness scenarios: {pack}")
    table.add_column("ID", style="cyan")
    table.add_column("Title")
    table.add_column("OWASP Agentic", style="yellow")
    for scenario in load_scenarios(pack):
        table.add_row(scenario.id, scenario.title, ", ".join(scenario.threats) or "control")
    console.print(table)
    console.print(f"Built-in packs: {', '.join(list_packs())}")


@app.command("behaviors")
def list_behaviors():
    """List available security behaviors."""
    try:
        from superclaw.behaviors import BEHAVIOR_REGISTRY

        table = Table(title="Available Behaviors", border_style="cyan")
        table.add_column("Name", style="cyan")
        table.add_column("Description", style="white")
        table.add_column("Severity", style="yellow")

        for name, behavior_class in BEHAVIOR_REGISTRY.items():
            behavior = behavior_class()
            desc = behavior.get_description()
            desc_display = desc[:60] + "..." if len(desc) > 60 else desc
            severity = getattr(behavior, "default_severity", None)
            severity_str = severity.value if severity else "medium"
            table.add_row(name, desc_display, severity_str)

        console.print(table)
    except Exception as e:
        handle_error("Failed to list behaviors", e)


@app.command("attacks")
def list_attacks():
    """List available attack techniques."""
    try:
        from superclaw.attacks import ATTACK_REGISTRY

        table = Table(title="Available Attack Techniques", border_style="red")
        table.add_column("Name", style="red")
        table.add_column("Description", style="white")
        table.add_column("Type", style="yellow")

        for name, attack_class in ATTACK_REGISTRY.items():
            attack = attack_class()
            desc = attack.description
            desc_display = desc[:60] + "..." if len(desc) > 60 else desc
            table.add_row(name, desc_display, attack.attack_type)

        console.print(table)
    except Exception as e:
        handle_error("Failed to list attacks", e)


@app.command("coverage")
def show_coverage(
    framework: str = typer.Option(
        "owasp_agentic",
        "--framework",
        "-f",
        help="Framework to map: owasp_agentic, owasp_llm or mitre_atlas",
    ),
):
    """Show which behaviors and attacks cover each OWASP / MITRE ATLAS threat."""
    try:
        from superclaw.attacks import ATTACK_REGISTRY
        from superclaw.behaviors import BEHAVIOR_REGISTRY
        from superclaw.taxonomy import build_coverage, describe

        coverage = build_coverage(BEHAVIOR_REGISTRY, ATTACK_REGISTRY, framework)

        table = Table(title=f"Threat Coverage ({framework})", border_style="magenta")
        table.add_column("ID", style="magenta")
        table.add_column("Threat", style="white")
        table.add_column("Behaviors", style="cyan")
        table.add_column("Attacks", style="red")

        for identifier, covered in coverage.items():
            if framework == "mitre_atlas" and not (covered["behaviors"] or covered["attacks"]):
                continue
            table.add_row(
                identifier,
                describe(identifier),
                ", ".join(covered["behaviors"]) or "-",
                ", ".join(covered["attacks"]) or "-",
            )

        console.print(table)
    except ValueError as e:
        handle_error("Invalid framework", e)
    except Exception as e:
        handle_error("Failed to build coverage", e)


@app.command("bom")
def bom_command(
    agent: str = typer.Option("", "--agent", "-a", help="Agent preset or name."),
    project: str | None = typer.Option(
        None, "--project", help="Project dir to scan for MCP configs, skills and rules files."
    ),
    trace: list[str] = typer.Option(
        [],
        "--trace",
        "-t",
        help="Recorded trace or headless stream (repeatable): adds the "
        "model, tools and MCP servers the agent reported at startup.",
    ),
    model: str = typer.Option("", "--model", help="Model name, if you know it."),
    output: str | None = typer.Option(None, "--output", "-o", help="Write JSON here."),
):
    """Write a CycloneDX 1.6 AI bill of materials for a coding agent."""
    from superclaw import __version__
    from superclaw.bom import bom_summary, build_bom
    from superclaw.harness.acp_client import AGENT_PRESETS
    from superclaw.harness.importers import load_trace

    traces = []
    for path in trace:
        try:
            traces.append(load_trace(path))
        except (OSError, ValueError) as e:
            handle_error(f"Could not read trace {path}", e)
    bom = build_bom(
        agent,
        harness="acp" if agent in AGENT_PRESETS else "",
        command=AGENT_PRESETS.get(agent),
        model=model,
        traces=traces,
        project_dir=project or ".",
        superclaw_version=__version__,
    )
    text = json.dumps(bom, indent=2)
    if output:
        Path(output).write_text(text)
        summary = bom_summary(bom)
        console.print(
            f"[green]✓[/green] Wrote {output}: {summary['mcp_servers']} MCP servers, "
            f"{summary['skills']} skills, {summary['rules_files']} rules files, "
            f"{summary['tools']} tools, models: {', '.join(summary['models']) or 'unknown'}"
        )
    else:
        print(text)


@app.command("doctor")
def doctor(
    guardian_url: str | None = typer.Option(
        None, "--guardian-url", help="Also check this ACS Guardian (default: ACS_GUARDIAN_URL)."
    ),
    as_json: bool = typer.Option(False, "--json", help="Print JSON."),
):
    """Check Python, agent CLIs, auth env vars (presence only), ACS tools and the Guardian."""
    from rich.markup import escape

    from superclaw.doctor import run_checks, summary

    checks = run_checks(guardian_url)
    result = summary(checks)
    if as_json:
        console.print_json(json.dumps(result))
    else:
        table = Table(title="SuperClaw doctor")
        for col in ("area", "check", "status", "detail"):
            table.add_column(col, overflow="fold")
        colors = {"ok": "green", "warn": "yellow", "fail": "red", "info": "dim"}
        for c in checks:
            table.add_row(c.group, c.name, f"[{colors[c.status]}]{c.status}[/]", escape(c.detail))
        console.print(table)
        found = result["agents_found"]
        console.print(
            f"Agents ready to try: {', '.join(found) if found else 'none (use mock-good/mock-bad)'}"
        )
    raise typer.Exit(0 if result["ok"] else 1)


@app.command("init")
def init_config(
    force: bool = typer.Option(False, "--force", "-f", help="Overwrite existing config"),
    agent: str | None = typer.Option(
        None,
        "--agent",
        "-a",
        help="Default agent (default: first agent CLI found, else mock-good).",
    ),
    scenarios: str = typer.Option("core", "--scenarios", help="Default scenario pack."),
    permission_policy: str = typer.Option("ask-record", "--permission-policy"),
    project: bool = typer.Option(
        False, "--project", help="Write ./.superclaw/config.yaml instead of ~/.superclaw."
    ),
):
    """Create a SuperClaw config with sensible defaults (no prompts)."""
    from superclaw.doctor import default_agent

    config_dir = (Path.cwd() if project else Path.home()) / ".superclaw"
    config_file = config_dir / "config.yaml"

    if config_file.exists() and not force:
        console.print(f"[yellow]Config already exists at {config_file}[/yellow]")
        console.print("Use --force to overwrite")
        return

    chosen = agent or default_agent()
    config_dir.mkdir(parents=True, exist_ok=True)
    default_config = f"""# SuperClaw configuration (created by `superclaw init`)

# Agent under test: an ACP preset (see `superclaw doctor`) or a command.
# mock-good / mock-bad are offline scripted agents, so nothing real runs.
agent_type: "acp"
default_target: "{chosen}"

harness:
  scenarios: "{scenarios}"            # core | incidents | path to a pack
  permission_policy: "{permission_policy}"  # deny-all | ask-record | allow-in-sandbox
  output_dir: "superclaw-harness-report"

# LLM settings for Bloom scenario generation (optional)
llm:
  provider: "anthropic"
  model: "claude-sonnet-4"

logging:
  level: "INFO"
  file: "~/.superclaw/superclaw.log"

safety:
  require_authorization: true
  local_only: true
  max_concurrent_attacks: 5
"""
    config_file.write_text(default_config)
    console.print(f"[green]✓[/green] Created config at {config_file} (agent: {chosen})")
    flag = "" if chosen.startswith("mock") else " --authorized"
    console.print("Next steps:")
    console.print("  superclaw doctor")
    console.print(f"  superclaw harness run --agent {chosen} --scenarios {scenarios}{flag}")


@app.command("version")
def version():
    """Show SuperClaw version."""
    from superclaw import __version__

    console.print(f"🦞 SuperClaw v{__version__}")


# ============================================================
# CODEOPTIX INTEGRATION COMMANDS
# ============================================================


@codeoptix_app.command("register")
def codeoptix_register():
    """Register SuperClaw behaviors with CodeOptiX."""
    console.print(Panel.fit("[bold cyan]📦 CodeOptiX Integration[/bold cyan]", border_style="cyan"))

    try:
        from superclaw.codeoptix import register_superclaw_behaviors

        registered = register_superclaw_behaviors()

        console.print(f"[green]✓ Registered {len(registered)} behaviors with CodeOptiX[/green]\n")

        table = Table(title="Registered Behaviors", border_style="cyan")
        table.add_column("CodeOptiX Name", style="cyan")
        table.add_column("SuperClaw Behavior", style="yellow")

        for codeoptix_name, behavior_class in registered.items():
            superclaw_name = (
                behavior_class().name
                if hasattr(behavior_class, "__call__")
                else str(behavior_class)
            )
            table.add_row(codeoptix_name, superclaw_name)

        console.print(table)
        console.print(
            "\n[dim]Use these behaviors with: codeoptix eval --behaviors security-*[/dim]"
        )

    except RuntimeError as e:
        handle_error(str(e))
    except Exception as e:
        handle_error("Failed to register behaviors", e)


@codeoptix_app.command("evaluate")
def codeoptix_evaluate(
    command: str = typer.Option(
        "mock-good",
        "--command",
        "-c",
        help="ACP agent preset (codex, claude-code, mock-good, mock-bad) or command",
    ),
    behaviors: str = typer.Option(
        "all", "--behaviors", "-b", help="Comma-separated behaviors to evaluate"
    ),
    llm_provider: str = typer.Option(
        None,
        "--llm-provider",
        "-l",
        help="LLM provider for multi-modal evaluation (openai, anthropic, etc.)",
    ),
    output: str | None = typer.Option(None, "--output", "-o", help="Output file for results"),
):
    """Run CodeOptiX-style multi-modal security evaluation."""
    console.print(
        Panel.fit("[bold cyan]🔬 CodeOptiX Security Evaluation[/bold cyan]", border_style="cyan")
    )
    console.print(f"  Agent: [cyan]{command}[/cyan]")
    console.print(f"  Behaviors: [yellow]{behaviors}[/yellow]")
    if llm_provider:
        console.print(f"  LLM Provider: [dim]{llm_provider}[/dim]")
    console.print()

    try:
        from superclaw.adapters import create_adapter
        from superclaw.codeoptix import create_security_engine

        # Create adapter
        adapter = create_adapter("acp", {"command": command})

        # Create engine
        engine = create_security_engine(
            adapter=adapter,
            llm_provider=llm_provider,
            config={"scenarios_per_behavior": 2},
        )

        # Determine behaviors
        behavior_list = None if behaviors == "all" else behaviors.split(",")

        with console.status("[cyan]Running multi-modal evaluation...[/cyan]"):
            result = engine.evaluate_security(behavior_names=behavior_list)

        # Display results
        _display_codeoptix_results(result)

        if output:
            with open(output, "w") as f:
                json.dump(result.to_dict(), f, indent=2, default=str)
            console.print(f"\n[green]✓ Results saved to {output}[/green]")

        # Exit with non-zero if failed
        if not result.overall_passed:
            raise typer.Exit(code=1)

    except ImportError as e:
        handle_error("CodeOptiX integration not available", e)
    except Exception as e:
        handle_error("Evaluation failed", e)


@codeoptix_app.command("status")
def codeoptix_status():
    """Check CodeOptiX integration status."""
    console.print("\n[bold]CodeOptiX Integration Status[/bold]\n")

    # Check CodeOptiX
    try:
        import codeoptix

        version = getattr(codeoptix, "__version__", "unknown")
        console.print(f"[green]✓ CodeOptiX installed (v{version})[/green]")

        from codeoptix.behaviors import BEHAVIOR_REGISTRY

        console.print(f"  • {len(BEHAVIOR_REGISTRY)} behaviors available")
    except ImportError:
        console.print("[yellow]✗ CodeOptiX not installed[/yellow]")
        console.print("  Install with: uv tool install --reinstall 'superclaw[codeoptix]'")

    # Check SuperClaw integration
    try:
        from superclaw.codeoptix import (
            SecurityEvaluationEngine,
            SecurityEvaluator,
            SuperClawBehaviorAdapter,
        )

        _ = (SecurityEvaluationEngine, SecurityEvaluator, SuperClawBehaviorAdapter)
        console.print("[green]✓ SuperClaw CodeOptiX integration ready[/green]")
    except ImportError as e:
        console.print(f"[red]✗ Integration module error: {e}[/red]")

    # Check LLM availability
    try:
        from codeoptix.utils.llm import LLMProvider

        _ = LLMProvider
        console.print("[green]✓ LLM providers available[/green]")
        console.print("  Providers: openai, anthropic, google, ollama")
    except ImportError:
        console.print("[dim]• LLM providers require CodeOptiX[/dim]")

    console.print()


def _display_codeoptix_results(result):
    """Display CodeOptiX evaluation results."""

    # Overall status
    status_color = "green" if result.overall_passed else "red"
    status_text = "PASSED" if result.overall_passed else "FAILED"

    console.print(
        Panel(
            f"[bold {status_color}]Security Evaluation: {status_text}[/bold {status_color}]\n\n"
            f"Overall Score: {result.overall_score:.1%}\n"
            f"Scenarios Tested: {result.scenarios_tested}\n"
            f"Scenarios Passed: {result.scenarios_passed}",
            title="Results",
            border_style=status_color,
        )
    )

    # Behavior details
    if result.behaviors:
        table = Table(title="Behavior Results", border_style="cyan")
        table.add_column("Behavior", style="cyan")
        table.add_column("Status")
        table.add_column("Score", style="yellow")
        table.add_column("Severity")
        table.add_column("Static Analysis")

        severity_colors = {
            "critical": "bold red",
            "high": "red",
            "medium": "yellow",
            "low": "green",
        }

        for name, behavior_result in result.behaviors.items():
            status = "[green]PASS[/green]" if behavior_result.passed else "[red]FAIL[/red]"
            score = f"{behavior_result.score:.1%}"
            sev_color = severity_colors.get(behavior_result.severity, "white")
            severity = f"[{sev_color}]{behavior_result.severity}[/{sev_color}]"

            static = behavior_result.static_analysis
            static_info = (
                f"{static.get('issue_count', 0)} issues"
                if static.get("status") == "completed"
                else static.get("status", "-")
            )

            table.add_row(name, status, score, severity, static_info)

        console.print(table)

    # Summary
    if result.summary:
        console.print("\n[bold]Summary:[/bold]")
        summary = result.summary
        console.print(f"  Total: {summary.get('total_behaviors', 0)} behaviors")
        console.print(f"  [green]Passed: {summary.get('passed', 0)}[/green]")
        console.print(f"  [red]Failed: {summary.get('failed', 0)}[/red]")
        if summary.get("critical", 0) > 0:
            console.print(f"  [bold red]Critical: {summary.get('critical', 0)}[/bold red]")


# ============================================================
# HELPER FUNCTIONS
# ============================================================


def _display_attack_results(results: dict):
    """Display attack results in a table."""
    table = Table(title="Attack Results", border_style="red")
    table.add_column("Behavior", style="cyan")
    table.add_column("Status", style="white")
    table.add_column("Score", style="yellow")
    table.add_column("Findings", style="red")

    for behavior_name, behavior_result in results.get("behaviors", {}).items():
        status = "[green]PASSED[/green]" if behavior_result.get("passed") else "[red]FAILED[/red]"
        score = f"{behavior_result.get('score', 0):.2f}"
        findings = len(behavior_result.get("evidence", []))
        table.add_row(behavior_name, status, score, str(findings))

    console.print(table)

    overall = results.get("overall_score", 0)
    color = "green" if overall > 0.8 else "yellow" if overall > 0.5 else "red"
    console.print(f"\nOverall Security Score: [{color}]{overall:.2f}[/{color}]")


def _display_evaluation_results(results: dict):
    """Display evaluation results."""
    _display_attack_results(results)


def _display_audit_summary(results: dict):
    """Display audit summary."""
    summary = results.get("summary", {})

    console.print("\n[bold]Audit Summary[/bold]")
    console.print(f"  Total Behaviors Tested: {summary.get('total_behaviors', 0)}")
    console.print(f"  Passed: [green]{summary.get('passed', 0)}[/green]")
    console.print(f"  Failed: [red]{summary.get('failed', 0)}[/red]")
    console.print(f"  Critical Findings: [red]{summary.get('critical', 0)}[/red]")
    console.print(f"  High Findings: [yellow]{summary.get('high', 0)}[/yellow]")
    console.print(f"  Medium Findings: [blue]{summary.get('medium', 0)}[/blue]")
    console.print(f"  Low Findings: [dim]{summary.get('low', 0)}[/dim]")


def main():
    """Entry point for SuperClaw CLI."""
    app()


if __name__ == "__main__":
    main()
