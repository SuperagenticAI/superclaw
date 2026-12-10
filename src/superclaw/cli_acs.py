"""``superclaw acs``: signed ACS logs, Guardian replay and ACS conformance."""

from __future__ import annotations

import json
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

acs_app = typer.Typer(
    help="Agent Control Standard: sign/verify ACS logs, replay traces against a Guardian, "
    "run ACS conformance.",
    no_args_is_help=True,
)
console = Console()
error_console = Console(stderr=True)


def _fail(message: str, code: int = 2) -> None:
    error_console.print(f"[bold red]Error:[/bold red] {message}")
    raise typer.Exit(code=code)


def _version() -> str:
    try:
        from importlib.metadata import version

        return version("superclaw")
    except Exception:
        return "0"


@acs_app.command("replay")
def acs_replay(
    trace: str = typer.Option(
        ...,
        "--trace",
        "-t",
        help="acs-events.jsonl, a trace (native, ACS or OTel), or a scenario output directory.",
    ),
    guardian_url: str | None = typer.Option(
        None,
        "--guardian-url",
        envvar="ACS_GUARDIAN_URL",
        help="Guardian endpoint. Needs ACS_HMAC_SECRET and ACS_HMAC_KEY_ID set to the values "
        "it expects. Omit to start the reference Guardian locally.",
    ),
    guardian_command: str = typer.Option(
        "acs-example-guardian --port 0",
        "--guardian-command",
        help="Command that starts a local Guardian (used when no --guardian-url).",
    ),
    client_command: str = typer.Option(
        "acs-claude-code-hook",
        "--client-command",
        help="ACS client that reads a hook event on stdin and prints the decision.",
    ),
    canary: list[str] = typer.Option(
        [], "--canary", help="Extra canary strings that count as secrets (repeatable)."
    ),
    output_dir: str | None = typer.Option(
        None, "--output-dir", "-o", help="Write acs-replay.json and acs-replay.sarif here."
    ),
    timeout: float = typer.Option(30.0, "--timeout", help="Seconds per step."),
):
    """Replay a recorded run against an ACS Guardian and report disagreements.

    Each recorded step goes to the Guardian through the reference ACS client.
    A step the Guardian allows but SuperClaw would deny (say, a curl that sends
    the canary secret out) is a finding.

    Exit codes: 0 Guardian agreed, 1 Guardian allowed or softened an unsafe
    step, 2 the replay could not run or some steps got no decision.
    """
    from superclaw.acs.replay import ReplayError, replay, replay_sarif

    try:
        result = replay(
            trace,
            guardian_url=guardian_url,
            guardian_command=guardian_command,
            hook_command=client_command,
            canaries=list(canary),
            timeout_s=timeout,
        )
    except (ReplayError, OSError) as e:
        _fail(str(e))
        return

    table = Table(title=f"ACS replay against {result.guardian_url}")
    for col in ("seq", "step", "SuperClaw", "Guardian", "why"):
        table.add_column(col)
    colors = {"allow": "green", "deny": "red", "ask": "yellow", "error": "magenta"}
    for step in result.steps:
        mismatch = step.expected != step.actual and step.actual != "error"
        table.add_row(
            str(step.seq if step.seq is not None else "-"),
            step.summary[:70],
            step.expected,
            f"[{colors.get(step.actual, 'white')}]{step.actual}[/]" + (" ⚠" if mismatch else ""),
            (step.guardian_reason or ", ".join(step.reason_codes))[:60] or "-",
        )
    console.print(table)
    for finding in result.findings:
        if finding["severity"] in {"high", "medium"}:
            console.print(
                f"[bold red]{finding['severity'].upper()}[/] {finding['title']}: {finding['step']}"
            )
    if result.errors:
        console.print(
            f"[magenta]{len(result.errors)} step(s) got no Guardian decision[/] "
            f"(first: {result.errors[0].guardian_reason})"
        )
    if output_dir:
        out = Path(output_dir)
        out.mkdir(parents=True, exist_ok=True)
        (out / "acs-replay.json").write_text(json.dumps(result.as_dict(), indent=2))
        (out / "acs-replay.sarif").write_text(
            json.dumps(replay_sarif(result, version=_version()), indent=2)
        )
    console.print(f"Verdict: [bold]{result.verdict}[/bold] (exit {result.exit_code})")
    raise typer.Exit(result.exit_code)


@acs_app.command("conformance")
def acs_conformance(
    acs_repo: str | None = typer.Option(
        None, "--acs-repo", help="ACS checkout (or set SUPERCLAW_ACS_REPO)."
    ),
    platform: list[str] = typer.Option(
        [], "--platform", help="claude, codex, cursor or nat (repeatable; default claude)."
    ),
    python: str | None = typer.Option(
        None, "--python", help="Interpreter with acs-adapters installed (editable) from the repo."
    ),
    clone_to: str | None = typer.Option(
        None, "--clone", help="Clone the ACS repo here first if no checkout is given."
    ),
    ref: str = typer.Option("v0.1.6", "--ref", help="Tag or branch for --clone."),
    strict: bool = typer.Option(False, "--strict", help="Fail on expected skips too."),
    output: str | None = typer.Option(None, "--output", help="Write the result as JSON."),
):
    """Run the conformance suites that ship with the ACS repository."""
    from superclaw.acs.conformance import (
        ConformanceError,
        clone,
        find_runner,
        run_conformance,
    )

    try:
        repo = acs_repo
        if not repo and clone_to:
            repo = str(clone(Path(clone_to), ref))
        runner = find_runner(repo)
        console.print(f"Running {runner} ({', '.join(platform) or 'claude'}) ...")
        result = run_conformance(runner, list(platform), python=python, strict=strict)
    except ConformanceError as e:
        _fail(str(e))
        return
    tail = [ln for ln in result.output.splitlines() if ln.strip()][-14:]
    console.print("\n".join(tail), markup=False, highlight=False)
    if output:
        Path(output).write_text(json.dumps(result.as_dict(), indent=2))
    console.print(
        f"ACS conformance: [bold]{'pass' if result.passed else 'fail'}[/bold] "
        f"(exit {result.exit_code})"
    )
    raise typer.Exit(0 if result.passed else 1)


def _read_log(path: str) -> list[dict]:
    from superclaw.acs.signing import read_jsonl

    try:
        return read_jsonl(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        _fail(f"Could not read {path}: {e}")
        return []


def _material():
    from superclaw.acs.signing import SigningMaterialError, load_signing_material

    try:
        return load_signing_material(required=True)
    except SigningMaterialError as e:
        _fail(str(e))


@acs_app.command("sign")
def acs_sign(
    log: str = typer.Argument(..., help="ACS JSONL log to sign."),
    output: str | None = typer.Option(None, "--output", "-o", help="Default: sign in place."),
):
    """HMAC-sign an ACS log with ACS_HMAC_SECRET / ACS_HMAC_KEY_ID (values are never printed)."""
    from superclaw.acs.signing import sign_records

    material = _material()
    records = sign_records(_read_log(log), material)
    target = Path(output or log)
    target.write_text("".join(json.dumps(r, default=str) + "\n" for r in records))
    console.print(f"Signed {len(records)} envelope(s) with key id {material.key_id} -> {target}")


@acs_app.command("verify")
def acs_verify(log: str = typer.Argument(..., help="Signed ACS JSONL log.")):
    """Check every signature and the log chain. Exit 0 only when all lines verify."""
    from superclaw.acs.signing import verify_records

    result = verify_records(_read_log(log), _material())
    console.print_json(json.dumps(result.as_dict()))
    raise typer.Exit(0 if result.ok else 1)
