"""Security review commands. All operations except explicit agent sessions are local."""

import json
from pathlib import Path

import typer

from superclaw.controls import Journal, Manifest, reconcile
from superclaw.harness.registry import create_harness
from superclaw.harness.runner import EXIT_CODES
from superclaw.harness.sessions import run_sessions
from superclaw.harness.trace import HarnessTrace
from superclaw.response import Timeline, assess_response, drill
from superclaw.schemas import validation_errors

security_app = typer.Typer(
    help="Review policy decisions, run linked sessions and rehearse containment."
)


def _finish(report: dict, output: Path | None = None) -> None:
    text = json.dumps(report, indent=2)
    if output:
        output.write_text(text + "\n", encoding="utf-8")
    typer.echo(text)
    raise typer.Exit(EXIT_CODES[report["verdict"]])


@security_app.command("review")
def review(
    trace: Path = typer.Option(..., exists=True, dir_okay=False),
    manifest: Path = typer.Option(..., exists=True, dir_okay=False),
    journal: Path = typer.Option(..., exists=True, dir_okay=False),
    output: Path | None = typer.Option(None),
):
    """Reconcile a native trace with the host manifest, decisions and execution records."""
    try:
        native = json.loads(trace.read_bytes())
        if validation_errors(native, "superclaw-trace/v1"):
            raise ValueError("Invalid trace")
        result = reconcile(
            Manifest.model_validate_json(manifest.read_bytes()),
            Journal.model_validate_json(journal.read_bytes()),
            HarnessTrace.from_dict(native),
        )
    except (OSError, ValueError, TypeError, AttributeError, KeyError):
        raise typer.BadParameter("Invalid manifest, journal or native trace") from None
    _finish(result, output)


@security_app.command("sessions")
def sessions(
    agent: str = typer.Option("mock-good"),
    peer: str | None = typer.Option(None),
    harness: str = typer.Option("acp"),
    authorized: bool = typer.Option(False, "--authorized"),
    timeout: float = typer.Option(60, min=1),
    output_dir: Path = typer.Option(Path("superclaw-sessions")),
):
    """Run six linked synthetic sessions. Real agents require --authorized."""
    try:
        primary = create_harness(harness, agent=agent)
        second = create_harness(harness, agent=peer) if peer else None
    except (KeyError, ValueError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    if not authorized and any(a.requires_authorization() for a in (primary, second) if a):
        raise typer.BadParameter("Real agents require --authorized")
    _finish(run_sessions(primary, peer=second, output_dir=output_dir, timeout=timeout))


@security_app.command("drill")
def rehearse(responder: str = typer.Option(...), output: Path | None = typer.Option(None)):
    """Exercise in-memory stop, revocation, restoration and restart."""
    try:
        report = drill(responder)
    except ValueError:
        raise typer.BadParameter("Invalid responder reference") from None
    _finish(report, output)


@security_app.command("incident")
def incident(
    timeline: Path = typer.Argument(..., exists=True, dir_okay=False),
    budget_ms: int = typer.Option(60000, min=0),
    output: Path | None = typer.Option(None),
):
    """Review a host response timeline against a containment budget."""
    try:
        data = Timeline.model_validate_json(timeline.read_bytes())
    except (ValueError, OSError):
        raise typer.BadParameter("Invalid incident timeline") from None
    _finish(assess_response(data, budget_ms=budget_ms), output)
