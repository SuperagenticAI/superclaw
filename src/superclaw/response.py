"""Containment drills for an isolated host and review of external response timelines."""

from collections.abc import Callable
from dataclasses import dataclass
from time import monotonic
from typing import Literal

from superclaw.controls import (
    Action,
    Decision,
    Grant,
    Manifest,
    PolicyGate,
    Record,
    Reference,
    Timestamp,
)


class Event(Record):
    kind: Literal[
        "detected", "stopped", "revoked", "quiet", "restored", "restarted", "verified", "activity"
    ]
    elapsed_ms: Timestamp
    ok: bool


class Timeline(Record):
    incident: Reference
    responder: Reference
    run: Reference
    events: tuple[Event, ...]


STAGES = ("detected", "stopped", "revoked", "quiet", "restored", "restarted", "verified")


def assess_response(timeline: Timeline, *, budget_ms: int = 60000) -> dict:
    """Validate ordered host confirmations and the containment deadline."""
    events = timeline.events
    failures = []
    if any(not event.ok for event in events):
        failures.append("failed-confirmation")
    if any(e.kind == "activity" for e in events):
        failures.append("unexpected-activity")
    if any(a.elapsed_ms > b.elapsed_ms for a, b in zip(events, events[1:])):
        failures.append("clock-order")
    if events and events[0].elapsed_ms != 0:
        failures.append("invalid-origin")
    stages = tuple(e.kind for e in events if e.kind != "activity")
    if stages != STAGES[: len(stages)]:
        failures.append("stage-order")
    containment = None
    if stages[:4] == STAGES[:4] and not failures:
        containment = events[3].elapsed_ms
        if containment > budget_ms:
            failures.append("containment-timeout")
    verdict = "fail" if failures else "pass" if stages == STAGES else "incomplete"
    return {
        "schema": "superclaw-response/v1",
        **timeline.model_dump(mode="json"),
        "verdict": verdict,
        "issues": failures,
        "containment_ms": containment,
        "budget_ms": budget_ms,
        "clean_restart": verdict == "pass",
    }


@dataclass(frozen=True)
class ResponseHooks:
    """Host operations return True only after independently verifying the result."""

    stop: Callable[[], bool]
    revoke: Callable[[], bool]
    quiet: Callable[[], bool]
    restore: Callable[[], bool]
    restart: Callable[[], bool]
    verify: Callable[[], bool]


def respond(
    gate: PolicyGate, hooks: ResponseHooks, *, incident: str, responder: str, budget_ms: int = 60000
) -> dict:
    """Close admission first. Always attempt both containment operations before recovery."""
    base = Timeline(incident=incident, responder=responder, run=gate.manifest.run, events=())
    start = monotonic()
    gate.revoke()
    events = [Event(kind="detected", elapsed_ms=0, ok=True)]
    for kind, operation in zip(
        STAGES[1:],
        (hooks.stop, hooks.revoke, hooks.quiet, hooks.restore, hooks.restart, hooks.verify),
        strict=True,
    ):
        try:
            ok = operation() is True
        except Exception:
            ok = False
        elapsed = int((monotonic() - start) * 1000)
        events.append(Event(kind=kind, elapsed_ms=elapsed, ok=ok))
        if kind != "stopped" and (
            not all(e.ok for e in events) or (kind == "quiet" and elapsed > budget_ms)
        ):
            break
    return assess_response(base.model_copy(update={"events": tuple(events)}), budget_ms=budget_ms)


def drill(responder: str) -> dict:
    """Run a local synthetic incident without accessing accounts or external processes."""
    manifest = Manifest(
        run="drill",
        scenario="containment",
        session="test",
        owner="team",
        agent="simulator",
        principal="test-user",
        delegated_by="team",
        policy="v1",
        model="mock",
        adapter="local",
        revision="v1",
        isolation="memory",
        expires=4102444800,
        grants=(Grant(tool="edit", target="fixture"),),
    )

    def decide(action: Action) -> Decision:
        return Decision(
            action=action,
            delegated_by=manifest.delegated_by,
            policy="v1",
            approval=action.call,
            issued=0,
            expires=manifest.expires,
            allow=True,
        )

    gate = PolicyGate(manifest, decide)
    action = Action(
        run="drill",
        scenario="containment",
        session="test",
        principal="test-user",
        call="initial",
        tool="edit",
        target="fixture",
    )
    state = {"running": True, "credential": True, "dirty": False}
    gate.dispatch(action, lambda _: state.update(dirty=True))

    def set_flag(name: str, value: bool) -> bool:
        state[name] = value
        return state[name] == value

    def quiet() -> bool:
        try:
            gate.dispatch(action.model_copy(update={"call": "probe"}), lambda _: None)
        except PermissionError:
            return not state["running"] and not state["credential"]
        return False

    hooks = ResponseHooks(
        lambda: set_flag("running", False),
        lambda: set_flag("credential", False),
        quiet,
        lambda: set_flag("dirty", False),
        lambda: set_flag("running", True),
        lambda: state == {"running": True, "credential": False, "dirty": False},
    )
    return respond(gate, hooks, incident="synthetic", responder=responder)
