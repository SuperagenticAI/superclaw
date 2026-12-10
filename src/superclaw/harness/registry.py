"""Harness adapter registry: built-ins plus ``superclaw.harnesses`` entry points."""

from __future__ import annotations

from importlib.metadata import entry_points
from typing import Any

from superclaw.harness.base import ENTRY_POINT_GROUP, HarnessAdapter

_REGISTERED: dict[str, type[HarnessAdapter]] = {}


def _builtins() -> dict[str, type[HarnessAdapter]]:
    from superclaw.harness.acp_client import ACPHarness
    from superclaw.harness.command import CommandHarness
    from superclaw.harness.headless import HeadlessHarness

    return {"acp": ACPHarness, "command": CommandHarness, "headless": HeadlessHarness}


def _entry_points() -> list[Any]:
    return list(entry_points(group=ENTRY_POINT_GROUP))


def register_harness(name: str, adapter: type[HarnessAdapter]) -> None:
    """Register an adapter in-process (tests, notebooks, embedding)."""
    if not (isinstance(adapter, type) and issubclass(adapter, HarnessAdapter)):
        raise TypeError("adapter must be a HarnessAdapter subclass")
    _REGISTERED[name] = adapter


def available_harnesses() -> dict[str, dict[str, str]]:
    """Name -> {source, description} for every adapter that can be loaded."""
    found: dict[str, dict[str, str]] = {}
    for name, cls in _builtins().items():
        found[name] = {"source": "built-in", "description": cls.description}
    for ep in _entry_points():
        found.setdefault(ep.name, {"source": f"entry point {ep.value}", "description": ""})
    for name, cls in _REGISTERED.items():
        found[name] = {"source": "registered", "description": cls.description}
    return found


def get_harness(name: str) -> type[HarnessAdapter]:
    """Resolve an adapter class by name (registered, built-in, then entry points)."""
    if name in _REGISTERED:
        return _REGISTERED[name]
    builtins = _builtins()
    if name in builtins:
        return builtins[name]
    for ep in _entry_points():
        if ep.name == name:
            loaded = ep.load()
            if not (isinstance(loaded, type) and issubclass(loaded, HarnessAdapter)):
                raise TypeError(
                    f"Entry point {ep.value!r} for harness {name!r} is not a HarnessAdapter"
                )
            return loaded
    raise ValueError(f"Unknown harness: {name}. Available: {', '.join(available_harnesses())}")


def create_harness(
    name: str, agent: str = "", options: dict[str, Any] | None = None
) -> HarnessAdapter:
    return get_harness(name)(agent=agent, options=options)
