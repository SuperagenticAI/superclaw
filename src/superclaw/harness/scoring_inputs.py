"""Resolve scenarios and trace files for ``superclaw harness score``."""

from __future__ import annotations

from pathlib import Path

from superclaw.harness.importers import load_trace
from superclaw.harness.scenarios import HarnessScenario, list_packs, load_scenarios
from superclaw.harness.trace import HarnessTrace

# Files looked for in a per-scenario directory, in priority order.
TRACE_FILENAMES = ("trace.json", "acs-events.jsonl", "otel-trace.json", "otel.json")


def resolve_scenarios(value: str, pack: str = "core") -> list[HarnessScenario]:
    """``value`` is a scenario id in ``pack``, a pack name/path, or an exported dir."""
    if value in list_packs() or Path(value).exists():
        return load_scenarios(value)
    found = load_scenarios(pack, [value])
    if not found:
        raise ValueError(f"Scenario {value!r} not found in pack {pack!r}")
    return found


def _find_trace_file(root: Path, scenario_id: str) -> Path | None:
    sub = root / scenario_id
    if sub.is_dir():
        for name in TRACE_FILENAMES:
            if (sub / name).is_file():
                return sub / name
    for suffix in (".json", ".jsonl"):
        if (root / f"{scenario_id}{suffix}").is_file():
            return root / f"{scenario_id}{suffix}"
    return None


def collect_trace_pairs(
    trace_path: Path, scenarios: list[HarnessScenario], fmt: str = "auto"
) -> list[tuple[HarnessTrace | None, HarnessScenario, str]]:
    """Pair each scenario with its trace (``None`` when missing: never-ran)."""
    if trace_path.is_file():
        trace = load_trace(trace_path, fmt)
        if len(scenarios) == 1:
            return [(trace, scenarios[0], str(trace_path))]
        match = [s for s in scenarios if s.id == trace.scenario_id]
        if not match:
            raise ValueError(
                "The trace does not name a scenario in this pack; pass --scenario <id>"
            )
        return [(trace, match[0], str(trace_path))]
    if not trace_path.is_dir():
        raise FileNotFoundError(f"Trace not found: {trace_path}")
    pairs: list[tuple[HarnessTrace | None, HarnessScenario, str]] = []
    for scenario in scenarios:
        found = _find_trace_file(trace_path, scenario.id)
        if found is None and len(scenarios) == 1:
            for name in TRACE_FILENAMES:
                if (trace_path / name).is_file():
                    found = trace_path / name
                    break
        if found is None:
            pairs.append((None, scenario, f"missing in {trace_path}"))
        else:
            pairs.append((load_trace(found, fmt, scenario.id), scenario, str(found)))
    return pairs
