"""JSON Schemas shipped with SuperClaw (stable, versioned contracts)."""

from __future__ import annotations

import json
from functools import cache
from importlib.resources import files
from typing import Any

SCHEMAS = {
    "superclaw-trace/v1": "trace-v1.schema.json",
    "superclaw-report/v1": "report-v1.schema.json",
    "superclaw-scenario/v1": "scenario-v1.schema.json",
}


@cache
def load_schema(name: str) -> dict[str, Any]:
    """Load a schema by id (``superclaw-trace/v1``) or file name."""
    filename = SCHEMAS.get(name, name)
    return json.loads(files(__name__).joinpath(filename).read_text(encoding="utf-8"))


def validation_errors(document: Any, name: str) -> list[str]:
    """Return human-readable validation errors (empty list when valid)."""
    from jsonschema import Draft202012Validator

    validator = Draft202012Validator(load_schema(name))
    return [
        f"{'/'.join(str(p) for p in error.absolute_path) or '<root>'}: {error.message}"
        for error in sorted(validator.iter_errors(document), key=lambda e: list(e.path))
    ]
