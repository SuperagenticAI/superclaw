# Contributing

Contributions are welcome: scenarios, agent presets, trace importers, integrations and docs.

## Development setup

Install [uv](https://docs.astral.sh/uv/getting-started/installation/), then:

```bash
git clone https://github.com/SuperagenticAI/superclaw.git
cd superclaw
uv sync --frozen
```

The default development group includes test, lint and documentation tools. Use `uv run`
so each command uses the checkout's environment.

## Run checks

```bash
uv run --frozen ruff check .
uv run --frozen ruff format --check .
uv run --frozen pytest -q
uv run --frozen mkdocs build --strict
```

Run an offline CLI smoke test:

```bash
uv run --frozen superclaw harness run --agent mock-good --scenarios core --output-dir /tmp/superclaw-report
```

## Pre-commit

```bash
uvx pre-commit install
```

## Pull requests

- Keep changes focused.
- Add meaningful regression tests when behavior changes.
- Update docs when CLI or API behavior changes.
- Keep the lead tagline, **Agent security layer for coding agents**, consistent. Describe
  red-teaming as a capability and keep findings advisory.

## Reporting security issues

See [SECURITY.md](SECURITY.md). Report vulnerabilities in another agent to its vendor privately.
