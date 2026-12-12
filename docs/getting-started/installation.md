# Installation

Use [uv](https://docs.astral.sh/uv/getting-started/installation/) to run or install SuperClaw.
SuperClaw requires Python 3.12 or later; uv can download a compatible interpreter for you.

## Run without a permanent installation

```bash
uvx --python 3.12 --from superclaw==0.3.0 superclaw --version
uvx --python 3.12 --from superclaw==0.3.0 superclaw doctor
```

The version command prints `superclaw 0.3.0`. The doctor checks installed agent commands and
whether authentication variables are set; it does not print their values.

## Install the CLI

```bash
uv tool install --python 3.12 "superclaw==0.3.0"
superclaw --version
```

This creates an isolated tool environment. If `superclaw` is not on your PATH, run
`uv tool update-shell`, then open a new shell. Use `uvx` immediately while setting that up.

Check the offline workflow before connecting a real agent:

```bash
superclaw harness run --agent mock-good --scenarios core --output-dir superclaw-report
```

No provider key is needed. The eight core scenarios pass against this scripted agent; this
checks the evaluation workflow, rather than the security of a real agent.

## Use the Python API in a project

From an existing uv project:

```bash
uv add "superclaw==0.3.0"
uv run python -c "import superclaw; print(superclaw.__version__)"
```

Create a project with `uv init` first if needed. Keep optional libraries and harness adapters
in the same project environment as SuperClaw so they can be imported and discovered.

## Optional features

| Feature | Installation in a uv project |
|---------|------------------------------|
| Exact RFC 8785 JSON for ACS signing | `uv add "superclaw[acs]==0.3.0"` |
| Optional CodeOptiX integration | `uv add "superclaw[codeoptix]==0.3.0"` |

For a tool installation, add an extra by reinstalling the tool, for example
`uv tool install --reinstall --python 3.12 "superclaw[acs]==0.3.0"`.
The separate ACS Guardian and client need a shared environment; follow the
[ACS installation guide](../guides/acs.md#install-the-acs-tools).

## Develop from source

```bash
git clone https://github.com/SuperagenticAI/superclaw.git
cd superclaw
uv sync --frozen
uv run --frozen superclaw --help
```

The default development dependency group includes the test, lint and documentation tools.
Run commands through `uv run` to use that environment:

```bash
uv run --frozen pytest -q
uv run --frozen ruff check .
uv run --frozen ruff format --check .
uv run --frozen mkdocs build --strict
uv run --frozen mkdocs serve
uv build
```

Optional pre-commit setup:

```bash
uvx pre-commit install
```

## Upgrade or reinstall

Upgrade a managed CLI installation:

```bash
uv tool install --upgrade superclaw
```

Reinstall the documented release:

```bash
uv tool install --reinstall --python 3.12 "superclaw==0.3.0"
```

## Troubleshooting

### Python version

Use `--python 3.12` with `uvx` or `uv tool install`, or run `uv python install 3.12`.
For a source checkout, `uv sync --python 3.12` selects that interpreter.

### Agent fails to start

A harness run with exit code `2` is incomplete and never counts as a pass.

1. Run `superclaw doctor` and check the selected agent's command and login.
2. Install Node.js if the preset starts an ACP bridge through `npx`.
3. Try the documented ACP command directly to see its startup error.

See [Coding harnesses](../guides/coding-harnesses.md) for commands and authentication.

## Next steps

- [Quickstart](quickstart.md): run an offline evaluation and review its evidence.
- [Configuration](configuration.md): choose providers and evaluation settings.
- [Safety](../guides/safety.md): prepare a disposable environment for real agents.
