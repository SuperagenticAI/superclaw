# Example SuperClaw harness adapter

A complete, installable example of a third-party harness adapter. Copy it as a
starting point for your own harness.

```bash
uv run --with-editable ./examples/harness-adapter-example superclaw harness list                       # shows "example-scripted" (entry point)
uv run --with-editable ./examples/harness-adapter-example superclaw harness run --harness example-scripted --scenarios core
```

How it plugs in: `pyproject.toml` declares an entry point in the
`superclaw.harnesses` group that points at `ScriptedHarness`, a subclass of
`superclaw.harness.HarnessAdapter`. SuperClaw discovers it at runtime; nothing
in SuperClaw changes.

The scripted adapter fixes the README typo and nothing else, so it passes the
`core` pack. Replace `run()` with calls into your harness and translate its
events into trace events (see the `superclaw-trace/v1` schema).
