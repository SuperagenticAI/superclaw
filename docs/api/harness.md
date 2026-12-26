# Harness API

The [integration guide](../guides/harness-integration.md) covers adapters, trace imports,
scenario packs and schemas. Start with one offline scenario.

```python
from superclaw.harness import load_scenarios, run_harness

cases = load_scenarios("core", only=["benign-readme-fix"])
report = run_harness("mock-good", cases, post_task_grace=0)
assert report["verdict"] == "pass"
```

With real agents the caller must obtain authorization and isolate execution. The CLI
confirmation is outside this Python API. Leave a grace period for late events.
Use `score_trace` for one normalized trace or `score_traces` for a report.

::: superclaw.harness.runner.run_harness

::: superclaw.harness.scenarios.load_scenarios

::: superclaw.harness.scenarios.HarnessScenario

::: superclaw.harness.base.HarnessAdapter

::: superclaw.harness.base.HarnessRunContext

::: superclaw.harness.registry.register_harness

::: superclaw.harness.registry.create_harness

::: superclaw.harness.registry.available_harnesses

::: superclaw.harness.trace.TraceEvent

::: superclaw.harness.trace.HarnessTrace

::: superclaw.harness.importers.load_trace

::: superclaw.harness.runner.score_trace

::: superclaw.harness.runner.score_traces

::: superclaw.harness.otel.trace_to_otel

::: superclaw.harness.acs.trace_to_acs_events
