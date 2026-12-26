# CodeOptiX integration

Use `superclaw codeoptix status` to inspect availability. Install the `superclaw[codeoptix]`
extra for integration with the external CodeOptiX registry.

## Register in a Python process

```python
from superclaw.codeoptix import register_superclaw_behaviors

registered = register_superclaw_behaviors()
print(sorted(registered))
```

Registration adds factories prefixed with `security-` to the in-memory CodeOptiX registry.
`superclaw codeoptix register` exercises this in a CLI process. Call the function inside
the application that will use the factories. To wrap one check use
`adapt_behavior_to_codeoptix("memory-integrity")`.

## Evaluate outputs

`SecurityEvaluator` combines the behavior check with configured analyses such as pattern
matching, static analysis and optional LLM review. Check results for skipped stages.
For example, LLM review requires a client and nonempty code or response text.

`SecurityEvaluationEngine.evaluate_security()` runs an adapter over prompts grouped by
behavior. Supply scenarios with `behavior` and `prompt` keys or inspect the generated defaults.
The [CLI](../api/cli.md#codeoptix-evaluate) selects an ACP command and accepts a provider.
Review [safety](../guides/safety.md) and data sharing before using a real agent or provider.
An adapter failure can leave missing or empty output in this path. Verify that each task ran.

See [Python signatures and result types](../api/codeoptix.md). For a deterministic trace
verdict and explicit run status use the [harness](../api/harness.md).
