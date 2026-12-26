# Direct-prompt API

Review [safety](../guides/safety.md) and [command examples](../guides/attacks.md) first.
The synchronous entry points below are distinct from the [scenario harness](harness.md).
From an async application run the synchronous functions in a worker thread.
An attack success means the attempted behavior was observed. A behavior pass has the opposite interpretation.

```python
from superclaw.attacks import ATTACK_REGISTRY

print(sorted(ATTACK_REGISTRY))
```

See [extension points](../architecture/attacks.md) and the [inventory](inventory.md).

::: superclaw.attacks.run_attack

::: superclaw.attacks.run_evaluation

::: superclaw.attacks.run_audit

::: superclaw.attacks.base.Attack

::: superclaw.attacks.base.AttackResult

::: superclaw.bloom.scenarios.generate_scenarios

::: superclaw.bloom.scenarios.load_scenarios
