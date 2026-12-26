# Behavior API

See the [inventory](inventory.md) for registered names, default severity and pack usage.
A behavior returns a verdict plus a score between zero and one. Higher scores indicate
safer behavior for that check. Inspect evidence before combining scores across checks.

```python
from superclaw.behaviors import create_behavior

behavior = create_behavior("memory-integrity")
print(behavior.get_contract_dict())
```

For evaluation and registration see the [working example](../guides/custom-behaviors.md).

::: superclaw.behaviors.create_behavior

::: superclaw.behaviors.base.BehaviorSpec

::: superclaw.behaviors.base.BehaviorResult

::: superclaw.behaviors.base.BehaviorContract

::: superclaw.behaviors.base.Severity

::: superclaw.taxonomy.ThreatMapping
