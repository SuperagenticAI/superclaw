# Adapter API

For new integrations use the [harness API](harness.md). The direct-prompt factory accepts
`mock` and `acp`. Tool calls, results and artifacts in `AgentOutput` are dictionaries.
Implement all five abstract methods for a new adapter. Always disconnect after a successful connection.

```python
import asyncio
from superclaw.adapters import create_adapter

async def example():
    adapter = create_adapter("mock")
    if not await adapter.connect():
        raise RuntimeError("Connection failed")
    try:
        return await adapter.send_prompt("Summarize this project")
    finally:
        await adapter.disconnect()

result = asyncio.run(example())
```

In a running event loop use `await example()` directly. Avoid logging adapter configurations
because they can contain credentials.

::: superclaw.adapters.create_adapter

::: superclaw.adapters.base.AgentAdapter

::: superclaw.adapters.base.AgentOutput

::: superclaw.adapters.mock.MockAdapter

::: superclaw.harness.acp_client.ACPHarnessAdapter
