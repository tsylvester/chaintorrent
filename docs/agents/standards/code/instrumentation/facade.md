# Direct instrumentation facade

Part of [Instrumentation](../instrumentation.md).

- **Direct instrumentation facade.** Instrumentation is the one exception to keeping third-party vendor types inside a concrete or adapter package (see [families](../../families/ports.md)): every module in Rust and TypeScript uses the workspace's instrumentation facade directly, and the application composition root selects and configures the collector. Never wrap or inject logger or metrics adapters.
