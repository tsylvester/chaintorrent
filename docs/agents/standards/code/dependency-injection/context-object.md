# Context object (RequestContext / ExecutionContext)

Part of [Dependency Injection](../dependency-injection.md).

Where non-family application layers pass shared cross-cutting port handles down a call chain, a single strictly typed, immutable context object may be constructed at the boundary:

- Fully typed, **no optional fields** (`Option` in Rust or `?` / `| undefined` in TypeScript), constructed by a typed context factory that sets **every** field explicitly with no hidden defaults.
- Immutable inside the execution flow, carrying only genuine port dependencies (such as clock, durable store, or cipher ports — never injected logger or metrics adapters).
- A function that calls or hands on every handle the context carries takes the context object; every other function takes explicit `deps` holding only the handles it calls, built from the context by its caller (see [composition](../composition/standalone-signature.md) ("Deps hold only what the function calls")).
