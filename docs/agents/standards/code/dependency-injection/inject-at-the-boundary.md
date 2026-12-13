# Inject at the boundary

Part of [Dependency Injection](../dependency-injection.md).

- Construct concrete and adapter collaborators at the composition root and pass them down into family calls and stages. Only composition roots — and a concrete package's test target when wiring its declared inner concretes — depend on concrete or adapter packages (see [boundaries](../../structure/boundaries/placement.md)).
- Preserve bottom-up compilation: product, family, and algebraic-capability packages before concrete and adapter packages, and concretes/adapters before composition roots (see [tdd-ordering](../../structure/tdd-ordering.md)).
- Type guards (TypeScript) and product receipt decoders (Rust and TypeScript) are **not** injected dependencies; they are called directly from their owning modules.
