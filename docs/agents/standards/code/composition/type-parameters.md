# Type parameters follow dependency (Rust)

Part of [Composition](../composition.md).

Trait parameterization at composition boundaries distinguishes statically dispatched engine bounds from dynamically dispatched family ports:

- **Family port traits (`IMyFamilyPort`).** Strictly `dyn`-compatible with **zero** generic type parameters and **zero** associated types ([family, port, and acceptance signatures](family-port-acceptance-signatures.md)), so members of a family are selected behind a uniform dynamic handle.
- **Compile-time orchestration-engine and algebraic-capability traits.** Statically dispatched capability traits—including a `FamilyCatalog` trait (and its `ClosedSetId` associated-enum bounds) parameterizing a generic `plan-engine`, as well as shared algebraic-capability traits below concretes— are never used as `dyn Trait` and **may** declare associated closed-set types and generic type parameters.

Inside generic orchestration engines, algebraic-capability packages, and concrete packages that use generic traits, an item carries **only** the type parameters its value depends on:

- **Depends on one or more type parameters.** Declare the item generic in those parameters; builders obtain defaults through handed parameters or the production bound's operations (see [mocks](../../testing/mocks/builders.md)).
- **Depends on no type parameter.** Declare the value once on a parameter-free item; generic impls reference that item rather than duplicating literals, and parameter-free callers read it without inventing a dummy type argument such as `()`.
