# Type parameters follow dependency (Rust)

Part of [Composition](../composition.md).

Inside algebraic-capability and concrete packages that use generic traits (never on a family port trait, which has zero generic parameters and zero associated types), an item carries **only** the type parameters its value depends on:

- **Depends on one or more type parameters.** Declare the item generic in those parameters; builders obtain defaults through handed parameters or the production bound's operations (see [mocks](../../testing/mocks/builders.md)).
- **Depends on no type parameter.** Declare the value once on a parameter-free item; generic impls reference that item rather than duplicating literals, and parameter-free callers read it without inventing a dummy type argument such as `()`.
