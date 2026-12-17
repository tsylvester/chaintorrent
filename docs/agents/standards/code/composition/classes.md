# Classes — two admitted roles, and how the signature maps

Part of [Composition](../composition.md).

"One function per file" governs **exported standalone functions**. A class holding several methods is not an exception to that rule and not a way around it; it is a different kind of symbol, admitted in exactly two roles:

1. **An adapter at the boundary** — it implements a repo-owned interface and wraps an external dependency, so the rest of the repo depends on the interface rather than the vendor (see [dependency-injection](../dependency-injection.md)).
2. **An owned value or error type** the code constructs — a domain entity, a value object, a product/secret/single-use wrapper, or a typed error.

Anything that is neither is a function, and takes the signature above. Tempted to write a class for a third reason → stop, report, propose the planning update, halt.

**One class per file, one file per class** — the same rule, one level up. A class file hosts no standalone exported functions beside the class.

The four-slot signature maps onto an adapter without changing:

- the **constructor** takes the deps slot, as one typed constructor-params object — its collaborators and configuration, supplied once at the composition root, never per call;
- each **method** takes its own named `params` and `payload` types and returns its own `Success | Error` union, exactly as a standalone function does.

A method is the adapter's surface, not an independent exported function, so it does not claim a file of its own — but every method's function type is **named in the interface** (an inline function type at a property is an inline type definition; see [types](../types.md)). A value or error class declares only its constructor-params objects — the one its constructor takes, and in Rust one per infallible constructor (below); its members follow [types](../types.md) and, for errors, [errors-and-returns](../errors-and-returns.md).

The Rust form of the two roles: an adapter is a struct implementing the repo-owned trait declared in `interface.rs`, constructed once at the composition root from one typed constructor-params struct, and the trait's method signatures are the named function types; an owned value or error type is a struct or enum with private fields and these producers, and no other:

- **`try_new(params) -> Result<Self, …>`**, which admits unvalidated input at a boundary (decoded bytes, parsed text, raw caller-supplied values) and refuses every value that breaks an invariant.
- **Infallible constructors returning `Self`**, each taking one typed params object whose types make every invariant hold by construction — closed sums whose arms admit only valid combinations, narrowed subsets of closed sets, and validated owned values (see [illegal states are unrepresentable](../../best-practices/correctness/illegal-states-are-unrepresentable.md)). The body is an exhaustive mapping with no run-time check, `unwrap`, `expect`, or `panic!` (see [strict-typing](../types/strict-typing.md)); it never takes `try_new`'s params object and never defaults or backfills a field.
- **A narrowing**, for a narrowed type: one exhaustive consuming `match` on the validated wider type it narrows, declared in the folder that owns both types, returning a closed sum whose arms carry the narrowed value or the unchanged wider value and checking nothing again.

Production code that builds an owned value from typed state uses an infallible constructor or a narrowing, never `try_new`, so every state it produces — every family error a family call or port member returns, for example (see [family-port-acceptance-signatures](family-port-acceptance-signatures.md)) — is reachable through one. A field whose validity depends on which arm of a wider validated value it came from takes the narrowed type, never the wider one.

How each role is mocked is owned by [mocks](../../testing/mocks/classes.md); how each is guarded is owned by [guards](../guards/classes.md).
