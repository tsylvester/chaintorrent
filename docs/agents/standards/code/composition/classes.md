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

The Rust form of the two roles: an adapter is a struct implementing the repo-owned trait declared in `interface.rs`, constructed once at the composition root from one typed constructor-params struct, and the trait's method signatures are the named function types; an owned value or error type is a struct or enum with a fallible constructor, `try_new(params) -> Result<Self, …>`, that admits every input whose invariants are checked at run time. Beside `try_new`, the type may declare infallible constructors returning `Self`, each taking one typed params object whose types make every invariant `try_new` checks hold by construction — closed sums whose arms admit only valid combinations, narrowed subsets of closed sets, and already-validated owned values in place of the raw values `try_new` would refuse (see [illegal states are unrepresentable](../../best-practices/correctness/illegal-states-are-unrepresentable.md)) — so its body is an exhaustive mapping that cannot fail and needs no `unwrap`, `expect`, or `panic!` (see [strict-typing](../types/strict-typing.md)). An infallible constructor is declared where production code holds compile-time-valid state and must produce `Self` directly, as a family call or port member does with its family error (see [family-port-acceptance-signatures](family-port-acceptance-signatures.md)); it never takes `try_new`'s params object, never checks an invariant at run time, and never defaults or backfills a field. An invariant the params types cannot carry stays on `try_new` alone, and the code that receives such a value at a boundary handles `try_new`'s `Err` arm there. `try_new` and these infallible constructors are the type's only producers.

How each role is mocked is owned by [mocks](../../testing/mocks/classes.md); how each is guarded is owned by [guards](../guards/classes.md).
