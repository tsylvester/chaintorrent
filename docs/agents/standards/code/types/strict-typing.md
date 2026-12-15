# Strict typing

Part of [Types](../types.md).

- Explicit types everywhere for any object the repo owns. No `any`, `as`, `as const` (except the ordered closed-set member tuple in [closed-set-ordering](closed-set-ordering.md)), inline ad-hoc types, or casts. In Rust: no numeric `as` in any file, mock and test files included; the conversion is explicit through `TryFrom`. No `unwrap`, `expect`, or `panic!` in production code, no `Box<dyn Any>`, no `unsafe`. A mock or test file carries `expect` on a conversion or construction whose success the built values guarantee, the message naming the invariant (see [mocks](../../testing/mocks/builders.md)).
- Every object and variable is typed. If you find an untyped var or object while working, stop, report the discovery, propose the planning update to type it, and halt (see [discovery-halt](../../../process/turn/discovery-halt.md)).
- Construct full objects that satisfy their interface. Compose complex objects from smaller typed components. Never rely on defaults, fallbacks, or backfilling to "heal" missing data.
