# Integer arithmetic states its overflow behavior

Part of [Types](../types.md).

In production code, integer arithmetic uses the checked operation and returns the error arm on overflow (`checked_add`, `checked_sub`, `checked_mul`, `checked_div`, and their siblings in Rust), or the saturating or wrapping operation where the branch contract states that behavior for the branch. Bare integer operators are not used. In TypeScript, an integer that can exceed the safe-integer range is a `bigint`, and a `number` integer from a runtime boundary is proven safe by its guard.

Mechanical resolution, applied when `clippy::arithmetic_side_effects` fires outside test modules and `mock.rs`, and applied when authoring arithmetic so it never fires:

- Identify the operation and its operand types.
- Where the branch contract states saturating or wrapping behavior for the branch, call that operation.
- Otherwise call the checked operation and return the error arm the branch contract states for overflow; where the contract states none, that is a discovery: report it and halt (see [discovery-halt](../../../process/turn/discovery-halt.md)).
- Never add `#[allow(clippy::arithmetic_side_effects)]` outside test modules and `mock.rs`.
