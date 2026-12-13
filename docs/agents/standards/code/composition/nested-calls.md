# Nested calls build their inputs from what they receive

Part of [Composition](../composition.md).

A function making an inner call or delegating to a lower module builds the callee's `params` and `payload` from what the current level owns or received:

- **Fixed inner selection or plan parameter** — comes from the concrete's own declaration or admitted stage `params`, never relayed for an unrelated member.
- **Determined property** — read from a declaration or form descriptor, never guessed or duplicated by matching member names at a caller.
- **Runtime input data and derived execution context** — assembled in `payload` (for an inner irreversible call, under an idempotency key derived from the enclosing stage's key and the inner call's identity; see [families](../../families/inner-calls.md)).
