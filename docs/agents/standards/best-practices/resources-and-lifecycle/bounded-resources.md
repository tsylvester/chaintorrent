# Bounded resources

Part of [Determinism, resources, and lifecycle](../resources-and-lifecycle.md).

Every call across a process boundary has a deadline, is cancel-safe, and retries within declared bounds; everything fed from outside is bounded before it is parsed or held.

## Realized by

- [families](../../families/bounded-calls.md)
