# Recurring lints resolve by their owning rule

Part of [Linting & Proof](../linting-proof.md).

A lint below fires on a shape a topic already forbids. On the lint, find its row, apply the mechanical resolution the owning section states, step by step, and lint again. The same section governs authoring, so a file written to it never raises the lint.

| Lint | Shape that raises it | Mechanical resolution |
|---|---|---|
| `clippy::too_many_arguments` outside `mock.rs` | A trait method taking collaborators, borrows, or values as positional arguments, or a standalone function departing from its slot signature | [composition](../../../standards/code/composition/method-params-payload.md) |
| `clippy::enum_variant_names` | An error enum whose variants are named by the callee's verb or by a word every variant shares | [errors-and-returns](../../../standards/code/errors-and-returns/surfaced-never-altered.md) |
| `clippy::type_complexity` | A tuple, a `Result` over composed generics, or a nested generic written inline in a signature | [types](../../../standards/code/types/named-signatures.md) |
| `clippy::wildcard_enum_match_arm`, `clippy::match_wildcard_for_single_variants` | A wildcard arm over an enum, named union, or identifier type | [types](../../../standards/code/types/closed-set-matches.md) |
| `clippy::arithmetic_side_effects` outside test modules and `mock.rs` | A bare integer operator in production code | [types](../../../standards/code/types/integer-arithmetic.md) |
| `clippy::await_holding_lock`, `clippy::await_holding_refcell_ref` | A lock guard or borrowed cell held across an await point | [families](../../../standards/families/concurrent-calls.md) |

On any of these lints, apply the owning section's resolution; never add an `allow` and never declare a local `type` alias outside `interface.rs`.
