# Outcome records are data, never errors

Part of [Errors and Returns](../errors-and-returns.md).

When an irreversible stage settles, the durable idempotency store records an **outcome record** holding either the output products' encodings or the settlement observed from the outside service. An outcome record holds nothing read from an error, no error type declares a code for it, and a member error is never reconstructed from it. Retrying a settled failure returns the family's `ReplayedFailure` refusal detail carrying the outcome record.
