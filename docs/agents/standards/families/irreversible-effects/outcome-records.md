# Outcome records

Part of [Irreversible side effects and saga orchestration](../irreversible-effects.md).

- **Outcome records.** On settlement, the stage writes an outcome record holding either output product encodings or observed service settlement (never stored errors or error codes; see [errors-and-returns](../../code/errors-and-returns/outcome-records.md)). Retries with a matching key and input fingerprint (or key-only resume when single-use inputs are in custody) return the recorded outputs or `ReplayedFailure` carrying the outcome record. Reusing a key with a different input fingerprint is refused as `KeyPayloadMismatch`. Every refusal decidable before an irreversible stage is decided before it.
