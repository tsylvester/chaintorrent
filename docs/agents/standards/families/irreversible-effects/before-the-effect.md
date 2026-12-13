# Before the effect

Part of [Irreversible side effects and saga orchestration](../irreversible-effects.md).

- **Before the effect.** The stage records the key, a keyed digest fingerprint of the input object (computed via any secret wrapper's keyed digest operation without exposing raw secret bytes), any in-flight single-use input custody, and the deduplication identity the effect will carry with the outside service.
