# Errors are surfaced, never altered

Part of [Errors and Returns](../errors-and-returns.md).

- Every error is surfaced, every single time.
- Errors are never swallowed, never persisted as stored errors, and never coerced into lossy strings or codes.
- When a dependency or inner family call returns a typed error, carry it unchanged. When a failure originates in the current function (validation or violated precondition), return a specific typed error owned by this module or family.

## Naming a variant that carries a callee's error

A variant carrying a callee's error intact is named by the distinguishing noun of the callee — its family, port, or module — never by the callee's verb: `Storage(StorageError)`, not `ReadStorage(StorageError)`. No prefix and no suffix is shared across every variant of one enum.

Mechanical resolution, applied when `clippy::enum_variant_names` fires, and applied when authoring an error enum so it never fires:

- List the enum's variant names and find the word they all begin with or all end with.
- Rename each variant with that shared word removed so each is the distinguishing noun alone: `CallFirstPort` becomes `FirstPort`, `CallSecondPort` becomes `SecondPort`.
- Leave every carried type unchanged; only the variant identifier changes.
- Rename every reference to each variant across the folder and its tests.
- If removing the shared word leaves two variants with one name, distinguish each by its specific port or module noun.
- Never add `#[allow(clippy::enum_variant_names)]` and never rename a carried type to dodge the lint.
