# Matches over a closed set name every member

Part of [Types](../types.md).

A `match` (Rust) or `switch` (TypeScript) over an enum, a named union, or an identifier type names every member in an arm of its own, so adding a member fails the build at every site that must handle it.

**Rust:** Repo-owned enums are never marked `#[non_exhaustive]` (evolving public errors and boundary records use opaque structs with private fields and accessor/predicate methods; see [evolution](../../best-practices/evolution/public-api-and-semver.md)). 

A wildcard arm (`_ =>`, a catch-all binding, `default:`) over a closed set is prohibited. 

**TypeScript:** A TypeScript `switch` over a named union ends by assigning the narrowed value to `never`. 

The one admitted wildcard is inside a concrete or adapter, over an admitted vendor enum marked `#[non_exhaustive]`, where the wildcard arm returns the member error. 

That single admitted fallback arm may carry an arm-scoped `#[expect(clippy::wildcard_enum_match_arm, reason = "...")]` (never a broader scope and never `#[allow(...)]`). 

A match over values that are not a closed set — integers, bytes, text at a boundary — is outside this rule.

Mechanical resolution, applied when `clippy::wildcard_enum_match_arm` or `clippy::match_wildcard_for_single_variants` fires, and applied when authoring a match so neither fires:

- List the members the wildcard covers.
- Replace the wildcard with an arm for each member, each returning the outcome the branch contract states for it; members sharing an outcome share one arm joined by `|`.
- Where the branch contract states no outcome for a member, that is a discovery: report it and halt (see [discovery-halt](../../../process/turn/discovery-halt.md)).
- Never add `#[allow(clippy::wildcard_enum_match_arm)]` or `#[allow(clippy::match_wildcard_for_single_variants)]`.
- `#[expect(clippy::wildcard_enum_match_arm, reason = "...")]` is permitted only on the single admitted vendor non-exhaustive fallback arm above.
