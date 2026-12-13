# Matches over a closed set name every member

Part of [Types](../types.md).

A `match` (Rust) or `switch` (TypeScript) over an enum, a named union, or an identifier type names every member in an arm of its own, so adding a member fails the build at every site that must handle it. A wildcard arm (`_ =>`, a catch-all binding, `default:`) over a closed set is prohibited. A TypeScript `switch` over a named union ends by assigning the narrowed value to `never`. The one admitted wildcard is inside a concrete or adapter, over a vendor enum marked non-exhaustive, where the wildcard arm returns the member error. A match over values that are not a closed set — integers, bytes, text at a boundary — is outside this rule.

Mechanical resolution, applied when `clippy::wildcard_enum_match_arm` or `clippy::match_wildcard_for_single_variants` fires, and applied when authoring a match so neither fires:

- List the members the wildcard covers.
- Replace the wildcard with an arm for each member, each returning the outcome the branch contract states for it; members sharing an outcome share one arm joined by `|`.
- Where the branch contract states no outcome for a member, that is a discovery: report it and halt (see [discovery-halt](../../../process/turn/discovery-halt.md)).
- Never add `#[allow(clippy::wildcard_enum_match_arm)]` or `#[allow(clippy::match_wildcard_for_single_variants)]`.
