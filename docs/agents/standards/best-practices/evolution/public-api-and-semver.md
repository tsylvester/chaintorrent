# Public API evolution and SemVer stability

Part of [Evolution and dependencies](../evolution.md).

Public library types evolve additively across package and repository boundaries without breaking downstream consumers or splitting shared dependencies.

## Public type evolution (Rust and TypeScript)

Public types split into deliberate categories, ordered by priority:

**Evolving public errors and boundary records — opaque types with accessors and predicates.** Expose a struct (Rust) or class/interface (TypeScript) with private fields and stable accessor and predicate methods (`disposition()`, `is_*`, typed detail getters, `source()`, typed member-error downcasting, and single-use input extraction) rather than exposing an open-ended enum or union. 
- Adding a new adapter, capability, or refusal detail in a minor release preserves everything existing consumers already compile and run against; existing callers ignore new options until they choose to use them.

**Fixed sets, dispositions, and closed catalogs — strictly exhaustive closed enums/unions.** Permanently fixed sets (such as a family's four-variant failure disposition), closed catalogs, and fixed opcodes are exhaustive enums (Rust) or discriminated unions (TypeScript) without `#[non_exhaustive]` and without wildcard arms (see [types](../../code/types/closed-set-matches.md)). 
- Adding a member is an intentional breaking change that forces every selecting site to decide how to handle it.

**Wire, protocol, and persisted formats — additive versioned types (`V1`/`V2`).** Formats exchanged across releases or persisted in durable stores carry an explicit version and evolve by adding a new version without redefining any existing version (see [families](../../families/versioned-encodings.md)).

Repo-owned enums are never marked `#[non_exhaustive]`.

## Public-dependency diamonds across layers

Where higher layers (`Host Platform` or `Product`) consume multiple sibling `Protocol Core` packages that each expose `Foundation` types in their public APIs (see [boundaries](../../structure/boundaries/placement.md)), unsynchronized major bumps split the dependency graph into incompatible types. Only two paths are permitted:

**Additive-only `Foundation` (`1.x` indefinitely).** Keep `Foundation` packages minimal, free of third-party or vendor types in their public APIs (so upstream bumps cannot force a `Foundation` major bump), and strictly additive on `1.x` by introducing new types, methods, or versioned formats rather than breaking existing signatures.

**Coordinated lockstep release train.** When an unavoidable breaking change lands in an owned `Foundation` or `Protocol Core` package, upgrade all owned dependents across layers together in one coordinated release wave, keeping duplicate-version bans clean and [flat-folders](../../structure/boundaries/flat-folders.md) intact.

Agents are **prohibited** from introducing Cargo semver-trick re-export shims, adding `[[bans.skip]]` entries to `deny.toml`, or creating compatibility bridge crates (`*-compat`) to work around a breaking change or diamond conflict. If an unresolvable cross-repository diamond or breaking `Foundation` change is encountered, report it and halt for explicit owner authorization (see [discovery-halt](../../../process/turn/discovery-halt.md)).

## Verification

- **Automated SemVer checks:** Published or cross-repo `Foundation` and public `1.x` packages run `cargo-semver-checks` (or the language's public-API surface check) whenever their public surface changes; any unintended SemVer break in a minor or patch release fails the check.

- **Duplicate-version bans:** `cargo-deny` enforces `multiple-versions = "deny"` on build-manifest and lockfile changes (see [linting-proof](../../../process/proof/linting-proof/once-after-edits.md)), with zero agent-added `[[bans.skip]]` overrides.

## Realized by

- [errors-and-returns](../../code/errors-and-returns/family-errors.md)
- [types](../../code/types/closed-set-matches.md)
- [boundaries](../../structure/boundaries/placement.md)
- [linting-proof](../../../process/proof/linting-proof/once-after-edits.md)
