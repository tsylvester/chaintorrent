---
name: plan
description: plan
disable-model-invocation: true
---
Declare the plan-only node folders and module-documentation cross-references of one package. You run the [plan role](../../../docs/agents/process/roles/planning/plan.md). The package you are handed, for the milestone you are handed, is the scope.

Read what a run reads (`docs/agents/process/orchestration/what-a-run-reads.md`).

For each source unit of this package named in the milestone's Scope, in dependency order:

- **If the node folder does not exist yet:**
  - Create its directory (`src/<folder>`) with `mkdir <path>` (`mkdir -p <path>` in a POSIX shell).
  - Declare the flat child folder at the package root (`pub mod <folder>;` in `src/lib.rs` for exported entry folders and `pub(crate) mod <folder>;` for internal helper or concrete-type folders in Rust; explicit subpath entry in package `exports` for exported entry folders and omitted from `exports` for internal folders in TypeScript), with **zero root re-exports** and **no nested node folders**.
  - Write the plan-only folder module root (`src/<folder>/mod.rs` with `//!` in Rust; `src/<folder>/<folder>.ts` with `/** @module */` in TypeScript) holding its module-documentation cross-references to the **module path** of every folder its subgroup row depends on (never an item inside a folder), building cleanly as an empty module.
  - Where the source unit's subgroup row declares a microbenchmark, register its `[[bench]]` entry (`path = "src/<folder>/bench.rs"`, `harness = false`, plus `required-features = ["test-support"]` where builders or port substitutes are consumed) in the package `Cargo.toml` and write an empty plan-only `src/<folder>/bench.rs` (`fn main() {}`) in Rust, or write an empty plan-only `src/<folder>/<folder>.bench.ts` omitted from package `exports` in TypeScript.
- **If the source unit amends an existing built folder:** update that folder's module-documentation cross-references to match its updated folder dependencies without disturbing existing declarations or code (adding the `[[bench]]` entry and empty plan-only `bench.rs` or `[folder].bench.ts` if a microbenchmark is newly declared).

Keep all existing declarations in the package root intact. Edit nothing outside this package.

Halt with a discovery report (`docs/agents/process/turn/discovery-halt.md`) when the milestone names a unit only as an unrefined cluster with no source units (routing to the owner queue as a finding against the milestone's entry, for `planning-correction`), when a source unit in the Scope has no row in its subgroup file, or when cross-references would form a folder cycle.

End with the report of the role in `docs/agents/process/roles/planning/plan.md`, and sign.
