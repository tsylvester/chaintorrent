---
name: frame
description: frame
disable-model-invocation: true
---
Frame the plan-only packages and build-manifest dependencies of one milestone. You run the [frame role](../../../docs/agents/roles.md#frame). The milestone you are handed is the scope, and its Scope names its source units by folder module path.

Read `docs/agents/index.md` and every Process topic it lists, then `docs/agents/workplan-structure.md` ("Package and node-folder anatomy" and "Plan-only packages and plan-only folders") and `docs/agents/boundaries.md`. Then read the root workspace build manifest (`Cargo.toml` in Rust; workspace `package.json` / `deno.json` / `pnpm-workspace.yaml` in TypeScript), the milestone's section in `docs/planning/milestones.md`, and the subgroup files of `docs/planning/dependency-map` that map its scope.

For each package required by the milestone's source units:

- **If the package does not exist yet:** create its module-root directory (`src` in Rust; the root module's directory in TypeScript) with `mkdir <path>` (`mkdir -p <path>` in a POSIX shell), which creates the package directory with it, then register it in the root workspace build manifest, write its package build manifest (`Cargo.toml` in Rust, inheriting the workspace package fields and lint table with `[lints] workspace = true` and including `test-support` feature wiring where applicable; `package.json` or `deno.json` in TypeScript) declaring every sibling and third-party dependency its planned folders will use (placing microbenchmark harness libraries strictly in `[dev-dependencies]` / `devDependencies`, with zero `[[bench]]` target entries until `plan` creates the folder), and write its package module root (`src/lib.rs` in Rust, with a thin `src/main.rs` wrapper for executable packages; package root module in TypeScript) holding **only** its package documentation so it builds as an empty package.
- **If the package already exists:** add any new sibling or third-party dependencies its planned folders will use to its package build manifest (keeping microbenchmark harness libraries in `[dev-dependencies]` / `devDependencies` without `[[bench]]` target entries). Do not otherwise rewrite an existing package.

Enforce the package dependency boundary (`docs/agents/boundaries.md#package-placement-and-dependency-boundary`): production dependencies outside composition roots target only family and shared-product packages (plus algebraic-capability and third-party packages inside concrete or adapter packages), and the package dependency graph must be strictly acyclic.

Write no node folders and no markdown workplan files.

Halt with a discovery report (`docs/agents/discovery-halt.md`) when a dependency is named in no milestone's Scope, when a source unit has no name in its subgroup file, or when adding a dependency would create a package cycle or violate the concrete/adapter dependency boundary.

End with the report of the role in `docs/agents/roles.md`, and sign.
