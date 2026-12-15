---
name: frame
description: frame
disable-model-invocation: true
---
Frame one plan-only package and its build-manifest dependencies for one milestone. You run the [frame role](../../../docs/agents/process/roles/planning/frame.md). The package you are handed, for the milestone you are handed, is the scope; the milestone's Scope, in its entry under `docs/planning/milestones/`, names its source units by folder module path.

Read what a run reads (`docs/agents/process/orchestration/what-a-run-reads.md`).

For the package you are handed:

- **If the package does not exist yet:**
  - Create its module-root directory (`src` in Rust; the root module's directory in TypeScript) with `mkdir <path>` (`mkdir -p <path>` in a POSIX shell), which creates the package directory with it, and register it in the root workspace build manifest.
  - Write its package build manifest (`Cargo.toml` in Rust, inheriting the workspace package fields and lint table with `[lints] workspace = true` and including `test-support` feature wiring where applicable; the package manifest the bound toolchain reads in TypeScript) declaring every sibling and third-party dependency its planned folders will use (placing microbenchmark harness libraries strictly in `[dev-dependencies]` / `devDependencies`, with zero `[[bench]]` target entries until `plan` creates the folder).
  - Write its package module root (`src/lib.rs` in Rust, with a thin `src/main.rs` wrapper for executable packages; package root module in TypeScript) holding **only** its package documentation so it builds as an empty package.
- **If the package already exists:** add any new sibling or third-party dependencies its planned folders will use to its package build manifest (keeping microbenchmark harness libraries in `[dev-dependencies]` / `devDependencies` without `[[bench]]` target entries). Do not otherwise rewrite an existing package.

Enforce the package dependency boundary (`docs/agents/standards/structure/boundaries/placement.md`): production dependencies outside composition roots target only family and shared-product packages (plus algebraic-capability and third-party packages inside concrete or adapter packages, and, inside a product-owning package, packages supplying fixed canonical format or wrapper mechanics where no plan selects among implementations and vendor types stay private), and the package dependency graph must be strictly acyclic.

Write no node folders and no markdown workplan files.

Halt with a discovery report (`docs/agents/process/turn/discovery-halt.md`) when a dependency is named in no milestone's Scope, when a source unit has no name in its subgroup file, or when adding a dependency would create a package cycle or violate the concrete/adapter dependency boundary.

End with the report of the role in `docs/agents/process/roles/planning/frame.md`, and sign.
