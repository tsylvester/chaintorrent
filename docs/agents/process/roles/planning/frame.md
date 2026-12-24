# frame

One role's declaration; the common rules of every declaration are in [roles](../../roles.md).

- **Mode:** [Builder](../../modes/builder.md).
- **Selection:** one package a milestone's source units need, with that milestone, whose Scope names its source units by folder module path, where the package does not exist or its build manifest lacks a dependency the Scope's folders will use, their rows read without [held additions](../../../standards/structure/workplan-structure/walk.md).
- **Sources:** [workplan-structure](../../../standards/structure/workplan-structure/anatomy.md) ([Plan-only packages and plan-only folders](../../../standards/structure/workplan-structure/plan-only.md)); [boundaries](../../../standards/structure/boundaries.md); [families](../../../standards/families/third-party-capabilities.md); the root workspace build manifest (`Cargo.toml` in Rust; the workspace manifest the bound toolchain reads in TypeScript); the milestone's entry in `docs/planning/milestones/`; and the subgroup files under `docs/planning/dependency-map/` that map its scope.
- **Product:** the package, where it does not exist: registered in the root workspace build manifest, written as its package build manifest declaring every sibling and third-party dependency its folders will use (placing microbenchmark harness libraries strictly in `dev-dependencies`, without `[[bench]]` target entries until [plan](plan.md) creates the folder) plus its package module root (`src/lib.rs` in Rust; package root module in TypeScript) holding only its package documentation; and, where the package exists, the dependencies its planned folders will use, added to its build manifest. An existing package is not otherwise rewritten. The root workspace build manifest is the one `workspaceManifests` in `.agent/orchestrate/settings.json` names; where it belongs to an [adopted package](../../../standards/structure/workplan-structure/adopted.md), only the lines that register the new package are added to it.
- **Report:** done, or the discovery report.
- **Routes:**
  - done → [plan](plan.md), for the package, with the milestone;
  - no root workspace build manifest in a repo that holds adopted code, or a package to frame that is itself adopted → the owner queue;
  - a dependency named in no milestone's Scope, or a unit with no name in its subgroup file → the owner queue.
