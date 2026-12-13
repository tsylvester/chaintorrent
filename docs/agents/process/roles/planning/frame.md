# frame

One role's declaration; the common rules of every declaration are in [roles](../../roles.md).

- **Mode:** [Builder](../../modes/builder.md).
- **Selection:** one package a milestone's source units need, with that milestone, whose Scope names its source units by folder module path.
- **Sources:** [workplan-structure](../../../standards/structure/workplan-structure/anatomy.md) ([Plan-only packages and plan-only folders](../../../standards/structure/workplan-structure/plan-only.md)); [boundaries](../../../standards/structure/boundaries.md); [families](../../../standards/families/third-party-capabilities.md); the root workspace build manifest (`Cargo.toml` in Rust; workspace `package.json` / `deno.json` / `pnpm-workspace.yaml` in TypeScript); the milestone's section in `docs/planning/milestones.md`; and the subgroup files under `docs/planning/dependency-map/` that map its scope.
- **Product:** the package, where it does not exist: registered in the root workspace build manifest, written as its package build manifest declaring every sibling and third-party dependency its folders will use (placing microbenchmark harness libraries strictly in `dev-dependencies`, without `[[bench]]` target entries until [plan](plan.md) creates the folder) plus its package module root (`src/lib.rs` in Rust; package root module in TypeScript) holding only its package documentation; and, where the package exists, the dependencies its planned folders will use, added to its build manifest. An existing package is not otherwise rewritten.
- **Report:** done, or the discovery report.
- **Routes:**
  - done → [plan](plan.md), for the package, with the milestone;
  - a dependency named in no milestone's Scope, or a unit with no name in its subgroup file → the owner queue.
