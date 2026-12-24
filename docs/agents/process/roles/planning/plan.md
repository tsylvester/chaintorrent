# plan

One role's declaration; the common rules of every declaration are in [roles](../../roles.md).

- **Mode:** [Builder](../../modes/builder.md).
- **Selection:** one package holding source units a milestone's Scope names, with that milestone, where a source unit in the Scope has no declared folder, or a built folder it amends lacks a cross-reference its row names, the row read without its [held additions](../../../standards/structure/workplan-structure/walk.md).
- **Sources:** [workplan-structure](../../../standards/structure/workplan-structure.md); [tdd-ordering](../../../standards/structure/tdd-ordering.md); [boundaries](../../../standards/structure/boundaries.md); the package's build manifest and package module root; the milestone's entry in `docs/planning/milestones/` and the subgroup rows, in the subgroup files under `docs/planning/dependency-map/`, that name the package's source units; and the module documentation of the folders those rows depend on.
- **Product:** in the package root (and package `exports` where applicable in TypeScript), the declaration of each source unit's folder that does not exist — public where the folder is an exported entry and package-visible otherwise, with root re-exports forbidden — as a plan-only folder module root holding its cross-references to the module path of each folder it depends on (plus, where the source unit's row declares a microbenchmark, its `[[bench]]` entry in the package build manifest and an empty plan-only `src/<folder>/bench.rs` in Rust, or an empty plan-only `src/<folder>/<folder>.bench.ts` omitted from `exports` in TypeScript); and, for a source unit that changes a built folder, that folder's updated cross-references (adding the microbenchmark target and plan-only benchmark file if newly declared). Existing declarations are kept.
- **Report:** done, or the discovery report.
- **Routes:**
  - done → [generate](generate.md), for each folder declared or updated;
  - the package is [adopted](../../../standards/structure/workplan-structure/adopted.md) → the owner queue, with nothing declared in it;
  - the unit is named only as a cluster with no source units → the owner queue, as a finding against a build-view entry naming the milestone entry, for [planning-correction](planning-correction.md);
  - a source unit in the Scope with no row in the subgroup file → the owner queue.
