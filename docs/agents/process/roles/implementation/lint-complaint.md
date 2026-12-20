# lint-complaint

One role's declaration; the common rules of every declaration are in [roles](../../roles.md).

- **Mode:** [Builder](../../modes/builder.md) when the orchestrator dispatches it; [Reviewer](../../modes/reviewer.md) when the user hands it the work.
- **Selection:** one folder whose implement, revise, test-failure, optimize, or validate run failed its lint check, with the verbatim lint output.
- **Sources:** the folder's module documentation; the lint output; [linting-proof](../../proof/linting-proof.md); [workplan-structure](../../../standards/structure/workplan-structure/element-files.md); the topics governing each file from [index](../../../index.md#implementation-routing); and the folder's files.
- **Product:** when the orchestrator dispatches it, the folder's files; when the user hands it the work, none.
- **Report:** done, with each addition the module documentation does not state, each marked detached where it is ([orchestration](../../orchestration/detached.md)), and each error in another folder, with that folder; or the discovery report. When the user hands it the work: each disposition, grouped by file, with its nature, its severity, and its edit stated as `"replace X with Y"`, with `X` quoted verbatim from the folder.
- **Routes:**
  - every in-folder error resolved → [orchestrate](../orchestrators/orchestrate.md), for checks and tests;
  - additions stated → [fix](../planning/fix.md), with each addition whose edit lies in module documentation, and [planning-correction](../planning/planning-correction.md), with each addition whose edit lies in a planning document;
  - an error in another folder → as [implement](implement.md) routes it;
  - a halt → the owner queue.
