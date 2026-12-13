# lint-complaint

One role's declaration; the common rules of every declaration are in [roles](../roles.md).

- **Mode:** [Builder](../modes.md#builder) when the orchestrator dispatches it; [Reviewer](../modes.md#reviewer) when the user hands it the work.
- **Selection:** one folder whose implement, revise, or test-failure run failed its lint check, with the verbatim lint output.
- **Sources:** the folder's module documentation; the lint output; [linting-proof](../linting-proof.md); [workplan-structure](../workplan-structure.md#element-files-by-language) ("Element files by language"); the topics governing each file from [index](../index.md#implementation-routing); and the folder's files.
- **Product:** when the orchestrator dispatches it, the folder's files; when the user hands it the work, none.
- **Report:** done, with each addition the module documentation does not state, each marked detached where it is ([orchestration](../orchestration.md#units-and-worktrees)), and each error in another folder, with that folder; or the discovery report. When the user hands it the work: each disposition, grouped by file, with its nature, its severity, and its edit stated as `"replace X with Y"`, with `X` quoted verbatim from the folder.
- **Routes:**
  - every in-folder error resolved → [orchestrate](orchestrate.md), for checks and tests;
  - additions stated → [fix](fix.md), with each addition whose edit lies in module documentation, and [planning-correction](planning-correction.md), with each addition whose edit lies in a planning document;
  - an error in another folder → as [implement](implement.md) routes it;
  - a halt → the owner queue.
