# implement

One role's declaration; the common rules of every declaration are in [roles](../roles.md).

- **Mode:** [Builder](../modes.md#builder).
- **Selection:** one plan-only folder the walk reports, whose module documentation is committed and every folder it cross-references done, with no validation a [test-failure](test-failure.md) route names for it pending or in flight.
- **Sources:** the folder's module documentation; [tdd-ordering](../tdd-ordering.md); [workplan-structure](../workplan-structure.md#element-files-by-language) ("Element files by language"); the topics governing each file it writes and its package's role from [index](../index.md#implementation-routing); [linting-proof](../linting-proof.md#recurring-lints-resolve-by-their-owning-rule) ("Recurring lints resolve by their owning rule"); the folders it cross-references; and another file only where the module documentation names it and the edit needs its exact text.
- **Product:** the folder's files, written in the dependency order [tdd-ordering](../tdd-ordering.md) states; **no other folder**.
- **Report:** the RED proof's error lines (where the folder holds a conformance check/guard or implementation); each addition the module documentation did not state, each marked detached where it is ([orchestration](../orchestration.md#units-and-worktrees)); each error in another folder, with that folder; or the discovery report.
- **Routes:**
  - done → [orchestrate](orchestrate.md), for checks and tests;
  - additions stated → [fix](fix.md), with each addition whose edit lies in module documentation, and [planning-correction](planning-correction.md), with each addition whose edit lies in a planning document;
  - an error in another folder that is built → [correction](correction.md), naming that folder and the error;
  - an error in a plan-only folder → the owner queue;
  - a halt → the owner queue.
