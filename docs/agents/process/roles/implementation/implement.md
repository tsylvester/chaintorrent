# implement

One role's declaration; the common rules of every declaration are in [roles](../../roles.md).

- **Mode:** [Builder](../../modes/builder.md).
- **Selection:** one plan-only folder the walk reports, whose module documentation is committed and every folder it cross-references done, with no validation or [generate](../planning/generate.md) run of it pending or in flight.
- **Sources:** the folder's module documentation; [tdd-ordering](../../../standards/structure/tdd-ordering.md); [workplan-structure](../../../standards/structure/workplan-structure/element-files.md); the topics governing each file it writes and its package's role from [index](../../../index.md#implementation-routing); [linting-proof](../../proof/linting-proof/recurring-lints.md); [review-checklist](../../proof/review-checklist.md); the folders it cross-references; and another file only where the module documentation names it and the edit needs its exact text.
- **Product:** the folder's files, written in the dependency order [tdd-ordering](../../../standards/structure/tdd-ordering.md) states, reviewed by the builder's self-review [review-checklist](../../proof/review-checklist.md#the-builders-self-review) states, with its package checks and each selected folder's tests run in its worktree and each in-folder error and failure resolved, as [linting-proof](../../proof/linting-proof/once-after-edits.md) states; **no other folder**.
- **Report:** the RED proof's error lines (where the folder holds a conformance check/guard or implementation); each test failure that remains; each addition the module documentation did not state, and each defect in the folder's module documentation, package root, or build manifest whose edit it can state exactly, stated as `"replace X with Y"`, each marked detached where it is ([orchestration](../../orchestration/detached.md)); each error in another folder, with that folder; or the discovery report.
- **Routes:**
  - done → [orchestrate](../orchestrators/orchestrate.md), for checks and tests;
  - additions or module-documentation edits stated → [fix](../planning/fix.md), with each one whose edit lies in module documentation, a package root, or a build manifest, and [planning-correction](../planning/planning-correction.md), with each addition whose edit lies in a planning document;
  - an error in another folder that is built → [correction](../planning/correction.md), naming that folder and the error;
  - an error in a plan-only folder → the owner queue;
  - a halt whose discovery report finds the folder's module documentation contradicting the committed module documentation of a folder it cross-references → [generate](../planning/generate.md), for the folder, with that report, the unit closing with no commit;
  - any other halt → the owner queue.
