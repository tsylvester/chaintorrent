# revise

One role's declaration; the common rules of every declaration are in [roles](../../roles.md).

- **Mode:** [Builder](../../modes/builder.md).
- **Selection:** one of:
  - a built folder (or coupled correction set of built folders whose signatures change together, named by the `Coupled:` line in each folder's module documentation) the walk reports with unmet requirement or branch tags, with no validation of it pending or in flight;
  - a folder whose implement, revise, test-failure, optimize, or validate run failed a check other than lint, tests, or the measuring test run, with the check output;
  - a folder with a defect a validate report routed to its files, with those items;
  - an unneeded folder the walk reports, for its removal.
- **Sources:** each selected folder's module documentation, the selection's check output or items, [tdd-ordering](../../../standards/structure/tdd-ordering.md), [workplan-structure](../../../standards/structure/workplan-structure/element-files.md), the topics governing each file and its package's role from [index](../../../index.md#implementation-routing), [review-checklist](../../proof/review-checklist.md), and each selected folder's files.
- **Product:** each selected folder's files (updating implementation, unit tests, and executable documentation examples to match `@vN` versioned tags, removing tests for retired branches, and removing a `Coupled:` line once the set is revised), reviewed by the builder's self-review [review-checklist](../../proof/review-checklist.md#the-builders-self-review) states, with its package checks and each selected folder's tests run in its worktree and each in-folder error and failure resolved, as [linting-proof](../../proof/linting-proof/once-after-edits.md) states; or, for an unneeded folder, its declaration taken out of the package root (and package `exports` in TypeScript), with its benchmark entry and each dependency only it used taken out of the build manifest, or, where it is the package's last folder, the package taken out of the root workspace manifest, and the folder's own files left as they are for the orchestrator to delete; **no other folder**.
- **Report:** done, with each test failure that remains; for a removal, each file to delete, the whole package's where it goes too; each defect in a selected folder's module documentation, package root, or build manifest whose edit it can state exactly, stated as `"replace X with Y"` and marked detached where it is ([orchestration](../../orchestration/detached.md)); each addition its self-review found whose edit lies in a planning document, marked detached where it is; and each error in an unselected folder, with that folder; or the discovery report.
- **Routes:**
  - done → [orchestrate](../orchestrators/orchestrate.md), for checks and tests; for a removal, for its files' deletion, then its checks;
  - module-documentation, package-root, or build-manifest edits stated → [fix](../planning/fix.md), with each one;
  - additions stated whose edit lies in a planning document → [planning-correction](../planning/planning-correction.md), with each one;
  - an error in an unselected folder → as [implement](implement.md) routes it;
  - a halt → the owner queue.
