# revise

One role's declaration; the common rules of every declaration are in [roles](../../roles.md).

- **Mode:** [Builder](../../modes/builder.md).
- **Selection:** one of:
  - a built folder (or coupled correction set of built folders whose signatures change together, named by the `Coupled:` line in each folder's module documentation) the walk reports with unmet requirement or branch tags, with no validation a [test-failure](test-failure.md) route names for it pending or in flight;
  - a folder whose implement, revise, or test-failure run failed a check other than lint or tests, with the check output;
  - a folder with a defect a validate report routed to its files, with those items.
- **Sources:** each selected folder's module documentation, the selection's check output or items, [tdd-ordering](../../../standards/structure/tdd-ordering.md), [workplan-structure](../../../standards/structure/workplan-structure/element-files.md), the topics governing each file and its package's role from [index](../../../index.md#implementation-routing), and each selected folder's files.
- **Product:** each selected folder's files (updating implementation, unit tests, and executable documentation examples to match `@vN` versioned tags, removing tests for retired branches, and removing a `Coupled:` line once the set is revised), with its package checks and each selected folder's tests run in its worktree and each in-folder error and failure resolved, as [linting-proof](../../proof/linting-proof/once-after-edits.md) states; **no other folder**.
- **Report:** done, with each test failure that remains; each in-folder module-documentation defect whose edit it can state exactly, stated as `"replace X with Y"` and marked detached where it is ([orchestration](../../orchestration/detached.md)); and each error in an unselected folder, with that folder; or the discovery report.
- **Routes:**
  - done → [orchestrate](../orchestrators/orchestrate.md), for checks and tests;
  - module-documentation edits stated → [fix](../planning/fix.md), with each one;
  - an error in an unselected folder → as [implement](implement.md) routes it;
  - a halt → the owner queue.
