# revise

One role's declaration; the common rules of every declaration are in [roles](../../roles.md).

- **Mode:** [Builder](../../modes/builder.md).
- **Selection:** one of:
  - a built folder (or coupled correction set of built folders whose signatures change together) the walk reports with unmet requirement or branch tags, with no validation a [test-failure](test-failure.md) route names for it pending or in flight;
  - a folder whose implement, revise, or test-failure run failed a check other than lint or tests, with the check output;
  - a folder with a defect a validate report routed to its files, with those items.
- **Sources:** each selected folder's module documentation, the selection's check output or items, [tdd-ordering](../../../standards/structure/tdd-ordering.md), [workplan-structure](../../../standards/structure/workplan-structure/element-files.md), the topics governing each file and its package's role from [index](../../../index.md#implementation-routing), and each selected folder's files.
- **Product:** each selected folder's files (updating implementation, unit tests, and executable documentation examples to match `@vN` versioned tags and removing tests for retired branches); **no other folder**.
- **Report:** done, with each error in an unselected folder, with that folder; or the discovery report.
- **Routes:**
  - done → [orchestrate](../orchestrators/orchestrate.md), for checks and tests;
  - an error in an unselected folder → as [implement](implement.md) routes it;
  - a halt → the owner queue.
