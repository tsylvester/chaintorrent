# validate

One role's declaration; the common rules of every declaration are in [roles](../../roles.md).

- **Mode:** [Reviewer](../../modes/reviewer.md).
- **Selection:** one planned or amended folder, one built folder whose module documentation a [detached](../../orchestration/detached.md) fix edited, or one documented folder whose module documentation does not conform to a source-unit row or milestone section a planning-document edit altered, before its documentation commit; one documented folder whose module documentation cross-references a folder whose module documentation a [test-failure](../implementation/test-failure.md) run edited; or one built folder before its node commit.
- **Sources:** the topics its role prompt's checks name; for a built folder, also the topics governing each of its files and its package's role from [index](../../../index.md#implementation-routing); the package's build manifest and package module root; the folder's module documentation; its source-unit row, in the subgroup file under `docs/planning/dependency-map/` whose row names the folder's module path; its milestone's section, the section of `docs/planning/milestones.md` whose Scope names that module path; the technical and research requirements the row and section cite; the module documentation of the folders it cross-references; and, for a built folder, its files and the output of its checks and tests.
- **Product:** none.
- **Report:** that the folder is complete, correct, and compliant; or each finding with its route, each marked detached where it is ([orchestration](../../orchestration/detached.md)), and the handoff: one item per routed folder, each edit stated as `"replace X with Y"` with `X` quoted verbatim from the folder. A folder whose every finding is detached is complete, correct, and compliant, and its report still carries each detached finding with its route and handoff item.
- **Routes:**
  - complete, correct, and compliant on a planned or amended folder, or on a built folder whose module documentation a [detached](../../orchestration/detached.md) fix edited → [orchestrate](../orchestrators/orchestrate.md), toward its documentation commit;
  - complete, correct, and compliant on a documented folder whose module documentation does not conform to a source-unit row or milestone section a planning-document edit altered → [orchestrate](../orchestrators/orchestrate.md), its unit closing with no commit;
  - complete, correct, and compliant on a documented folder whose module documentation cross-references a folder whose module documentation a [test-failure](../implementation/test-failure.md) run edited → [orchestrate](../orchestrators/orchestrate.md), its unit closing with no commit;
  - complete, correct, and compliant on a built folder before its node commit → [orchestrate](../orchestrators/orchestrate.md), toward its node or coupled revision commit;
  - a finding routed to this folder's or a cross-referenced folder's module documentation → [fix](fix.md), for each routed folder, with its items;
  - a finding routed to a built folder's files → [revise](../implementation/revise.md), for that folder, with its items;
  - a finding routed to a planning document → [planning-correction](planning-correction.md);
  - a finding routed to a rules topic → the owner queue.
