# test-failure

One role's declaration; the common rules of every declaration are in [roles](../../roles.md).

- **Mode:** [Builder](../../modes/builder.md) when the orchestrator dispatches it; [Reviewer](../../modes/reviewer.md) when the user hands it the work.
- **Selection:** one folder whose test check failed, with the verbatim test output.
- **Sources:**
  - the test output; the folder's module documentation and files;
  - its source-unit row, in the subgroup file under `docs/planning/dependency-map/` whose row names the folder's module path; its milestone's entry, the entry under `docs/planning/milestones/` whose Scope names that module path; the technical requirements the row and entry cite, in their entry under `docs/planning/technical-requirements/`, and the research requirements they cite; the module documentation of the folders it cross-references;
  - [tdd-ordering](../../../standards/structure/tdd-ordering.md); [workplan-structure](../../../standards/structure/workplan-structure/element-files.md) and [executable spec](../../../standards/structure/workplan-structure/executable-spec.md); the topics governing each file and its package's role from [index](../../../index.md#implementation-routing); [tests](../../../standards/testing/tests.md); [debugging](../../proof/debugging.md); and [instrumentation](../../../standards/code/instrumentation.md).
- **Product:** when the orchestrator dispatches it, the folder's files, its module documentation included, and **no other folder**; when the user hands it the work, none.
- **Report:** done, with each module-documentation edit that is not detached ([orchestration](../../orchestration/detached.md)), each pending test with the folder and error that block it, and each error in another folder, with that folder; or the discovery report. When the user hands it the work: each disposition, grouped by file, with its nature, its severity, and its edit stated as `"replace X with Y"`, with `X` quoted verbatim from the folder.
- **Routes:**
  - done → [orchestrate](../orchestrators/orchestrate.md), for checks and tests;
  - a module-documentation edit not [detached](../../orchestration/detached.md) → [validate](../planning/validate.md), a cross-reference validation handed that edit, for every documented folder whose module documentation cross-references the folder, once the folder's node commit lands;
  - a pending test → held until the blocking error's correction completes, then [orchestrate](../orchestrators/orchestrate.md) reruns the tests;
  - an error in another folder, each pending test's blocking error included, or a defect spanning built folders → as [implement](implement.md) routes it ([correction](../planning/correction.md), naming the folders);
  - a halt → the owner queue.
