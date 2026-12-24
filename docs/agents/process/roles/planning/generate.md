# generate

One role's declaration; the common rules of every declaration are in [roles](../../roles.md).

- **Mode:** [Builder](../../modes/builder.md).
- **Selection:** one folder whose cross-referenced folders' module documentation is committed, and whose declaration or update is committed, or which is a documented plan-only folder a [validate](validate.md) report or an [implement](../implementation/implement.md) discovery report finds contradicting the committed module documentation of a folder it cross-references, with that report.
- **Sources:**
  - the folder's module root; its source-unit row, in the subgroup file under `docs/planning/dependency-map/` whose row names the folder's module path, read without its [held additions](../../../standards/structure/workplan-structure/walk.md); each milestone entry under `docs/planning/milestones/` whose Scope names that module path, other than one whose additions to the folder are held; the technical requirements the row and entries cite, in their entries under `docs/planning/technical-requirements/`, and the research requirements they cite;
  - [workplan-structure](../../../standards/structure/workplan-structure/wording.md) ([edges](../../../standards/structure/workplan-structure/edges.md) and [executable spec](../../../standards/structure/workplan-structure/executable-spec.md)); [errors-and-returns](../../../standards/code/errors-and-returns/family-errors.md) ([Orchestrator error, single-use recovery, and pre-run refusals](../../../standards/code/errors-and-returns/orchestrator-error-and-recovery.md)); [families](../../../standards/families.md);
  - the module documentation of the folders it cross-references; and, for a documented plan-only folder, the report that selected it.
- **Product:** the folder's module documentation: its non-empty `Requirements:` tags from the requirements its source-unit row cites (assigning application requirements only to owning application folders, never a harness) and, for each function the folder holds, its branch contract; for a built folder, versioned requirement tags (`REQ-ID@vN`) and added, removed, or versioned branch tags (`BRANCH-ID@vN`) for every amended obligation, and each cross-reference its source-unit row no longer names removed (leaving superseded code and test cleanup to [revise](../implementation/revise.md)); for a [story test's](../../../standards/testing/scopes/e2e.md) folder, also the needs, steps, and results its identifier states; for a documented plan-only folder, its `Requirements:` tags and branch contract rewritten to conform to the committed module documentation of the folders it cross-references, with no tag versioned.
- **Report:** done, or the discovery report.
- **Routes:**
  - done → [validate](validate.md);
  - a requirement absent from every source, or two sources in conflict → the owner queue.
