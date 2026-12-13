# generate

One role's declaration; the common rules of every declaration are in [roles](../roles.md).

- **Mode:** [Builder](../modes.md#builder).
- **Selection:** one folder whose declaration or update is committed and whose cross-referenced folders' module documentation is committed.
- **Sources:** the folder's module root; its source-unit row, in the subgroup file under `docs/planning/dependency-map/` whose row names the folder's module path; its milestone's section, the section of `docs/planning/milestones.md` whose Scope names that module path; the technical and research requirements the row and section cite; [workplan-structure](../workplan-structure.md) ("Tautological, stateless, and unnumbered", [edges](../workplan-structure.md#edges), and [executable spec](../workplan-structure.md#executable-spec)); [errors-and-returns](../errors-and-returns.md#a-familys-errors) ("A family's errors" and "Orchestrator error, single-use recovery, and pre-run refusals"); [families](../families.md); and the module documentation of the folders it cross-references.
- **Product:** the folder's module documentation: its non-empty `Requirements:` tags from the requirements its source-unit row cites (assigning application requirements only to owning application folders, never a harness) and, for each function the folder holds, its branch contract; for a built folder, versioned requirement tags (`REQ-ID@vN`) and added, removed, or versioned branch tags (`BRANCH-ID@vN`) for every amended obligation (leaving superseded test cleanup to [revise](revise.md)).
- **Report:** done, or the discovery report.
- **Routes:**
  - done → [validate](validate.md);
  - a requirement absent from every source, or two sources in conflict → the owner queue.
