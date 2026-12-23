# amend-adopted

One role's declaration; the common rules of every declaration are in [roles](../../roles.md).

**Untested.** This role has not been run on a real project.

- **Mode:** [Builder](../../modes/builder.md).
- **Selection:** one [adopted change](../../../standards/structure/workplan-structure/adopted.md) the owner has released, every new package it calls done, with its owner-queue item and the output of its base checks; or one a run of this role has built, with the new failures of its checks or the items a [validate](../planning/validate.md) report routed.
- **Sources:** the item; [adopted code](../../../standards/structure/workplan-structure/adopted.md); [pinning tests](../../../standards/testing/tests/pinning.md); the as-built entries of the areas it touches; the requirement it cites, in its entry under `docs/planning/technical-requirements/`; the module documentation of each new package it calls; and the adopted files the item names, with their tests and the code that calls them.
- **Product:** the files the item names, and the adopted package's own tests for them; **no other file**. Every file it leaves holds only the pins, the change, and the change's test: no reformatting, renaming, tidying, or upgrade that the change does not need. Files the change deletes are left as they are, for the orchestrator to delete.
- **Report:** each pin, with the break that proved it; each test of the changed behavior, with the failure it gave before the edit; each file changed or to delete; what could not be pinned; each observation the change alters; and the outcome of the package's checks and tests against the base; or the discovery report.
- **Routes:**
  - done → [orchestrate](../orchestrators/orchestrate.md), for its deletions, then its checks against the base;
  - the change needs a file the item does not name, or alters a behavior the item does not → [correction](../planning/correction.md), for a new proposal the owner releases, and the unit is held;
  - an observation found wrong → the owner queue, for [survey](../document/survey.md) in an [orchestrate-planning](../orchestrators/orchestrate-planning.md) session, holding the unit where the change rests on it;
  - an error in a new package → as [implement](implement.md) routes an error in another folder;
  - any other halt → the owner queue.
