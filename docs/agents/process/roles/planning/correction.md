# correction

One role's declaration; the common rules of every declaration are in [roles](../../roles.md).

- **Mode:** [Builder](../../modes/builder.md).
- **Selection:** a discovery report naming one or more built folders and the change they need, or an [owner-queue](../../orchestration/owner-queue.md) item whose proposed correction the owner has released.
- **Sources:** [workplan-structure](../../../standards/structure/workplan-structure.md) ([edges](../../../standards/structure/workplan-structure/edges.md) and [executable spec](../../../standards/structure/workplan-structure/executable-spec.md)); [boundaries](../../../standards/structure/boundaries.md); [families](../../../standards/families.md); the discovery report or released correction; the `docs/research` and `docs/planning` documents it names; the module documentation, package roots, and build manifests of the folders named; and the module documentation of each folder whose source-unit row or milestone entry a planning-document edit alters.
- **Product:**
  - for a discovery report: the planning update the named folders need, stated in the report, which the orchestrator writes into its owner-queue item; the run itself writes no file;
  - for a released correction: that planning update applied to the named folders' module documentation (`REQ-ID@vN`, `BRANCH-ID@vN`, cross-references, and, for a coupled revision set, a `Coupled:` line in each folder naming the set), package roots, and build manifests as [workplan-structure](../../../standards/structure/workplan-structure/edges.md) ("Planning updates") states, or the named planning document edited as the correction states (each document after every document it cites); never a research-area file.
- **Report:** the proposed planning update; or, for the update applied, whether the folders form a coupled revision set, and, for a planning-document edit, each folder whose module documentation does not conform to a source-unit row or milestone entry the change altered; or the discovery report.
- **Routes:**
  - a proposed update → the owner queue, for review, as an item of kind proposed correction;
  - an update applied → the released item resolved, and, for one or more folders, [validate](validate.md), for each updated folder toward the correction's documentation commit;
  - a planning-document edit applied → [validate](validate.md), for every folder whose module documentation does not conform to a source-unit row or milestone entry the change altered; and, on a chain document, the owner queue, one item naming each chain document it edited as an upstream change for [orchestrate-planning](../orchestrators/orchestrate-planning.md);
  - a change a research-area file needs → the owner queue, for [research-walk](../document/research/research-walk.md) on that area in an [orchestrate-planning](../orchestrators/orchestrate-planning.md) session;
  - a problem neither the rules nor the planning documents resolve → the owner queue.
