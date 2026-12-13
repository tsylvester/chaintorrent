# correction

One role's declaration; the common rules of every declaration are in [roles](../../roles.md).

- **Mode:** [Builder](../../modes/builder.md).
- **Selection:** a discovery report naming one or more built folders and the change they need, or a correction the owner has released.
- **Sources:** [workplan-structure](../../../standards/structure/workplan-structure.md) ([edges](../../../standards/structure/workplan-structure/edges.md) and [executable spec](../../../standards/structure/workplan-structure/executable-spec.md)); [boundaries](../../../standards/structure/boundaries.md); [families](../../../standards/families.md); the discovery report or released correction; the `docs/research` and `docs/planning` documents it names; the module documentation, package roots, and build manifests of the folders named; and the module documentation of each folder whose source-unit row or milestone section a planning-document edit alters.
- **Product:**
  - for a discovery report: the planning update the named folders need, stated in the report and **written nowhere**;
  - for a released correction: that planning update applied to the named folders' module documentation (`REQ-ID@vN`, `BRANCH-ID@vN`, cross-references), package roots, and build manifests as [workplan-structure](../../../standards/structure/workplan-structure/edges.md) ("Planning updates") states, or the named planning document edited as the correction states (updating `docs/research` before `docs/planning`, and each document after every document it cites).
- **Report:** the proposed planning update; or, for the update applied, whether the folders form a coupled revision set, and, for a planning-document edit, each folder whose module documentation does not conform to a source-unit row or milestone section the change altered; or the discovery report.
- **Routes:**
  - a proposed update → the owner queue, for review;
  - an update applied to one or more folders → [validate](validate.md), for each updated folder toward the correction's documentation commit;
  - a planning-document edit applied → [validate](validate.md), for every folder whose module documentation does not conform to a source-unit row or milestone section the change altered;
  - a problem neither the rules nor the planning documents resolve → the owner queue.
