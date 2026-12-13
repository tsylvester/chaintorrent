# refine

One role's declaration; the common rules of every declaration are in [roles](../../roles.md).

- **Mode:** [Builder](../../modes/builder.md).
- **Selection:** a milestone every folder of whose Entry milestones has committed module documentation, and, where the milestone consumes measured runtime evidence, every folder producing that evidence is done.
- **Sources:** [families](../../../standards/families.md); [boundaries](../../../standards/structure/boundaries.md); [workplan-structure](../../../standards/structure/workplan-structure.md); `docs/planning/dependency-map/README.md`; the milestone's section in `docs/planning/milestones.md`, the subgroup files that map its clusters, and every document those cite for the milestone's scope; the module documentation of the Entry milestones' folders; and, for downstream milestones consuming prior measurements (such as production plan selection), the measured runtime evidence the dependency map's Runtime sequence produces — every application family, concrete, and plan that a measurement harness drives precedes that harness in milestone dependency order.
- **Product:**
  - the `docs/planning/technical-requirements.md` file tree, with an identifier for each requirement;
  - the subgroup files that map the milestone's clusters: source-unit rows, each naming its folder's module path, `Import:` and `Export:` ports, peers' matching ports, Mermaid graphs, and splits by `docs/planning/dependency-map/README.md`;
  - in `docs/planning/dependency-map.md`, the Components rows, the condensation graph, and the Sequencing text;
  - the milestone's Scope in `docs/planning/milestones.md`.
- **Report:** done, or the discovery report.
- **Routes:**
  - done → [frame](frame.md), for each package the milestone's source units need, with the milestone;
  - a source unit needing a value or requirement that a built folder's declaration or contract lacks → [correction](correction.md), naming that folder and the change;
  - a requirement absent from every source, or two sources in conflict → the owner queue.
