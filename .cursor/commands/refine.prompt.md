Refine one milestone of the planning documents to source-unit resolution. The milestone you are handed is the scope. Every milestone its Entry names is implemented.

Sources are `docs/research`, `docs/project-planning`, the workplan nodes of the milestones its Entry names, and the measured runtime evidence the dependency map's Runtime sequence produces. Code on disk is not a source.

Read `docs/agents/index.md` and every Process topic it lists, then `docs/agents/families.md`, `docs/agents/workplan-structure.md`, and `docs/project-planning/dependency-map/README.md`. Then read the milestone's section in `docs/project-planning/milestones.md`, the subgroup files that map its clusters, and every document those cite for the milestone's scope.

Refine each document after every document it cites:

- `docs/project-planning/technical-requirements.md`: its file tree holds every source file the milestone's scope requires.
- The subgroup file that maps each of the milestone's clusters: the cluster row is refined in place into source-unit rows, each with its ownership, its compile-time dependencies, and the requirements it proves; its `Import:` and `Export:` ports, its peers' matching ports, and its Mermaid graph follow `docs/project-planning/dependency-map/README.md`. A file that crosses a split threshold is split by that README's procedure.
- `docs/project-planning/dependency-map.md`: the Components row, the condensation graph, and the Sequencing text of each subgroup file you changed or created.
- `docs/project-planning/milestones.md`: the milestone's Scope names each of its source units by its `[path]/[function]`.

Every family's source units stand in the order `docs/agents/families.md` states, each family location's increment unit after the concrete it adds. Every value, name, and set comes from a source; name each value's source before writing it.

You may edit the documents listed above and nothing else. Do not write workplan files.

Halt with a discovery report (`docs/agents/discovery-halt.md`) when a source unit needs a value or requirement that an implemented node's declaration or contract lacks; name that node and the correction it needs, for the correction lane. Halt likewise when a requirement the milestone must meet is absent from every source, or two sources require incompatible things.

Report each document changed, the source-unit rows written per cluster with the source of each, and each split. Declare your mode and sign.
