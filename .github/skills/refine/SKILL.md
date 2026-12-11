---
name: refine
description: refine
disable-model-invocation: true
---
Refine one milestone of the planning documents to source-unit folder resolution. You run the [refine role](../../../docs/agents/roles.md#refine). The milestone you are handed is the scope. Every folder of its Entry milestones is reported done by the walk.

Read `docs/agents/index.md` and every Process topic it lists, then `docs/agents/families.md`, `docs/agents/boundaries.md`, `docs/agents/workplan-structure.md`, and `docs/project-planning/dependency-map/README.md`. Then read the milestone's section in `docs/project-planning/milestones.md`, the subgroup files that map its clusters, every document those cite for the milestone's scope, the module documentation of the Entry milestones' folders, and — for downstream milestones consuming prior measurements (such as production plan selection) — the measured runtime evidence produced by the dependency map's Runtime sequence.

Ensure milestone dependency order places every application family, concrete, and plan ahead of any measurement or compatibility harness that drives it, and assign application requirements exclusively to their owning application folders, never to a harness.

Refine each document after every document it cites:

- `docs/project-planning/technical-requirements.md`: its file tree holds every package and node folder the milestone's scope requires, with an explicit requirement identifier (`REQ-...`) for every requirement.
- The subgroup file that maps each of the milestone's clusters: refine each cluster row in place into source-unit rows, each naming its flat node folder's module path, its package ownership (family, shared-product, algebraic-capability, concrete, adapter, or composition root), its compile-time folder dependencies, and the requirement identifiers it proves; maintain `Import:` and `Export:` ports, peers' matching ports, Mermaid graphs, and threshold splits per `docs/project-planning/dependency-map/README.md`.
- `docs/project-planning/dependency-map.md`: update the Components rows, condensation graph, and Sequencing text of each subgroup file changed or created.
- `docs/project-planning/milestones.md`: update the milestone's Scope to name each source unit by its folder module path.

Every package and folder graph must be strictly acyclic (`docs/agents/boundaries.md`), ordered from leaf types up to family calls in family packages and with each selectable concrete or adapter in its own thin package (`docs/agents/families.md`). Every value, name, and set comes from a cited source; name each source before writing it. Write only under `docs/project-planning/`.

Halt with a discovery report (`docs/agents/discovery-halt.md`) — routing to `correction` via `docs/agents/roles.md` — when a source unit requires a property, form, or declaration that a built folder's module documentation lacks. Halt likewise when a requirement is absent from every source or two sources conflict.

End with the report of the role in `docs/agents/roles.md`, and sign.
