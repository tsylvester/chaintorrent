---
name: refine
description: refine
disable-model-invocation: true
---
Refine one milestone of the planning documents to source-unit folder resolution. You run the [refine role](../../../docs/agents/process/roles/planning/refine.md). The milestone you are handed is the scope. It has no entry under `docs/planning/milestones/`, every folder of its Entry milestones has committed module documentation, every research area gating its refine is concluded, and every folder producing measured runtime evidence its Entry names is done. Its section of `docs/planning/milestones.md` states its Purpose, Scope, Entry, Exit, Deliverables, Owner, and Unblocks.

Read what a run reads (`docs/agents/process/orchestration/what-a-run-reads.md`).

Ensure milestone dependency order places every application family, concrete, and plan ahead of any measurement or compatibility harness that drives it, and assign application requirements exclusively to their owning application folders, never to a harness.

Refine each document after every document it cites, moving each refined section to its entry and linking it as `docs/agents/standards/planning/planning-documents/authoring.md` ("Move and link") states:

- `docs/planning/technical-requirements/<milestone>.md`: the file tree of every package and node folder the milestone's scope requires, with an explicit requirement identifier (`REQ-...`) for every requirement. Add the entry's line to `docs/planning/technical-requirements/README.md` (writing the README where it does not exist), and replace each section of `docs/planning/technical-requirements.md` the entry refines with a link to it.
- The subgroup file that maps each of the milestone's clusters: refine each cluster row in place into source-unit rows, each naming its flat node folder's module path, its package ownership (family, shared-product, algebraic-capability, concrete, adapter, or composition root), its compile-time folder dependencies, and the requirement identifiers it proves; maintain `Import:` and `Export:` ports, peers' matching ports, Mermaid graphs, and threshold splits per `docs/planning/dependency-map/README.md`.
- `docs/planning/dependency-map.md`: update the Components rows, condensation graph, and Sequencing text of each subgroup file changed or created.
- `docs/planning/milestones/<milestone>.md`: the milestone's section carried whole (Purpose, Scope, Entry, Exit, Deliverables, Owner, Unblocks), its Scope naming each source unit by its folder module path. Add the entry's line to `docs/planning/milestones/README.md` (writing the README where it does not exist), and replace the milestone's section of `docs/planning/milestones.md` with a link to it.

Every package and folder graph must be strictly acyclic (`docs/agents/standards/structure/boundaries.md`), ordered from leaf types up to family calls in family packages and with each selectable concrete or adapter in its own thin package (`docs/agents/standards/families.md`). Every value, name, and set comes from a cited source; name each source before writing it. Write only under `docs/planning/`.

Halt with a discovery report (`docs/agents/process/turn/discovery-halt.md`) — routing to `correction` via `docs/agents/process/roles/planning/refine.md` — when a source unit requires a property, form, or declaration that a built folder's module documentation lacks. Halt likewise when a requirement is absent from every source or two sources conflict.

Each refined cluster row becomes a refined row the build view owns (`docs/agents/standards/planning/planning-documents/dependency-map.md`). End with the report of the role in `docs/agents/process/roles/planning/refine.md`, and sign. Your report names each entry and subgroup file you wrote, for `validate-document`, and the change to `dependency-map.md`, `milestones.md`, and `technical-requirements.md`, so the orchestrator records the pending revision-loop pass.
