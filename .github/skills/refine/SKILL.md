---
name: refine
description: refine
disable-model-invocation: true
---
Refine one milestone of the planning documents to source-unit folder resolution. You run the [refine role](../../../docs/agents/process/roles/planning/refine.md). Your selection is your scope (`docs/agents/process/turn/scope.md`).

Read what a run reads (`docs/agents/process/orchestration/what-a-run-reads.md`).

Ensure milestone dependency order places every application family, concrete, and plan ahead of any measurement or compatibility harness that drives it, and assign application requirements exclusively to their owning application folders, never to a harness.

Refine each document after every document it cites, moving each refined section to its entry and linking it as `docs/agents/standards/planning/planning-documents/authoring.md` ("Move and link") states:

- `docs/planning/technical-requirements/<milestone>.md`: the file tree of every package and node folder the milestone's scope requires, with an explicit requirement identifier (`REQ-...`) for every requirement. Where the milestone closes a story, give the story's run an identifier too, stating the story's **Needs**, **Run**, and **Owner sees** as the story book holds them. Add the entry's line to `docs/planning/technical-requirements/README.md` (writing the README where it does not exist), and replace each section of `docs/planning/technical-requirements.md` the entry refines with a link to it.
- The subgroup file that maps each of the milestone's clusters: refine each cluster row in place, for the packages the Scope names and no others, into source-unit rows (the cluster's row stays for its other packages), each naming its flat node folder's module path, its package ownership (family, shared-product, algebraic-capability, concrete, adapter, or composition root), its compile-time folder dependencies, and the requirement identifiers it proves; maintain `Import:` and `Export:` ports, peers' matching ports, Mermaid graphs, and threshold splits per `docs/planning/dependency-map/README.md`.
- `docs/planning/dependency-map.md`: update the Components rows, condensation graph, and Sequencing text of each subgroup file changed or created.
- `docs/planning/milestones/<milestone>.md`: the milestone's section carried whole (Purpose, Stories, Scope, Entry, Exit, Deliverables, Owner, Unblocks), its Scope naming each source unit by its folder module path. Where it closes a story, its Scope also holds the folder of the story's test, whose row cites the identifier of the story's run (`docs/agents/standards/testing/scopes/e2e.md`). Add the entry's line to `docs/planning/milestones/README.md` (writing the README where it does not exist), and replace the milestone's section of `docs/planning/milestones.md` with a link to it.

For shared equipment (`docs/agents/standards/families/further-family.md`), plan its need edges and only the families, members, and settings the Scope names. State each requirement on it by family, never as a list. Where the Scope names a package an earlier milestone covers, only add to its rows, name this milestone beside each addition, and leave everything the rows already hold as it stands (`docs/agents/standards/planning/planning-documents/authoring.md`, "Widening").

Where the milestone's Deliverables state an adopted change, or an adapter reaches adopted code, refine it as your role's product states (`docs/agents/standards/structure/workplan-structure/adopted.md`).

Every package and folder graph must be strictly acyclic (`docs/agents/standards/structure/boundaries.md`), ordered from leaf types up to family calls in family packages and with each selectable concrete or adapter in its own thin package (`docs/agents/standards/families.md`). Every value, name, and set comes from a cited source; name each source before writing it.

Halt with a discovery report (`docs/agents/process/turn/discovery-halt.md`) when a source unit requires a property, form, or declaration that a built folder's module documentation lacks, unless it is an addition this milestone makes. Halt likewise when a requirement is absent from every source or two sources conflict.

End with the report of the role in `docs/agents/process/roles/planning/refine.md`, and sign.
