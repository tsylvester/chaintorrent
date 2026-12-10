---
name: frame
description: frame
disable-model-invocation: true
---
Write the workplan files of one milestone. You run the [frame role](../../docs/agents/roles.md#frame). The milestone you are handed is the scope.

Read `docs/agents/index.md` and every Process topic it lists, then `docs/agents/workplan-structure.md`, "Workplan files". Then read the milestone's section in `docs/project-planning/milestones.md` and the subgroup files of `docs/project-planning/dependency-map` that map its scope.

The milestone's units are the families and clusters its subgroup files name for the source units, or the clusters, in its Scope. For each unit, write `docs/workplans/<milestone>/<unit>.md` from `docs/workplans/empty-workplan.md`, copying only its legend lines and its header:

- the legend lines, verbatim;
- the header's milestone link and unit link;
- one upstream link for each workplan file that holds a dependency, in the subgroup file's `Depends on` column, of any of the unit's rows: the dependency's milestone is the milestone whose Scope names it, and its unit is the family or cluster its subgroup file names.

Write no placeholder and no node. A workplan file that already exists is not rewritten: compare its header with the links derived here and report each difference.

Halt with a discovery report (`docs/agents/discovery-halt.md`) when a dependency is named in no milestone's Scope, or a unit has no name in its subgroup file.

End with the report of the role in `docs/agents/roles.md`, and sign.
