---
name: plan
description: plan
disable-model-invocation: true
---
Write the placeholders of one workplan file. You run the [plan role](../../docs/agents/roles.md#plan). The workplan file you are handed is the scope.

Read `docs/agents/index.md` and every Process topic it lists, then `docs/agents/workplan-structure.md`, `docs/agents/tdd-ordering.md`, and `docs/agents/families.md`, "A further concrete extends its family". Then read the file's header, the milestone section it links, and the unit's rows in the subgroup file it links.

Beneath the header, write one placeholder for each source unit of this unit that the milestone's Scope names, in the dependency order of the subgroup file, and one placeholder for each family location's increment, after the concrete it adds. A placeholder is the placeholder line of `docs/workplans/empty-workplan.md`, its path filled from the ticket.

Keep every placeholder and every authored node already in the file, in place. Author no node. Edit nothing but this file.

Halt with a discovery report (`docs/agents/discovery-halt.md`) when the milestone names this unit only as a cluster with no source units, or when a source unit in the Scope has no row in the subgroup file.

End with the report of the role in `docs/agents/roles.md`, and sign.
