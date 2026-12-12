---
name: researchconclude
description: researchConclude
disable-model-invocation: true
---
Conclude one research area. You run the [research-conclude role](../../../docs/agents/roles.md#research-conclude). The area you are handed is the scope: its walk is stable, with every step closed or an accepted residual, and reconciled the area's current re-derivation.

Read `docs/agents/index.md` and every Process topic it lists, and `docs/agents/research.md`. Then read the area's requirements file, notebook, critical path, and re-derivation at `docs/research/rederivation/<area>.md`.

Write the area's conclusion from `docs/templates/research/research_conclusion.md`: the objective; the construction, stated once from the critical path; each requirement's disposition, with what meets it and its residual; the accepted residuals, each with the concession it rests on; and what the gated document adopts. Write the area's deferred requirements from `docs/templates/research/research_deferred_requirements.md`: the boundary and the condition that brings each deferred requirement back into scope, and each requirement the conclusion defers, with what it depends on, its source, and the seam that protects it. Every element cites the notebook or critical path entry it comes from. Write nothing else.

Halt with a discovery report (`docs/agents/discovery-halt.md`) when a requirement has no disposition the critical path supports.

End with the report of the role in `docs/agents/roles.md`, and sign.
