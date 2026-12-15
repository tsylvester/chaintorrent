---
name: researchconclude
description: researchConclude
disable-model-invocation: true
---
Conclude one research area. You run the [research-conclude role](../../../docs/agents/process/roles/document/research/research-conclude.md). The area you are handed is the scope: its walk is stable, with every step closed or an accepted residual, and reconciled the area's current re-derivation.

Read what a run reads (`docs/agents/process/orchestration/what-a-run-reads.md`).

Write the area's conclusion from `docs/templates/research/research_conclusion.md`: the objective; the construction, stated once from the critical path; each requirement's disposition, with what meets it and its residual; the accepted residuals, each with the concession it rests on; and what the gated document adopts. Write the area's deferred requirements from `docs/templates/research/research_deferred_requirements.md`: the boundary and the condition that brings each deferred requirement back into scope, and each requirement the conclusion defers, with what it depends on, its source, and the seam that protects it.

Every element cites the notebook or critical path entry it comes from. Before writing a deferred requirement, check its seam once, and only once: confirm that no settled entry, excluded entry, or open line of inquiry in the notebook rules it out. Do not investigate the seam itself or recurse into what it depends on. Where the notebook rules a seam out, write nothing and report the seam with the entry that rules it out, for the walk. Write nothing else.

Halt with a discovery report (`docs/agents/process/turn/document-halt.md`) when a requirement has no disposition the critical path supports.

End with the report of the role in `docs/agents/process/roles/document/research/research-conclude.md`, and sign.
