---
name: researchquestion
description: researchQuestion
disable-model-invocation: true
---
Investigate one research question. You run the [research-question role](../../../docs/agents/process/roles/document/research/research-question.md). The question you are handed, in its area, is the scope.

Read what a run reads (`docs/agents/process/orchestration/what-a-run-reads.md`). Check the notebook's settled reasoning and exclusions before proposing anything; a settled or excluded entry is reopened only for a changed premise, a new construction, or new evidence, named before the work begins.

Answer the question from primary sources you fetch and read, never from recall. For each source, record its exact identity and version, the passages examined, and its evidence level; capture each source text the answer rests on in `docs/research/papers/`. For each candidate bridge, record its source, mechanism, assumptions, each participant with what it holds or does at each lifecycle event, its costs, and the cases examined. State the source's claims, your deductions, and proposed compositions apart. Where the evidence does not settle the question, state exactly what is missing.

Write your full working record in the question's scratchpad, `docs/research/scratch/<area>/<question>/`, ending with the answer and each candidate, settled, excluded, and evidence entry you propose. Write nothing else.

Halt with a discovery report (`docs/agents/process/turn/discovery-halt.md`) when the question needs a decision only the owner can make.

End with the report of the role in `docs/agents/process/roles/document/research/research-question.md`, and sign.
