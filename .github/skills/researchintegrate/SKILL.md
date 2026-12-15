---
name: researchintegrate
description: researchIntegrate
disable-model-invocation: true
---
Integrate one answered research question into its area's notebook and critical path. You run the [research-integrate role](../../../docs/agents/process/roles/document/research/research-integrate.md). The scratchpad you are handed is the scope.

Read what a run reads (`docs/agents/process/orchestration/what-a-run-reads.md`).

In the area's notebook, write the question's answer section under the answered questions, citing its scratchpad; add each candidate, settled, excluded, and evidence entry the scratchpad proposes, each with its identifier; and remove the question from the research queue. Carry the scratchpad's content as it states it: add no deduction of your own.

Where a proposed entry conflicts with a settled or excluded entry, write it as a candidate entry instead, citing the scratchpad and the entry it conflicts with, so the walk decides between them; report the conflict with both entries quoted.

In the area's critical path, update the step the question is keyed to: its status (closed where the answer supplies the bridge with a settled entry; open, keyed to the remaining obligation, otherwise) and its citations. Change no other step. Write nothing but the notebook and the critical path.

End with the report of the role in `docs/agents/process/roles/document/research/research-integrate.md`, and sign.
