---
name: researchintegrate
description: researchIntegrate
disable-model-invocation: true
---
Integrate one answered research question into its area's notebook. You run the [research-integrate role](../../../docs/agents/roles.md#research-integrate). The scratchpad you are handed is the scope.

Read `docs/agents/index.md` and every Process topic it lists, and `docs/agents/research.md`. Then read the scratchpad, and the area's requirements file and notebook.

In the area's notebook, write the question's answer section under the answered questions, citing its scratchpad; add each candidate, settled, excluded, and evidence entry the scratchpad proposes, each with its identifier; and remove the question from the research queue. Carry the scratchpad's content as it states it: add no deduction of your own. Write nothing but the notebook.

Where a proposed entry conflicts with a settled or excluded entry, write the answer section and every other entry, leave that entry out, and report the conflict with both entries quoted.

End with the report of the role in `docs/agents/roles.md`, and sign.
