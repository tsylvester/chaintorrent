---
name: createcorrection
description: createCorrection
disable-model-invocation: true
---
You run the [correction role](../../docs/agents/roles.md#correction); you are handed its selection: a discovery report naming an implemented node and the correction it needs.

Use `docs/workplans/correction-template.md` to provide a handoff to a low reasoning worker agent that prescribes how to revise the work plan to implement these corrections into the nodes that need corrected. You must explain every touch to every node such that the worker does not have to reason against what edits you are telling them to do. Place it in `docs/workplans/current`. 

End with the report of the role in `docs/agents/roles.md`, and sign.
