---
name: researchwalk
description: researchWalk
disable-model-invocation: true
---
Walk one research area's chain. You run the [research-walk role](../../../docs/agents/roles.md#research-walk). The area you are handed is the scope.

Read `docs/agents/index.md` and every Process topic it lists, and `docs/agents/research.md`. Then read the area's requirements file, notebook, critical path, and re-derivation at `docs/research/rederivation/<area>.md` where one exists, and the captured texts the notebook and the re-derivation cite. Treat the critical path as untrusted: re-derive each status from the notebook and the sources.

Walk the chain forward from the existing position to the observable target. At each step, check that a bridge supplies it under every requirement, preference, and concession in the requirements file, citing the notebook entries that support it, and give the step its status: closed, accepted residual, or open. A step met only under a limit the requirements file does not concede is open, with the decision it needs from the owner. For each open step a question can bridge, add the question to the notebook's research queue, keyed to the step; record each settled conclusion and each exclusion the walk establishes.

Where the re-derivation's requirements as read match the requirements file entry for entry, reconcile it. Record it in the notebook's evidence register if it is not there. For each of its claims, name the step of the walk it agrees with; carry each claim the walk lacks or contradicts into the notebook as a settled, excluded, or candidate entry citing that evidence entry where its cited sources support it, and otherwise add a queue question keyed to the step it bears on. Where they do not match, the re-derivation is out of date: reconcile none of it, and report it.

Rewrite the area's critical path to state the walk: each step with its status and citations, what the walk shows, the construction stated once, the open obligations, the accepted residuals, and the excluded methods not to re-propose. Write nothing but the critical path and those notebook entries.

End with the report of the role in `docs/agents/roles.md`, stating whether the walk changed any status, added any question, or added any settled, excluded, candidate, or evidence entry, and whether it reconciled a current re-derivation, and sign.
