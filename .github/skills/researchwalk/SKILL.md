---
name: researchwalk
description: researchWalk
disable-model-invocation: true
---
Walk one research area's chain. You run the [research-walk role](../../../docs/agents/process/roles/document/research/research-walk.md). The area you are handed, with any finding routed against its conclusion, is the scope.

Read what a run reads (`docs/agents/process/orchestration/what-a-run-reads.md`). Treat the critical path as untrusted: re-derive each status from the notebook and the sources.

Walk the chain forward from the existing position to the observable target. At each step, check that a bridge supplies it under every requirement, preference, and concession in the requirements file, citing the notebook entries that support it, and give the step its status: closed, accepted residual, or open. A step met only under a limit the requirements file does not concede is open, with the decision it needs from the owner. For each open step a question can bridge, add the question to the notebook's research queue, keyed to the step; record each settled conclusion and each exclusion the walk establishes. Decide each candidate entry that conflicts with a settled or excluded entry: settle or exclude it, or reopen the entry it conflicts with under `docs/agents/standards/planning/research/candidates-and-exclusions.md`. Take a finding you are handed against the conclusion as evidence the walk must answer at the step it bears on.

Check each deferred requirement's seam once, and only once: confirm that no settled entry, excluded entry, or open line of inquiry in the notebook rules out the seam that protects it. Do not investigate the seam itself or recurse into what it depends on. A seam the notebook rules out reopens the one step it bears on, as an open step with a queue question.

Where the re-derivation's requirements as read match the requirements file entry for entry, reconcile it. Record it in the notebook's evidence register if it is not there; that entry alone does not make the walk unstable (`docs/agents/standards/planning/research/walk.md`). For each of its claims, name the step of the walk it agrees with; carry each claim the walk lacks or contradicts into the notebook as a settled, excluded, or candidate entry citing that evidence entry where its cited sources support it, and otherwise add a queue question keyed to the step it bears on. Where they do not match, the re-derivation is out of date: reconcile none of it, and report it.

Rewrite the area's critical path to state the walk: each step with its status and citations, what the walk shows, the construction stated once, the open obligations, the accepted residuals, and the excluded methods not to re-propose. Write nothing but the critical path and those notebook entries.

End with the report of the role in `docs/agents/process/roles/document/research/research-walk.md`, and sign.
