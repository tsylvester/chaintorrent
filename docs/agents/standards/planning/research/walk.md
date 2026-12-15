# The walk

Part of [Research](../research.md).

The walk runs the chain forward from the existing position to the target and checks each step against every requirement, preference, and concession. Each step carries one status:

- **closed** — a bridge supplies the step, and the notebook records its derivation;
- **accepted residual** — the step is met only under a limit the requirements file concedes, cited;
- **open** — an obligation remains, keyed to its queue question or to the owner decision it needs.

A walk is stable when it changes no step's status, adds no question, and adds no settled, excluded, candidate, or evidence entry, apart from the evidence entry recording the current re-derivation it reconciles. Where the area has deferred requirements, each walk also checks each one's seam once, as [research-conclude](../../../process/roles/document/research/research-conclude.md) checks it before writing it: no settled entry, excluded entry, or open line of inquiry may rule it out. The check never investigates the seam itself; a seam the notebook rules out reopens the one step it bears on.

An area concludes only from a stable walk in which every step is closed or an accepted residual, and that reconciled the area's current re-derivation.
