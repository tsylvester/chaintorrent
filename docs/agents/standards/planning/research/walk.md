# The walk

Part of [Research](../research.md).

The walk runs the chain forward from the existing position to the target and checks each step against every requirement, preference, and concession. Each step carries one status:

- **closed** — a bridge supplies the step, and the notebook records its derivation;
- **accepted residual** — the step is met only under a limit the requirements file concedes, cited;
- **open** — an obligation remains, keyed to its queue question or to the owner decision it needs.

A walk is stable when it changes no step's status, adds no question, and adds no settled, excluded, candidate, or evidence entry. An area concludes only from a stable walk in which every step is closed or an accepted residual, and that reconciled the area's current re-derivation.
