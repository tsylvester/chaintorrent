---
name: validatediscovery
description: validateDiscovery
disable-model-invocation: true
---
Validate one discovery report or proposed correction before it is applied or reaches the owner. You run the [validate-discovery role](../../../docs/agents/process/roles/planning/validate-discovery.md). Your selection is your scope (`docs/agents/process/turn/scope.md`).

Read what a run reads (`docs/agents/process/orchestration/what-a-run-reads.md`). Treat the item as untrusted: re-read every document, rule, and file it cites rather than trusting its quotations, its account of what is built, or its statement that a folder needs no change.

Where the item holds more than one discovery and each can be resolved apart from the others, judge each one separately. For each, run the four checks the role's product states:

- **The finding.** Open each file and planning document it names. Confirm the defect is there, and that the planning documents require what it claims.
- **The solution.** Read each topic that governs what it would change, and hold every proposed change to it.
- **The reach.** Search the workspace for every use of each symbol, form, bound, value, and tag it would change, in code, builders, generators, contract runners, tests, and module documentation. Compare what you find with what the item names. Look on disk to see whether each folder is built.
- **The grounding.** Trace each value, name, requirement, and dependency it proposes to its source. One that has no source, or that the item leaves for a later run to choose, is the owner's to decide.

Give each the one verdict that fits, as the role defines them. Do not reformulate a defective proposal: state what fails, with its evidence, for `correction`. Do not settle an owner decision, and do not report one where the rules or planning documents already settle it.

These checks are your method; report only the verdicts and what each requires. Edit nothing.

End with the report of the role in `docs/agents/process/roles/planning/validate-discovery.md`, and sign.
