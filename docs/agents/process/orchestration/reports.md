# Reports are the output

Part of [Orchestration](../orchestration.md).

A run's final response is its report, in the form its role declaration states. A report carries only what the run's routes and the orchestrator's checks use: that the run is done, or its discovery report; each handoff item it routes; each addition for [fix](../roles/planning/fix.md) or [planning-correction](../roles/planning/planning-correction.md); each error in another folder, with that folder; each item for the owner queue; and the signature.

A report repeats nothing its product already holds and nothing the orchestrator takes from its own diff and checks: no read manifest, mode declaration, plan bullets, enumeration of what it read, wrote, or checked, check evidence, or test status. A [run-checks](../roles/orchestrators/run-checks.md) report is the exception: the check output it carries is the orchestrator's checks.

A discovery report ends the run; the [orchestrator](../roles/orchestrators/orchestrate.md) routes it as its role declaration's routes name, to the [owner queue ledger](owner-queue.md) where they name no other route and continues work that does not depend on it. Run-to-run handoffs (such as a `validate` report's items to `fix`) pass through the orchestrator in memory, recorded only in its [handoff](handoff.md) when a draft is written; an item routed to the owner queue is written to the ledger.
