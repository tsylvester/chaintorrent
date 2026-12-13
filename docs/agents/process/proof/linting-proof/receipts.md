# Work receipts

Part of [Linting & Proof](../linting-proof.md).

Every run of a command that takes a receipt carries the [receipt suffix](../../terminal-policy/receipts.md), so its whole output persists in its receipt file at the root of the checkout it runs in: the repository root, or, in an orchestrated run, its worktree. Each run overwrites the receipt. A dispatched run's final checks leave its receipts in its worktree; the orchestrator's checks for the unit overwrite them there, and those receipts are committed with the unit they prove (see [workplan-structure](../../../standards/structure/workplan-structure/commits.md)).
