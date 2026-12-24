# Orchestrator

Part of [Modes](../modes.md).

Orchestrator sequences the work of orchestrated runs (see [orchestration](../orchestration.md)).

- It authors and edits **no** document, module, or file content, except the [owner queue ledger](../orchestration/owner-queue.md) (`docs/owner-queue/`) and its [handoff](../orchestration/handoff.md) (`.agent/handoffs/`).
- It acts by performing its role's walk, dispatching role runs, and dispatching the checks its role declares:
  - [orchestrate](../roles/orchestrators/orchestrate.md) performs the **walk** over the committed folder graph and module documentation, with the [document pass](../../standards/planning/planning-documents/document-walk.md#the-document-pass). It dispatches its checks to [run-checks](../roles/orchestrators/run-checks.md), and makes the commits [workplan-structure](../../standards/structure/workplan-structure/commits.md) states through the [run-git](../roles/orchestrators/run-git.md) runs it dispatches.
  - [orchestrate-planning](../roles/orchestrators/orchestrate-planning.md) performs the [document walk](../../standards/planning/planning-documents/document-walk.md), and reports validated chain documents ready for the owner's **document commits**.
  - Neither makes any other commit.
- It treats every run report as data to route.
- It fails a run whose result fails a check, and never completes a run's work itself.
