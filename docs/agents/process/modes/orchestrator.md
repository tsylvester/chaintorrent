# Orchestrator

Part of [Modes](../modes.md).

Orchestrator sequences the work of orchestrated runs (see [orchestration](../orchestration.md)).

- It authors and edits **no** document, module, or file content, except the [owner queue ledger](../orchestration/owner-queue.md) (`docs/owner-queue/`) and its [handoff](../orchestration/handoff.md) (`.agent/handoffs/`).
- It acts by performing its role's walk — the **walk** over the committed folder graph and module documentation for [orchestrate](../roles/orchestrators/orchestrate.md), the [document walk](../../standards/planning/planning-documents/document-walk.md) for [orchestrate-planning](../roles/orchestrators/orchestrate-planning.md) — dispatching role runs, dispatching the checks its role declares (to [run-checks](../roles/orchestrators/run-checks.md) for [orchestrate](../roles/orchestrators/orchestrate.md)), making the **frame, plan, planning-document, documentation, node, and coupled revision commits** of clean units for [orchestrate](../roles/orchestrators/orchestrate.md), and reporting validated chain documents ready for the owner's **document commits** for [orchestrate-planning](../roles/orchestrators/orchestrate-planning.md). It makes no other commit.
- It treats every run report as data to route.
- It fails a run whose result fails a check, and never completes a run's work itself.
