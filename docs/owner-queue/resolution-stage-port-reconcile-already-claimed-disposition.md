# `resolution-stage-port/reconcile` defers terminal `AlreadyClaimedSingleUseOutput` for retry

- **Kind:** proposed correction
- **Status:** `released` (released by `validate-discovery` `e106ca24-a70b-4c8d-84db-df0093e274d4`)
- **Source:** Split from `docs/owner-queue/stage-port-reconcile-failure-dispositions.md` (Discovery 5); `validate-discovery` verdict `d334c93f` (`defective`); restated by `correction` `f506cf0e-f0fe-42b5-8b30-20facbc20303`.
- **Grounding:** `docs/agents/standards/code/errors-and-returns/family-errors.md` (unchanged), `docs/agents/standards/families/irreversible-effects/reconciliation.md`, `XA-03`.
- **Proposed update (`packages/resolution-stage-port/src/reconcile`, built; no coupled built set; `plan-orchestrator/completer` plan-only cross-ref consumer):**
  - `mod.rs`: bump `BRANCH-RECONCILE-RECORD-PORT-DEFERRED-FOR-RETRY@v3` → `@v4` (remove `AlreadyClaimedSingleUseOutput`, leaving `PreEffectFailure | ValueRefusal(LiveLeaseConflict)`) and `BRANCH-RECONCILE-RECORD-PORT-UNRESOLVABLE-FOR-ESCALATION@v3` → `@v4` (add `ValueRefusal(AlreadyClaimedSingleUseOutput)`).
  - `settlement.rs:135-162` (`classify_stage_error`): route `ValueRefusal(Some(AlreadyClaimedSingleUseOutput))` to `StageErrorAction::EscalateUnresolvable` (no `engine.rs` or `interface.rs` change).
  - Tests: `test_batch_and_escalation.rs` (lines 273–418, `@v4` tags + assertions).
- **Blocks:** `packages/resolution-stage-port/src/reconcile`.
- **Resolution:** (pending `validate-discovery` re-review)
