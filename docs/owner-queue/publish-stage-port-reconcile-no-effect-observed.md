# `publish-stage-port/reconcile` `NoEffectObserved` mapped to `SettledPostEffect`

- **Kind:** proposed correction
- **Status:** `released` (released by `validate-discovery` `c3eb107b-a960-4276-8a89-819d1f6c6807`)
- **Source:** Split from `docs/owner-queue/stage-port-reconcile-failure-dispositions.md` (Discovery 1); `validate-discovery` verdict `d334c93f` (`defective`); restated by `correction` `b424cac3-0bfb-4622-b789-0d5b479c2b7d`.
- **Grounding:** `docs/agents/standards/code/errors-and-returns/family-errors.md` (`family-errors.md` unchanged), `packages/boundary-wrappers/src/idempotency_primitives/interface.rs` (`ObservedSettlementFactKind::NoEffectObserved`), `packages/publish-stage-port/src/error/interface.rs`.
- **False claims dropped (unchanged):** `validation.rs:331-339` (`PreEffectFailure` during `ResumeStageByKey` → `AmbiguousInFlight`) and `validation.rs:349-364` (`map_settle_store_error` → `AmbiguousInFlight`) are compliant.
- **Proposed update (`packages/publish-stage-port/src/reconcile`, built; no coupled built set; `plan-orchestrator/completer` plan-only cross-ref consumer):**
  - `mod.rs`: version `BRANCH-RECONCILE-STORE-REPLAYED-FAILURE@v3` → `@v4` (exhaustively match `fact_kind()`: `NoEffectObserved` → `PublishStageSettledOrValueDisposition::ValueRefusal` + `PublishStageRecoveryAction::AlignPlanDeclarationAndRetry`; `CounterpartyStateOccupied | DeadlineElapsedUnfulfilled | RevertedOnServiceState` → `SettledPostEffect` + `InspectMemberDiagnosticsAndEscalate`).
  - `validation.rs:271-283` (`map_resume_store_error`): implement exhaustive `fact_kind()` branch.
  - Tests: `test_store_resume.rs` and `test_store_resume_failures.rs`.
- **Blocks:** `packages/publish-stage-port/src/reconcile`.
- **Resolution:** (pending `validate-discovery` re-review)
