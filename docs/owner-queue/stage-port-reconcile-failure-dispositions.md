# Stage-port `reconcile` failure disposition mismatches

- **Kind:** discovery report
- **Status:** open
- **Source:** Preserved finding from `.agent/handoffs/archive/orchestrate@132e3d33.md`, verified on `HEAD` `96da3d2a`:
  > Wrong failure dispositions in stage-port `reconcile` folders. Leave the 4 shared failure dispositions and shared refusal list in `family-errors.md` unchanged.
  1. `packages/publish-stage-port/src/reconcile/validation.rs`:
     - Lines 271-283: `IdempotencyStoreRefusalDetail::ReplayedFailure` maps all `ObservedSettlement` outcomes unconditionally to `PublishStageSettledOrValueDisposition::SettledPostEffect`, even for `ObservedSettlementFactKind::NoEffectObserved`.
     - Lines 331-339: maps `IdempotencyStoreDisposition::PreEffectFailure` together with `AmbiguousInFlightFailure` onto `PublishStagePostEffectDisposition::AmbiguousInFlight`.
     - Lines 349-364 (`map_settle_store_error`): maps every non-settled store error (including `ValueRefusal` and `PreEffectFailure`) onto `PublishStagePostEffectDisposition::AmbiguousInFlight`.
  2. `packages/install-stage-port/src/reconcile/settlement.rs:415-424`: maps `InstallStageDisposition::AmbiguousInFlightFailure` together with `PreEffectFailure` onto `InstallStageReconcileEntryOutcome::RetryableFailure` instead of escalation/reconciliation.
  3. `packages/delivery-stage-port/src/reconcile/dispatch_rerun.rs:217-227`: maps `DeliveryStageDisposition::SettledPostEffectFailure` together with `AmbiguousInFlightFailure` onto `DeliveryStageEscalationReason::AmbiguousRerunOutcome`.
  4. `packages/identity-stage-port/src/reconcile/engine.rs:251-265`: maps `IdentityStageDisposition::PreEffectFailure` directly to `IdentityStageReconcileEntryOutcome::EscalationRequired` (`PreEffectMemberFailure`) rather than deferring for retry.
  5. `packages/resolution-stage-port/src/reconcile/settlement.rs:139-142`: maps `ResolutionStageRefusalDetail::AlreadyClaimedSingleUseOutput` under `ValueRefusal` to `StageErrorAction::DeferForRetry` rather than terminal refusal/escalation.
- **Blocks:** `packages/{publish,install,delivery,identity,resolution}-stage-port/src/reconcile` (does not block unrelated Wave 1 concrete or `plan-orchestrator` units).
- **Resolution:** (pending `validate-discovery`)
