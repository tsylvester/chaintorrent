# `identity-stage-port/reconcile` escalates `PreEffectFailure` instead of deferring for retry

- **Kind:** proposed correction
- **Status:** open (restated proposal — ready for `validate-discovery` re-review)
- **Source:** Split from `docs/owner-queue/stage-port-reconcile-failure-dispositions.md` (Discovery 4); `validate-discovery` verdict `d334c93f` (`defective`); restated by `correction` `6f1bc6cd-6850-45b1-9700-ceda78ca8457`.
- **Grounding:** `docs/agents/standards/code/errors-and-returns/family-errors.md` (unchanged), `docs/agents/standards/families/irreversible-effects/reconciliation.md`, `XA-03`.
- **Proposed update (`packages/identity-stage-port/src/reconcile`, built; no coupled built set; `plan-orchestrator/completer` plan-only cross-ref consumer):**
  - Add `IdentityStageReconcileEntryKind::DeferredPreEffectRetry` (`"deferred_pre_effect_retry"`, `ALL` `[Self; 5]` → `[Self; 6]` between `DeferredLiveLeaseConflict` and `EscalationRequired`), `IdentityStageReconcileEntryOutcome::DeferredPreEffectRetry { failed_capability, recovery_action, error: Box<IdentityStageError> }`, and `IdentityStageReconcileReport::deferred_pre_effect_retry_count: usize` (`saturating_add(1)` + `Overrides`).
  - Remove unreachable `IdentityStageEscalationReason::PreEffectMemberFailure` (`ALL` `[Self; 10]` → `[Self; 9]`).
  - `mod.rs`: bump `XA-03@v4`, closed-set/identifier/projection/empty-batch/batch-complete tags, `BRANCH-RECONCILE-ENTRY-PORT-ERROR-ESCALATION@v4` (excluding `PreEffectFailure`), add `BRANCH-RECONCILE-ENTRY-DEFERRED-PRE-EFFECT-RETRY`.
  - Files: `mod.rs`, `interface.rs`, `interface_identifiers.rs`, `interface_outcomes.rs`, `identifiers.rs`, `diagnostics.rs`, `engine.rs`, `mock.rs`, `test_entries_and_substitute.rs`, `test_projections_and_mocks.rs`.
- **Blocks:** `packages/identity-stage-port/src/reconcile`.
- **Resolution:** (pending `validate-discovery` re-review)
