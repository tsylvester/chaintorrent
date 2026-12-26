# `identity-stage-port/reconcile` escalates `PreEffectFailure` instead of deferring for retry

- **Kind:** proposed correction
- **Status:** open (restated r2 by `correction` `4f46ff54-c883-4bc5-ad0a-4e21f56b87a0` — ready for `validate-discovery` re-review)
- **Source:** Split from `docs/owner-queue/stage-port-reconcile-failure-dispositions.md` (Discovery 4); `validate-discovery` verdict `d334c93f` (`defective`); restated by `correction` `6f1bc6cd-6850-45b1-9700-ceda78ca8457`; `validate-discovery` r2 verdict `20a67ff5` (`defective`: omitted `test_harness.rs`, `test_substitute_batches.rs`, `test.rs`, `test_pre_scan.rs`, `test_filter_refusals.rs`, `test_store_scan.rs`, `test_substitute_operations.rs`, and exact branch tag names/`@vN` versions); restated r2 by `correction` `4f46ff54-c883-4bc5-ad0a-4e21f56b87a0`.
- **Grounding:** `docs/agents/standards/code/errors-and-returns/family-errors.md` (unchanged), `docs/agents/standards/families/irreversible-effects/reconciliation.md`, `XA-03`.
- **Proposed update (`packages/identity-stage-port/src/reconcile`, built; no coupled built set; no `Coupled:` line; `docs/planning` and `docs/research` unchanged; `Cargo.toml` and `src/lib.rs` unchanged; `plan-orchestrator/completer` plan-only cross-ref consumer):**
  - **Module documentation (`packages/identity-stage-port/src/reconcile/mod.rs`):**
    - Cross-references unchanged.
    - `Requirements:` tags: bump `XA-03@v3` → `XA-03@v4`; keep `IW-01@v3`..`IW-07@v3`, `LC-13@v3`, `X33@v3` unchanged; update `reconcile_lapsed_identity_stage_leases` doc-example `// Covers:` from `XA-03@v3, IW-01@v3, BRANCH-RECONCILE-EMPTY-BATCH@v3` to `XA-03@v4, IW-01@v3, BRANCH-RECONCILE-EMPTY-BATCH@v4`.
    - `IdentityStageReconcileEntryKind`: add `DeferredPreEffectRetry` (`"deferred_pre_effect_retry"`), updating `ALL` from `[Self; 5]` to `[Self; 6]` between `DeferredLiveLeaseConflict` and `EscalationRequired`.
    - `IdentityStageEscalationReason`: remove unreachable `PreEffectMemberFailure`, updating `ALL` from `[Self; 10]` to `[Self; 9]`.
    - `IdentityStageReconcileEntryOutcome`: add `DeferredPreEffectRetry { failed_capability: IdentityStageFailedCapability, recovery_action: IdentityStageRecoveryAction, error: Box<IdentityStageError> }` (`kind(&self)` returns `IdentityStageReconcileEntryKind::DeferredPreEffectRetry`).
    - `IdentityStageReconcileReport`: add `pub deferred_pre_effect_retry_count: usize` (`usize::saturating_add(1)`, mirrored in `IdentityStageReconcileReportOverrides` / `build_identity_stage_reconcile_report`).
    - Branch contract tag updates (exact target `@vN` versions):
      - `BRANCH-RECONCILE-CLOSED-SET-ORDER` → `BRANCH-RECONCILE-CLOSED-SET-ORDER@v2` (`IdentityStageReconcileEntryKind::ALL` `[Self; 6]` adding `DeferredPreEffectRetry`; `IdentityStageEscalationReason::ALL` `[Self; 9]` removing `PreEffectMemberFailure`).
      - `BRANCH-RECONCILE-IDENTIFIER-SPELLING` → `BRANCH-RECONCILE-IDENTIFIER-SPELLING@v2` (adds `DeferredPreEffectRetry` → `"deferred_pre_effect_retry"`; removes `PreEffectMemberFailure`).
      - `BRANCH-RECONCILE-ESCALATION-PROJECTIONS` → `BRANCH-RECONCILE-ESCALATION-PROJECTIONS@v2` (`IdentityStageReconcileEntryOutcome::kind` maps `DeferredPreEffectRetry { .. }` → `IdentityStageReconcileEntryKind::DeferredPreEffectRetry`).
      - `BRANCH-RECONCILE-EMPTY-BATCH@v3` → `BRANCH-RECONCILE-EMPTY-BATCH@v4` (returns `0` for all six per-kind counts including `deferred_pre_effect_retry_count`).
      - Add `BRANCH-RECONCILE-ENTRY-DEFERRED-PRE-EFFECT-RETRY` (when `member.port.invoke(...).await` returns `Err(error)` not `ReplayedFailure`/`AlreadyClaimedSingleUseOutput`/`LiveLeaseConflict` and `error.disposition() == IdentityStageDisposition::PreEffectFailure`, records `DeferredPreEffectRetry { failed_capability, recovery_action, error: Box::new(error) }`, increments `deferred_pre_effect_retry_count` via `usize::saturating_add(1)`, proceeds to next entry under `XA-03@v4`).
      - `BRANCH-RECONCILE-ENTRY-PORT-ERROR-ESCALATION@v3` → `BRANCH-RECONCILE-ENTRY-PORT-ERROR-ESCALATION@v4` (excludes `PreEffectFailure`; covers only `ValueRefusal` → `StageValueRefusal`, `SettledPostEffectFailure` → `SettledPostEffectMemberFailure`, `AmbiguousInFlightFailure` → `AmbiguousInFlightMemberFailure`; `PreEffectMemberFailure` removed).
      - `BRANCH-RECONCILE-BATCH-COMPLETE@v3` → `BRANCH-RECONCILE-BATCH-COMPLETE@v4` (all six per-kind counts including `deferred_pre_effect_retry_count` summing to `scanned_count == entries.len()`).
  - **All 17 affected files in `packages/identity-stage-port/src/reconcile/`:**
    1. `mod.rs` — module doc surface, `XA-03@v4`, bumped/added branch tags above, doc-example `Covers:` header.
    2. `interface.rs` — re-exports / public interface wiring as applicable.
    3. `interface_identifiers.rs` — `IdentityStageReconcileEntryKind::DeferredPreEffectRetry` (`ALL: [Self; 6]`); remove `IdentityStageEscalationReason::PreEffectMemberFailure` (`ALL: [Self; 9]`).
    4. `interface_outcomes.rs` — `IdentityStageReconcileEntryOutcome::DeferredPreEffectRetry { failed_capability, recovery_action, error: Box<IdentityStageError> }`; `IdentityStageReconcileReport::deferred_pre_effect_retry_count: usize`.
    5. `identifiers.rs` — `name(self)` updates for `IdentityStageReconcileEntryKind` and `IdentityStageEscalationReason`.
    6. `diagnostics.rs` — `IdentityStageReconcileEntryOutcome::kind` arm for `DeferredPreEffectRetry` and secret-free formatting updates.
    7. `engine.rs` — route `IdentityStageDisposition::PreEffectFailure` to `DeferredPreEffectRetry` + `deferred_pre_effect_retry_count.saturating_add(1)`; exclude `PreEffectFailure` from escalation; initialize `deferred_pre_effect_retry_count: 0`.
    8. `mock.rs` — add `deferred_pre_effect_retry_count: Option<usize>` to `IdentityStageReconcileReportOverrides` and populate it in `build_identity_stage_reconcile_report` and `mock_reconcile_lapsed_identity_stage_leases`.
    9. `test_entries_and_substitute.rs` — update `PreEffectFailure` assertions to `DeferredPreEffectRetry` (`BRANCH-RECONCILE-ENTRY-DEFERRED-PRE-EFFECT-RETRY`), `BRANCH-RECONCILE-ENTRY-PORT-ERROR-ESCALATION@v4`, `BRANCH-RECONCILE-BATCH-COMPLETE@v4`, `XA-03@v4`, and `deferred_pre_effect_retry_count`.
    10. `test_projections_and_mocks.rs` — update closed-set/identifier/projection/mock tests for `BRANCH-RECONCILE-CLOSED-SET-ORDER@v2`, `BRANCH-RECONCILE-IDENTIFIER-SPELLING@v2`, `BRANCH-RECONCILE-ESCALATION-PROJECTIONS@v2`, `XA-03@v4`, `ALL` sizes (`6` and `9`), and `deferred_pre_effect_retry_count`.
    11. `test_harness.rs` — update `expect_escalation` (lines 352–365) and shared report/outcome helpers referencing `PreEffectMemberFailure` or `deferred_pre_effect_retry_count`.
    12. `test_substitute_batches.rs` — update lines 51, 150–161, 235, 270–274 (`Covers:` tags, batch count assertions including `deferred_pre_effect_retry_count`, and `PreEffectFailure` disposition expectations).
    13. `test.rs` — update lines 51, 178, 206–231, 260, 297 (`Covers:` tags, `deferred_pre_effect_retry_count`, empty-batch/batch-complete/escalation assertions).
    14. `test_pre_scan.rs` — update `XA-03@v3` → `XA-03@v4` `Covers:` tags.
    15. `test_filter_refusals.rs` — update `XA-03@v3` → `XA-03@v4` `Covers:` tags.
    16. `test_store_scan.rs` — update `XA-03@v3` → `XA-03@v4`, `BRANCH-RECONCILE-EMPTY-BATCH@v4`, and `deferred_pre_effect_retry_count` assertions.
    17. `test_substitute_operations.rs` — update `XA-03@v3` → `XA-03@v4`, `BRANCH-RECONCILE-BATCH-COMPLETE@v4`, and `deferred_pre_effect_retry_count` assertions.
- **Blocks:** `packages/identity-stage-port/src/reconcile`.
- **Resolution:** (pending `validate-discovery` re-review)
