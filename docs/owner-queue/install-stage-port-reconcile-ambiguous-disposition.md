# `install-stage-port/reconcile` conflates `AmbiguousInFlightFailure` with `RetryableFailure`

- **Kind:** proposed correction
- **Status:** `released` (released by `validate-discovery` `50baf349-f74e-4cac-aba6-ee1c0a9a7abc`)
- **Source:** Split from `docs/owner-queue/stage-port-reconcile-failure-dispositions.md` (Discovery 2); `validate-discovery` verdict `d334c93f` (`defective`); restated by `correction` `5f22637e-f171-4058-ae0f-3f866a54ae6a`.
- **Grounding:** `docs/agents/standards/code/errors-and-returns/family-errors.md` (unchanged), `docs/agents/standards/families/irreversible-effects/reconciliation.md`, `XA-03` (`SI-15`, `IC-07`).
- **Proposed update (`packages/install-stage-port/src/reconcile`, built; no coupled built set; `plan-orchestrator/completer` plan-only cross-ref consumer):**
  - Add `InstallStageEscalationKind::StageAmbiguousInFlightFailure` (`"stage_ambiguous_in_flight_failure"`, no wire code, `ALL` `[Self; 9]` → `[Self; 10]` at index 8) and `InstallStageEscalationReason::StageAmbiguousInFlightFailure { source: Box<InstallStageError> }` (`install_stage_error()` returns `Some(source)`).
  - `mod.rs`: bump `XA-03@v4`, `SI-15@v4`, `IC-07@v4`, `BRANCH-RECONCILE-IDENTIFIER-NAMES@v3`, `BRANCH-ESCALATION-REASON-ERROR-ACCESSORS@v2`, `BRANCH-RECONCILE-STAGE-ERR-RETRYABLE@v4` (`PreEffectFailure` only), add `BRANCH-RECONCILE-STAGE-ERR-AMBIGUOUS-IN-FLIGHT`.
  - Files: `mod.rs`, `interface.rs`, `classifiers_and_fmt.rs`, `diagnostics_fmt.rs`, `settlement.rs` (lines 415–424), `test_stage_errors.rs`, `test.rs`, `test_diagnostics_and_mock.rs`.
- **Blocks:** `packages/install-stage-port/src/reconcile`.
- **Resolution:** (pending `validate-discovery` re-review)
