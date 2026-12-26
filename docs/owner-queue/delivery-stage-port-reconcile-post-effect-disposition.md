# `delivery-stage-port/reconcile` conflates `SettledPostEffectFailure` with `AmbiguousRerunOutcome`

- **Kind:** proposed correction
- **Status:** `released` (released by `validate-discovery` `c0c424df-96bf-401f-967a-b020354a5368`)
- **Source:** Split from `docs/owner-queue/stage-port-reconcile-failure-dispositions.md` (Discovery 3); `validate-discovery` verdict `d334c93f` (`defective`); restated by `correction` `c1f7d16d-bd21-4048-b46d-c548f26481b6`.
- **Grounding:** `docs/agents/standards/code/errors-and-returns/family-errors.md` (unchanged), `docs/agents/standards/families/irreversible-effects/reconciliation.md`, `XA-03`.
- **Proposed update (`packages/delivery-stage-port/src/reconcile`, built; no coupled built set; `plan-orchestrator/completer` plan-only cross-ref consumer):**
  - Add 4th variant `DeliveryStageEscalationReason::SettledPostEffectRerunFailure` (`"settled_post_effect_rerun_failure"`, wire code `4_u8`, `ALL` `[Self; 3]` → `[Self; 4]`, `try_from_name`/`try_from_wire_code` admitting `4_u8`, refusing `0_u8`/`5_u8..=u8::MAX`).
  - `mod.rs`: bump `XA-03@v4`, closed-set/identifier tags `@v2`, replace `BRANCH-RECONCILE-RERUN-AMBIGUOUS-OR-POST-EFFECT-ESCALATED@v3` with `BRANCH-RECONCILE-RERUN-AMBIGUOUS-ESCALATED@v4` and `BRANCH-RECONCILE-RERUN-SETTLED-POST-EFFECT-ESCALATED@v4`.
  - Files: `mod.rs`, `interface_identifiers.rs`, `identifiers.rs`, `dispatch_rerun.rs` (lines 217–227), `test_rerun*.rs`, `test_errors_and_mock.rs` (and `test.rs` if covering closed-set identifiers).
- **Blocks:** `packages/delivery-stage-port/src/reconcile`.
- **Resolution:** (pending `validate-discovery` re-review)
