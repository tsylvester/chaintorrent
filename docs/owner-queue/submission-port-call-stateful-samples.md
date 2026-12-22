# Owner Queue Item: `submission-port-call-stateful-samples`

- **Kind:** proposed correction
- **Source:**
  - `implement` (`a0d3014e-a35f-4e2e-a186-441d9cc92ef8` on `packages/submission-port/src/port_substitute` in `.agent/worktrees/impl-submission-port-substitute`, routed through `correction` `5393c46a-3200-4b4c-ba0c-ab4a4b9bedc7`):
    > `packages/submission-port/src/call/contract_samples.rs` materializes identical `(acting_identity, intent_nonce)` across repeated enumerated calls in `run_submission_producer_contract` and `run_submission_consumer_contract` (colliding with `X33` explicit-`IntentNonce` replay rejection on any stateful `ISubmissionPort` substitute) and allows historical/expired validity and periodic-reset timestamps or sponsorship/quota ceilings below `plan_params.max_sponsor_units()`.
- **Blocks:**
  - `packages/submission-port/src/call` (`applyCorrection` -> `validate` -> `revise`)
  - `packages/submission-port/src/port_substitute` (held worktree `.agent/worktrees/impl-submission-port-substitute`, resuming `implement` once `submission-port/call` `@v2` lands)
- **Status:** `released`
- **Resolution:** Released by owner for `applyCorrection` on `packages/submission-port/src/call`.

## Proposed Planning Update (`packages/submission-port/src/call`)

### 1. Planning documents (`docs/planning`) and research-area files (`docs/research`)

- **`docs/planning`:** No edits required. The `submission-port/call` source-unit row in `docs/planning/dependency-map/settlement-and-claim-ports.md`, the folder specification in `docs/planning/technical-requirements/host-cas-custody-settlement-and-application-stage-family-ports.md`, and the milestone entry in `docs/planning/milestones/host-cas-custody-settlement-and-application-stage-family-ports.md` already specify the exact dependency set, requirement set (`LC-13`, `LC07`, `RO-01`, `RO-02`, `XA-11`, `X33`), and `test-support` producer/consumer contract-runner ownership.
- **`docs/research`:** No edits required. Protocol requirements for explicit monotonic `IntentNonce` replay rejection (`X33`, `LC-13`) and unexpired, budget-bounded sponsorship and quota enforcement (`RO-01`, `LC07`) are already settled; the defect lies solely in valid-sample materialization inside `packages/submission-port/src/call`.

### 2. Package build-manifest (`Cargo.toml`) and package-root (`src/lib.rs`) changes

- **`packages/submission-port/Cargo.toml`:** No dependency or feature additions required.
- **`packages/submission-port/src/lib.rs`:** No package-root declaration changes required.

### 3. Per-folder module-documentation updates

#### Built folder: `packages/submission-port/src/call` (`packages/submission-port/src/call/mod.rs`)

- **Cross-references and public types/signatures:** Unchanged (zero changes to `call_submission`, `SubmissionProducerContract*`, `SubmissionConsumerContract*`, or `mock_*` signatures).
- **`Requirements:` tags (versioned):**
  - `LC-13` -> `LC-13@v2`
  - `LC07` -> `LC07@v2`
  - `RO-01` -> `RO-01@v2`
  - `RO-02` (unchanged)
  - `XA-11` (unchanged)
  - `X33` -> `X33@v2`
- **Architectural surface update (`#[cfg(any(test, feature = "test-support"))]` contract runners):**
  - Document the stateful-port valid-sample alignment contract shared by `run_submission_producer_contract` and `run_submission_consumer_contract` (including valid sibling slots materialized during malformed-slot checks):
    - **Distinct runner-scoped acting identity and monotonic explicit `IntentNonce` (`X33@v2`, `LC-13@v2`):** Each runner maintains a strictly increasing per-invocation sequence counter starting at `1` (incremented via `u64::checked_add(1)` across replayed regressions, enumerated combinations, `SubmitIntent` `Fresh`/`ResumeByKey` pairs, `BoundaryAtLimit` checks, and malformed-slot sibling inputs) and derives a distinct non-zero `acting_identity` per invocation (`EvmBytes20` on `EvmEip712`, `ProtocolBytes64` on `PqNativeMlDsa87`, distinct from `target_contract`) encoding a runner-distinct domain byte (disjoint between producer and consumer runs), `sample_seed`, and the monotonic sequence counter, paired with `IntentNonce::try_new(IntentCounter, invocation_seq)`.
    - **Unexpired validity and periodic-reset timestamps (`LC-13@v2`, `LC07@v2`, `RO-01@v2`):** Clamp `SignedIntentView::expires_at_unix_seconds`, `SponsorshipEnvelopeView::valid_until_unix_seconds`, `QuotaAllowanceView::expires_at_unix_seconds`, and `QuotaPeriodicWindow::period_reset_at_unix_seconds` into `4_102_444_800..=253_402_300_799` Unix seconds (with `QuotaAllowance` `expires_at_unix_seconds >= period_reset_at_unix_seconds` on periodic variants). This range stays strictly ahead of realistic virtual clocks (such as `1_700_000_000_000` ms) and live wall clocks while fitting inside `Base` `ERC-4337` `uint48` `validUntil`, 4-digit RFC3339 years, `u64`/`i64` millisecond conversion, and overflow-free `MAX_QUOTA_PERIOD_DURATION_SECONDS` arithmetic.
    - **Plan-aligned sponsorship and quota balances (`LC07@v2`, `RO-01@v2`):** Set `SponsorshipEnvelopeView::max_sponsor_units` to `plan_params.max_sponsor_units().max(MIN_SPONSOR_UNITS)` and floor `QuotaAllowanceView` `total_spend_limit_units`, `remaining_units`, `period_spend_limit_units`, and `period_remaining_units` to at least `plan_params.max_sponsor_units().max(MIN_QUOTA_ALLOWANCE_UNITS)` while preserving all `QuotaAllowance::try_new` inequalities (`period_remaining_units <= period_spend_limit_units <= total_spend_limit_units` and `remaining_units <= total_spend_limit_units`), with each invocation's distinct `acting_identity` acting as `beneficiary_principal` and `grantee_principal` so cumulative per-grantee spend never aliases across enumerated combinations.
- **Branch contract tags (versioned):**
  - `BRANCH-PRODUCER-REGRESSION-OR-SAMPLE-FAILED` -> `BRANCH-PRODUCER-REGRESSION-OR-SAMPLE-FAILED@v2`: update Decision to specify stateful-port-safe sample alignment (producer-scoped distinct `acting_identity`, strictly monotonic `IntentNonce`, unexpired timestamps in `4_102_444_800..=253_402_300_799` Unix seconds, plan-aligned `SponsorshipEnvelope::max_sponsor_units`, and plan-sufficient `QuotaAllowance` spend/remaining limits) ahead of `call_submission` across all replayed regressions and generated samples.
  - `BRANCH-PRODUCER-CONTRACT-PASSED` -> `BRANCH-PRODUCER-CONTRACT-PASSED@v2`: update Condition and Decision to require conformance across stateful `ISubmissionPort` implementations enforcing `X33@v2` explicit-`IntentNonce` replay rejection, monotonic nonce floors, realistic virtual/wall clocks, and checked cumulative `QuotaAllowance` grantee-spend accounting (`LC-13@v2`, `LC07@v2`, `RO-01@v2`, `RO-02`, `XA-11`, `X33@v2`), including sequential execution alongside `run_submission_consumer_contract` on the same stateful port instance.
  - `BRANCH-CONSUMER-ACCEPTED-OR-BOUNDARY-FAILED` -> `BRANCH-CONSUMER-ACCEPTED-OR-BOUNDARY-FAILED@v2`: update Decision to apply the same consumer-scoped distinct `acting_identity`, strictly monotonic `IntentNonce`, unexpired timestamps, plan-aligned sponsorship ceiling, and plan-sufficient quota bounds across all replayed valid regressions, accepted combinations, and `BoundaryAtLimit` checks.
  - `BRANCH-CONSUMER-MALFORMED-REFUSAL-OR-RECOVERY-FAILED` -> `BRANCH-CONSUMER-MALFORMED-REFUSAL-OR-RECOVERY-FAILED@v2`: update Decision to materialize all non-malformed sibling slots (`SignedIntentProduct`, `SponsorshipEnvelope`, `QuotaAllowance`) with the same consumer-scoped distinct `acting_identity`, monotonic `IntentNonce`, unexpired timestamps, and plan-sufficient sponsorship/quota bounds so stateful adapters reject strictly on the targeted malformed slot with `SubmissionDisposition::ValueRefusal` rather than failing on an expired or nonce-colliding sibling slot.
  - `BRANCH-CONSUMER-CONTRACT-PASSED` -> `BRANCH-CONSUMER-CONTRACT-PASSED@v2`: update Condition and Decision to require conformance across stateful `ISubmissionPort` implementations enforcing `X33@v2` explicit-`IntentNonce` replay rejection, monotonic nonce floors, realistic virtual/wall clocks, and checked cumulative `QuotaAllowance` grantee-spend accounting (`LC-13@v2`, `LC07@v2`, `RO-01@v2`, `RO-02`, `XA-11`, `X33@v2`), with `acting_identity` values disjoint from `run_submission_producer_contract`.

#### Plan-only folder: `packages/submission-port/src/port_substitute`

- **No planning update required.**

### 4. Coupled revision set

- **No coupled revision set** (single built folder `packages/submission-port/src/call` with unchanged public types and signatures).
