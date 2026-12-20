# Proposed correction on `idempotency-store-port/port_substitute`: admit `ObservedSettlement` on `OutputProducts`-leased stages

- **Kind:** proposed correction
- **Source:** `corr-idempotency-store-sub` (`correction` on built folder `packages/idempotency-store-port/src/port_substitute`, triggered by discovery from `impl-filesystem-port-reconcile` on `packages/filesystem-port/src/reconcile`):

  > ### Proposed Planning Update (Route: Owner Queue — `proposed correction`)
  >
  > `packages/idempotency-store-port/src/port_substitute/mod.rs` does **not** currently specify `ObservedSettlement` admissibility on an `OutputProducts`-leased stage: both `BRANCH-INVOKE-SETTLE-OBSERVED-SERVICE-SETTLEMENT` and `BRANCH-INVOKE-SETTLED-STAGE-REPLAY-OR-FAILURE` in `port_substitute/mod.rs` require `matching expected_outcome_form` (`IdempotencyOutcomeRecord::matches_form`), which returns `false` across arms (`IdempotencyOutcomeArmForm::OutputProducts` vs. `IdempotencyOutcomeArmForm::ObservedSettlement`). Consequently, `IdempotencyStorePortSubstitute` implements its own defective branch contract rather than deviating from `port_substitute/mod.rs`, and `port_substitute/mod.rs` requires a module-documentation amendment before `revise` updates the substitute and port-contract runner.
  >
  > - **Planning-document edits (`docs/planning`) and research-area changes (`docs/research`):**
  >   - **`docs/planning`:** None required. `docs/planning/technical-requirements.md`, `docs/planning/milestones.md`, and `docs/planning/dependency-map/process-and-custody-ports.md` (together with `docs/agents/standards/families/irreversible-effects/outcome-records.md` and the behavioral port contract in `packages/idempotency-store-port/src/port/mod.rs`) already specify that irreversible stages acquire leases prior to executing their side effect under their happy-path `OutputProducts` expectation, settle data-only outcome records holding either `OutputProducts` or `ObservedServiceSettlement` (`NoEffectObserved`, `CounterpartyStateOccupied`, `DeadlineElapsedUnfulfilled`, `RevertedOnServiceState`) under the authoritative `FencingToken`, and replay `SettledReplay` or `ReplayedFailure` on subsequent key-matching retries and `ResumeStageByKey` reconciliations without altering any source-unit dependency or `XA-03` requirement assignment.
  >   - **`docs/research`:** None required (`XA-03` in `docs/research/MVP Application Requirements.md` is unchanged).
  >
  > - **Package build-manifest and package-root declarations (`packages/idempotency-store-port/Cargo.toml`, `packages/idempotency-store-port/src/lib.rs`):**
  >   - None required. All required types (`IdempotencyOutcomeRecordForm`, `IdempotencyOutcomeArmForm`, `IdempotencyOutcomeRecord`, `ObservedSettlementOutcomeRecord`, `ClassifiedOutcomeRecord`, `SettlementOutcomePayload`, `ObservedServiceSettlement`, `ObservedSettlementFactKind`, and `SettlementOutcomeRecordVersion`) are already available via `crate::declaration` and `boundary_wrappers::idempotency_primitives`, and zero exported types, trait methods, struct fields, enum variants, or function signatures change across `idempotency-store-port/{declaration,error,port,acceptance,call,port_substitute}`.
  >
  > - **Named built folder — `packages/idempotency-store-port/src/port_substitute` (`idempotency-store-port/port_substitute`):**
  >   - **Module-documentation cross-references (`packages/idempotency-store-port/src/port_substitute/mod.rs`):**
  >     - Unchanged (`crate::declaration`, `crate::error`, `crate::port`, `crate::acceptance`, `crate::call`, `boundary_wrappers::secret_wrapper`, `boundary_wrappers::single_use_wrapper`, `boundary_wrappers::idempotency_primitives`, `protocol_products::deployment_identity`, `protocol_products::merkle_commitment`, `protocol_products::key_commitment`, `protocol_products::credential_forms`, and `protocol_products::intent_and_voucher_forms`).
  >   - **`Requirements:` tags:**
  >     - Version `XA-03` to `XA-03@v2`.
  >   - **Declarative rationale addition (beside stage-settlement and replay branches in `packages/idempotency-store-port/src/port_substitute/mod.rs`):**
  >     - State declaratively that an irreversible stage acquires its lease ahead of the outside side effect under its happy-path `IdempotencyOutcomeArmForm::OutputProducts` `expected_outcome_form`, so an unsettled `OutputProducts`-leased record admits data-only `SettlementOutcomePayload::ObservedSettlement` across all four `ObservedSettlementFactKind` variants (`NoEffectObserved`, `CounterpartyStateOccupied`, `DeadlineElapsedUnfulfilled`, `RevertedOnServiceState`) whenever `outcome_record.record_version() >= in_flight.expected_outcome_form.minimum_record_version()` (introducing zero unvalidated output custody slots while preserving `allowed_fact_kind` enforcement when a lease explicitly declared an `ObservedSettlement` `expected_outcome_form`), and a settled `ObservedSettlement` record replays as `IdempotencyStoreRefusalDetail::ReplayedFailure` against subsequent zero-custody `AcquireStageLease` and `ResumeStageByKey` calls presenting an `OutputProducts` `expected_outcome_form` with `settled_record.record_version() >= expected_outcome_form.minimum_record_version()`.
  >   - **Branch contract tag revisions (`BRANCH-ID@vN`):**
  >     - `BRANCH-INVOKE-RECEIPT-ACCEPTANCE-OR-CONFINEMENT-REFUSAL` → `BRANCH-INVOKE-RECEIPT-ACCEPTANCE-OR-CONFINEMENT-REFUSAL@v2`
  >     - `BRANCH-INVOKE-SETTLED-STAGE-REPLAY-OR-FAILURE` → `BRANCH-INVOKE-SETTLED-STAGE-REPLAY-OR-FAILURE@v2`
  >     - `BRANCH-INVOKE-SETTLE-OBSERVED-SERVICE-SETTLEMENT` → `BRANCH-INVOKE-SETTLE-OBSERVED-SERVICE-SETTLEMENT@v2`
  >     - `BRANCH-PORT-CONTRACT-ALL-CHECKS-PASS` → `BRANCH-PORT-CONTRACT-ALL-CHECKS-PASS@v2`
  >
  > - **Coupled revision set (`Coupled:`):**
  >   - **No coupled revision set (`Coupled:` line: none).** `packages/idempotency-store-port/src/port_substitute` is the sole affected built folder, and zero exported types or signatures change.

- **Blocks:** `packages/idempotency-store-port/src/port_substitute`
- **Status:** `released`
- **Resolution:** released by owner; routes to `correction` → `validate` → documentation commit (deleting this item) → `revise` → `validate` → node commit.
