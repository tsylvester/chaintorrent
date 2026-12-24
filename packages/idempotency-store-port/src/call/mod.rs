//! Single idempotency-store family call entrypoint and `test-support` producer and consumer contract runners over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], and [`protocol_products::intent_and_voucher_forms`].
//!
//! This family-call folder sits in `idempotency-store-port` above [`crate::declaration`], [`crate::error`], [`crate::port`], and [`crate::acceptance`] and below `idempotency-store-port/port_substitute`, `adapter-idempotency-store-redb`, irreversible family `call` and `reconcile` entrypoints, stage concretes, and `plan-orchestrator`, with zero concrete, adapter, or vendor dependencies and zero direct operating-system clock, entropy, or filesystem reads.
//! It exposes `call_idempotency_store` as the sole entry into the `idempotency-store-port` family so callers never receive an adapter handle or concrete type, enforcing `IdempotencyStoreIdentifier` selection, pre-dispatch receipt form acceptance (`accept_idempotency_store_forms`), request-to-input-form alignment ahead of `SingleUseCustodySlot` consumption, by-move unconsumed single-use input recovery on every pre-custody refusal, direct workspace `tracing` instrumentation, and post-invoke emitted `IdempotencyStoreOutputForm` verification, alongside `test-support` builders, `mock_call_idempotency_store`, and reusable producer and consumer contract runners.
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` instrumentation verification via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]
//!
//! Requirements:
//! - `XA-03@v2`
//!
//! Architectural surface and owned types (with zero shared word prefix or suffix across every closed enum's variants and zero per-function return wrapper):
//! - Production family-call aliases, `deps`, `params`, execution-context, and `payload` structs in `interface.rs`, and `call_idempotency_store` in `mod.rs`:
//!   - Named collaborator, map, direct two-arm return, `Send` future, and function-pointer aliases (eliminating inline `Arc<dyn ...>`, `BTreeMap<...>`, `Pin<Box<dyn Future<...>>>`, and composed `Result<...>` signatures):
//!     - `SharedIdempotencyStorePort` (`Arc<dyn IIdempotencyStorePort>` over `IIdempotencyStorePort` from [`crate::port`]) and `IdempotencyStoreMemberMap` (`BTreeMap<IdempotencyStoreIdentifier, IdempotencyStoreRegisteredMember>` over `IdempotencyStoreIdentifier` from [`crate::declaration`], using ordered `BTreeMap` rather than `HashMap` so member lookup and diagnostics have deterministic iteration order).
//!     - `IdempotencyStoreFamilyReturn` (`Result<IdempotencyStoreOutput, IdempotencyStoreError>` over `IdempotencyStoreOutput` from [`crate::port`] and `IdempotencyStoreError` from [`crate::error`], returning the family boundary output or concrete-independent family error directly), `IdempotencyStoreFamilyCallFuture<'a>` (`Pin<Box<dyn Future<Output = IdempotencyStoreFamilyReturn> + Send + 'a>>`), and `CallIdempotencyStoreFn` (`for<'a> fn(&'a IdempotencyStoreCallDeps, IdempotencyStoreCallParams, IdempotencyStoreCallPayload) -> IdempotencyStoreFamilyCallFuture<'a>`).
//!   - `IdempotencyStoreRegisteredMember` (`Clone`, `Send + Sync + 'static`, custom `std::fmt::Debug` formatting `declaration` alone without requiring `Debug` on `dyn IIdempotencyStorePort` or exposing private adapter state; `pub declaration: IdempotencyStoreDeclaration`, `pub port: SharedIdempotencyStorePort`), pairing each member handle with its `IdempotencyStoreDeclaration` so `call_idempotency_store` verifies `declaration.identifier() == params.identifier`, executes pre-dispatch receipt `accept_idempotency_store_forms`, and enforces post-invoke `IdempotencyStoreOutputForm` conformance.
//!   - `IdempotencyStoreCallDeps` (`Clone`, `Debug`, `Send + Sync + 'static`; `pub members: IdempotencyStoreMemberMap`), holding solely the constructed `IIdempotencyStorePort` member entries keyed by `IdempotencyStoreIdentifier` with zero unused collaborator handles, and `IdempotencyStoreCallParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `pub identifier: IdempotencyStoreIdentifier`, `pub plan_params: IdempotencyStorePlanParams` from [`crate::declaration`]).
//!   - `IdempotencyCallExecutionContext` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `pub run_key: StageIdempotencyKey`, `pub call_started_at_unix_millis: u64` over `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`]):
//!     Carries the enclosing run or stage `StageIdempotencyKey` (supplying span `run_key` attribution across all eight operations, including table-wide `ListLapsedRecords` and `PurgeExpiredRecords` scans that carry no fixed stage key) and the caller's `clock-port`-issued `call_started_at_unix_millis` (`>= MIN_ISSUED_AT_UNIX_MILLIS`) so outcome duration events compute elapsed milliseconds deterministically via `u64::saturating_sub` without reading operating-system clocks directly.
//!   - `IdempotencyStoreCallPayload` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, form-descriptor-only `std::fmt::Debug`, and `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]`; `pub execution_context: IdempotencyCallExecutionContext`, `pub operation_slots: IdempotencyStoreOperationSlotForms`, `pub store_payload: IdempotencyStorePayload` over `IdempotencyStoreOperationSlotForms` from [`crate::acceptance`] and `IdempotencyStorePayload` from [`crate::port`]):
//!     Pairs `operation_slots` (carrying per-operation slot forms and optional `IdentityScope`, `CommitmentSchemeId`, `ReplayKeyingModeIdentifier`, and `SettlementTierIdentifier` relational constraints on `AcquireStageLease` over [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], and [`protocol_products::credential_forms`]) with `store_payload` (`input_form` plus fresh `AcquireStageLease`, key-only `ResumeStageByKey`, `RenewStageLease`, `SettleStageOutcome`, `ClaimSingleUseOutputs`, `CheckpointSagaRun`, `ListLapsedRecords`, or `PurgeExpiredRecords` `input`).
//!   - Single primary production entrypoint `call_idempotency_store<'a>(deps: &'a IdempotencyStoreCallDeps, params: IdempotencyStoreCallParams, payload: IdempotencyStoreCallPayload) -> IdempotencyStoreFamilyCallFuture<'a>`:
//!     - Direct workspace `tracing` instrumentation runs every call inside an `"idempotency_store_call"` `tracing::info_span!` (attached across `.await` via `tracing::Instrument::instrument` with zero non-`Send` span guard held across `.await`) carrying `run_key_scope = payload.execution_context.run_key.scope_kind().name()`, `run_key_issued_at_unix_millis = payload.execution_context.run_key.issued_at_unix_millis()`, `stage_namespace = params.plan_params.namespace().as_str()`, `operation_kind = payload.store_payload.input_form.operation_kind().name()`, `target_table = payload.store_payload.input_form.target_table_kind().name()`, and `member_identifier = params.identifier.name()`.
//!     - Emits a structured outcome `tracing` event on every exit carrying `duration_millis` (computed via `u64::saturating_sub` between adapter-recorded Unix-millisecond timestamps and `call_started_at_unix_millis` — `0_u64` on pre-dispatch refusals, settled replays without a fresh grant timestamp, and errors lacking an observation timestamp — so mocked or skewed timestamps never fail a committed store write) plus closed identifier and form-descriptor summaries (`IdempotencyStoreError::instrumentation_summary` on `Err`, `output_form.operation_kind().name()` on `Ok`).
//!     - Adapter-recorded timestamps used for `duration_millis`: `granted_at_unix_millis` on `LeaseGranted` and `ReclaimedInFlight`, `renewed_at_unix_millis` on `StageLeaseRenewed`, `settled_at_unix_millis` on `StageOutcomeSettled`, `claimed_at_unix_millis` on `SingleUseOutputsClaimed`, `progress_record.updated_at_unix_millis()` on `SagaRunCheckpointed`, `observed_at_unix_millis` on `LapsedRecordsListed` and `LeaseLapsed` refusals, and `purged_at_unix_millis` on `ExpiredRecordsPurged`.
//!     - Emits setting-named `tracing` events (`"timing_policy.lease_duration_millis"`, `"timing_policy.retention_duration_millis"`, `"declaration.max_scan_batch_records"`, `"declaration.max_fingerprint_slots"`, `"declaration.max_single_use_custody_slots"`, `"declaration.max_saga_compensable_stages"`) whenever a call observes a lapsed lease, an elapsed retention purge, or a reached slot, stage, timing, or scan-batch bound.
//!     - Captures and verifies all `"idempotency_store_call"` spans, structured `Ok`/`Err` outcome events, and setting-named events in `#[cfg(test)]` unit tests exclusively through `telemetry_capture::capture::arm` (`telemetry-capture` in `[dev-dependencies]` with `features = ["test-support"]`), with zero local `tracing::Subscriber`, zero `set_global_default` / `set_default` / `with_default` / `rebuild_interest_cache` calls, zero local capture-harness wrapper, and zero lock, retry, yield, sleep, or warm-up loop (`XA-03@v2`).
//! - Test-support builders, function mock, and reusable producer and consumer contract test runners (`mock.rs`, behind `#[cfg(any(test, feature = "test-support"))]`, adding zero mock variants to `IdempotencyStoreIdentifier` and zero `panic!`, `unwrap`, `expect`, or `unsafe` calls so `--features test-support` library targets lint clean):
//!   - Owned-object builders and function mock:
//!     - `IdempotencyStoreRegisteredMemberOverrides` (`#[derive(Default)]`; `pub declaration: Option<IdempotencyStoreDeclaration>`) and `build_idempotency_store_registered_member(port: SharedIdempotencyStorePort, overrides: IdempotencyStoreRegisteredMemberOverrides) -> IdempotencyStoreRegisteredMember` (taking handed `port: SharedIdempotencyStorePort` ahead of `overrides` in field order).
//!     - `IdempotencyStoreCallDepsOverrides` (`#[derive(Default)]`; `pub members: Option<IdempotencyStoreMemberMap>`) and `build_idempotency_store_call_deps` (defaulting `members` to `BTreeMap::new()`), `IdempotencyStoreCallParamsOverrides` (`#[derive(Default)]`) and `build_idempotency_store_call_params`, `IdempotencyCallExecutionContextOverrides` (`#[derive(Default)]`) and `build_idempotency_call_execution_context`, and `IdempotencyStoreCallPayloadOverrides` (`#[derive(Default)]`) and `build_idempotency_store_call_payload` (aligning default `operation_slots`, `store_payload.input_form`, and `store_payload.input`).
//!     - Production-typed function mock `mock_call_idempotency_store` implementing `CallIdempotencyStoreFn` with zero extra parameters and zero call-recording state, returning a boxed ready `Send` future yielding a valid `Ok(IdempotencyStoreOutput)` aligned with `(params.plan_params.namespace(), &payload.store_payload.input_form)` across all eight `IdempotencyStoreOperationKind` variants.
//!   - Reusable producer and consumer contract test runners (driving `IdempotencyStoreFamilyCallFuture<'_>` synchronously via a safe `std::task::Wake` thread-park waker without an external async runtime crate):
//!     - Three-argument `dyn`-compatible subject factory `IIdempotencyStoreContractSubjectFactory: Send + Sync` declaring `fn prepare_registered_member(&self, params: PrepareRegisteredMemberParams, payload: PrepareRegisteredMemberPayload) -> PrepareRegisteredMemberReturn` (`Result<IdempotencyStoreRegisteredMember, IdempotencyStoreError>`, constructing a fresh isolated store member per sample without leaking concrete or adapter types), `SharedIdempotencyStoreContractSubjectFactory` (`Arc<dyn IIdempotencyStoreContractSubjectFactory>`), and fieldless `PrepareRegisteredMemberParams` and `PrepareRegisteredMemberPayload` (`Clone`, `Copy`, `Debug`, `Default`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, each with `<Type>Overrides` and `build_<type>`).
//!     - Closed suite and output-conformance identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `ALL`, `const fn name(self) -> &'static str`): `IdempotencyStoreContractKind` (`Producer`, `Consumer`, mapping to `"producer"` and `"consumer"`) and `IdempotencyStoreOutputConformanceCheck` (`VariantMatchesOperation`, `OutputFormMatchesAccepted`, `StageKeyAndFencingTokenConsistent`, `AscendingSlotConfirmationsAndStatuses`, `SagaCheckpointProgressConsistent`, `ScanOrderingCursorAndBatchBounds`, `PurgeCountsWithinBatchCeiling`).
//!     - Four-slot contract-runner input and report types with `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders:
//!       - `IdempotencyStoreContractRunnerDeps` (`Clone`, metadata-only `std::fmt::Debug`, `Send + Sync + 'static`; `pub subject_factory: SharedIdempotencyStoreContractSubjectFactory`, `build_idempotency_store_contract_runner_deps` taking handed `subject_factory` ahead of `overrides`) and fieldless `IdempotencyStoreContractRunnerPayload` (`Clone`, `Copy`, `Debug`, `Default`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
//!       - `IdempotencyStoreContractRunnerParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `pub seed: [u8; 32]`, `pub generated_cases_per_operation: u16` requiring `>= 1`) and `IdempotencyStoreContractReport` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `pub contract_kind: IdempotencyStoreContractKind`, `pub member_identifier: IdempotencyStoreIdentifier`, `pub verified_case_count: u32`).
//!     - Secret-free typed failure `IdempotencyStoreContractViolation` (`!Clone`, `!Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc` and zero raw secret bytes, carrying `IdempotencyStoreError` intact via `std::error::Error::source`), named return alias `IdempotencyStoreContractRunnerReturn = Result<IdempotencyStoreContractReport, IdempotencyStoreContractViolation>`, and function-pointer alias `RunIdempotencyStoreContractFn = fn(&IdempotencyStoreContractRunnerDeps, IdempotencyStoreContractRunnerParams, IdempotencyStoreContractRunnerPayload) -> IdempotencyStoreContractRunnerReturn`:
//!       Enumerates `ZeroGeneratedCasesConfigured`, `SubjectPreparation { contract_kind: IdempotencyStoreContractKind, source: Box<IdempotencyStoreError> }`, `IdempotencyStoreCall { contract_kind: IdempotencyStoreContractKind, source: Box<IdempotencyStoreError> }`, `ExpectedValueRefusalMissing { contract_kind: IdempotencyStoreContractKind, operation_kind: IdempotencyStoreOperationKind }`, `EmittedOutputConformance { operation_kind: IdempotencyStoreOperationKind, check: IdempotencyStoreOutputConformanceCheck }`, `SingleUseRecoveryConformance { operation_kind: IdempotencyStoreOperationKind, expected_slots: usize, actual_slots: usize }`, and `ReceiptDecoderConformance { operation_kind: IdempotencyStoreOperationKind, slot_form: SingleUseCustodySlotForm }`.
//!     - `run_idempotency_store_producer_contract(deps: &IdempotencyStoreContractRunnerDeps, params: IdempotencyStoreContractRunnerParams, payload: IdempotencyStoreContractRunnerPayload) -> IdempotencyStoreContractRunnerReturn` (and `mock_run_idempotency_store_producer_contract` implementing `RunIdempotencyStoreContractFn` with zero extra parameters and zero call-recording state):
//!       - Replays deterministic boundary fixtures ahead of seeded `proptest::test_runner::TestRunner` samples across all eight `IdempotencyStoreOperationKind` variants (`AcquireStageLease`, `RenewStageLease`, `SettleStageOutcome` over both `OutputProducts` and `ObservedServiceSettlement`, `ClaimSingleUseOutputs`, settled `AcquireStageLease` and `ResumeStageByKey` replays, `CheckpointSagaRun` `InitialGrant` and `FencedUpdate`, `ListLapsedRecords`, and `PurgeExpiredRecords`).
//!         Assembles typed holder plan parameters, single-slot fingerprints, protocol-product custody slots, deduplication identities, outcome slot/form descriptors, and initial or escalated saga checkpoints through [`crate::declaration`]'s infallible constructors (`IdempotencyStorePlanParams::from_operations`, `InputFingerprintRecord::from_single_slot`, `SingleUseCustodySlot::from_protocol_product` over `CustodyEligibleProtocolProduct`, `ServiceDeduplicationIdentity::from_validated_product` over `ValidatedDeduplicationProduct`, `OutcomeOutputSlotDeclaration::from_valid_slot` over `ValidOutcomeOutputSlotKind`, `IdempotencyOutcomeRecordForm::from_observed_settlement_form` and `from_single_output_slot`, and `SagaRunProgressRecord::from_initial_run` and `from_fenced_escalation`).
//!       - Exercises all five `SingleUseCustodySlotForm` kinds (`RawWrapper` over [`boundary_wrappers::secret_wrapper`] and [`boundary_wrappers::single_use_wrapper`], `SingleUseDeploymentId` from [`protocol_products::deployment_identity`], `IssuanceSecretProduct` from [`protocol_products::credential_forms`], and `SignedIntentProduct` and `ClaimVoucherProduct` from [`protocol_products::intent_and_voucher_forms`]), proving without wall-clock sleeps that every emitted `IdempotencyStoreOutput` conforms to `accept_idempotency_store_forms`, settled `ObservedServiceSettlement` replays return `IdempotencyStoreRefusalDetail::ReplayedFailure(Box<ObservedSettlementOutcomeRecord>)` carrying `ObservedSettlementOutcomeRecord` from [`crate::declaration`], and every claimed or `NoEffectObserved`-released single-use product passes its owning package's `decode_receipt` / `inspect_for_receipt` conformance check.
//!     - `run_idempotency_store_consumer_contract(deps: &IdempotencyStoreContractRunnerDeps, params: IdempotencyStoreContractRunnerParams, payload: IdempotencyStoreContractRunnerPayload) -> IdempotencyStoreContractRunnerReturn` (and `mock_run_idempotency_store_consumer_contract` implementing `RunIdempotencyStoreContractFn` with zero extra parameters and zero call-recording state):
//!       - Replays deterministic regression and bound-edge cases ahead of seeded `proptest::test_runner::TestRunner` samples proving accepted multi-input combinations (`Base` `Eip155`/`EvmBytes20` and `Chain_PQ` `ChainPq`/`ProtocolBytes64`, `IdentityScope::Asset` and `IdentityScope::Entitlement`, `CommitmentSchemeId` `CtMerkle512_4kV1` and `Blake3Bao1k` from [`protocol_products::merkle_commitment`], `SignatureSchemeId::MlDsa87` rotation authority and `ReplayKeyingModeIdentifier` from [`protocol_products::key_commitment`], and `SettlementTierIdentifier`) succeed.
//!         Assembles valid holder plan parameters, single-slot fingerprints, protocol-product custody slots, deduplication identities, outcome forms, and initial saga checkpoints from already-typed values via [`crate::declaration`]'s infallible `IdempotencyStorePlanParams::from_operations`, `InputFingerprintRecord::from_single_slot`, `SingleUseCustodySlot::from_protocol_product`, `ServiceDeduplicationIdentity::from_validated_product`, `OutcomeOutputSlotDeclaration::from_valid_slot`, `IdempotencyOutcomeRecordForm::from_observed_settlement_form` / `from_single_output_slot`, and `SagaRunProgressRecord::from_initial_run` constructors.
//!       - Proves unaccepted closed descriptor variants (`SecretCustodyClass::MemoryOnly` secrets, non-`MlDsa87` rotation schemes, cross-chain principal mixes, cross-scope custody mixes, mismatched commitment or replay-keying modes, insufficient settlement tiers, disallowed `ObservedSettlementFactKind`, cross-table `IdempotencyScopeKind`, unadmitted holder tables or operations, and unselected `IdempotencyStoreIdentifier`) refuse, and proves acceptance holds at every declared timing, slot, stage, scan, and byte bound and refuses just outside each bound.
//!       - Exercises malformed product encodings (`arb_malformed_single_use_deployment_id`, `arb_malformed_issuance_secret_product`, `arb_malformed_signed_intent_product`, `arb_malformed_claim_voucher_product`, `arb_malformed_principal_id`, `arb_malformed_deployment_id`, `arb_malformed_entitlement_id`, and `arb_malformed_interval_index`) under accepted form descriptors alongside request-descriptor, `KeyPayloadMismatch`, and data-only `IdempotencyStoreRefusalDetail::ReplayedFailure(Box<ObservedSettlementOutcomeRecord>)` (over `ObservedSettlementOutcomeRecord` from [`crate::declaration`]) cases across `call_idempotency_store` and `IIdempotencyStorePort::invoke`, proving every violation fails with `IdempotencyStoreDisposition::ValueRefusal` while recovering every unconsumed `SingleUseCustodySlot` intact by move (verified via constant-time `SingleUseCustodySlot` equality on malformed-slot recovery and `decode_receipt` / `inspect_for_receipt` on valid-slot recovery).
//!
//! Branches (`IdempotencyStoreRegisteredMember::fmt` and `IdempotencyStoreCallPayload::fmt` for `std::fmt::Debug`):
//! - `BRANCH-DEBUG-METADATA-AND-FORM-DESCRIPTORS-ONLY`: Condition: `IdempotencyStoreRegisteredMember` (including inside `IdempotencyStoreCallDeps`) or `IdempotencyStoreCallPayload` is formatted via `std::fmt::Debug`.
//!   Decision: formats `declaration` alone on `IdempotencyStoreRegisteredMember` (omitting opaque `dyn IIdempotencyStorePort` state) and delegates `IdempotencyStoreCallPayload` to `execution_context`, `operation_slots`, and `IdempotencyStorePayload`'s form-descriptor-only `Debug`, never reading or exposing raw secret or single-use payload bytes.
//!   Dependency: `std::fmt::Formatter::debug_struct`, `IdempotencyStoreDeclaration::fmt`, `IdempotencyCallExecutionContext::fmt`, `IdempotencyStoreOperationSlotForms::fmt`, and `IdempotencyStorePayload::fmt`.
//!   Outcome: writes secret-free metadata- and form-descriptor-only diagnostic output and returns `std::fmt::Result`.
//!
//! Branches (`call_idempotency_store`):
//! - `BRANCH-UNSELECTED-MEMBER-IDENTIFIER@v2`: Condition: `deps.members.get(&params.identifier)` returns `None`, or returns `Some(registered_member)` with `registered_member.declaration.identifier() != params.identifier`.
//!   Decision: refuses dispatch to an unregistered or miskeyed store member ahead of acceptance or adapter invocation, extracts all `SingleUseCustodySlot` entries from `payload.store_payload.input` (`AcquireStageLeaseRequest::single_use_custody_inputs` or `SettleStageOutcomeRequest::single_use_output_custody`, empty otherwise) in encounter order without consuming them, records `IdempotencyStorePreCustodyRefusal::UnselectedIdentifier { identifier: params.identifier }` under `IdempotencyStorePreCustodyDisposition::ValueRefusal` with `member_identifier: Some(params.identifier)`, and emits the error outcome `tracing` event (`duration_millis = 0`) inside `"idempotency_store_call"`.
//!   Dependency: `BTreeMap::get`, `IdempotencyStoreDeclaration::identifier`, `IdempotencyStoreInputForm::operation_kind`, `IdempotencyStoreError::from_pre_custody_refusal`, and `IdempotencyStoreError::instrumentation_summary`.
//!   Outcome: returns a ready future resolving to `Err(IdempotencyStoreError)` (`IdempotencyStoreDisposition::ValueRefusal`, `IdempotencyStoreRefusalDetail::UnselectedIdentifier { identifier: params.identifier }`, carrying all unconsumed `SingleUseCustodySlot`s by move), with `"idempotency_store_call"` span and `Err` outcome event verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-ZERO-CALL-START-TIMESTAMP-REFUSAL@v2`: Condition: `deps.members.get(&params.identifier)` returns `Some(registered_member)` with `registered_member.declaration.identifier() == params.identifier`, and `payload.execution_context.call_started_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS` (`0_u64`).
//!   Decision: rejects uninitialized zero caller clock timestamp ahead of acceptance or adapter invocation, binds `ReceiptFormRefusalContext::from_scoped_slot` to `OperationScopedReceiptSlot::Universal { operation_kind: payload.store_payload.input_form.operation_kind(), rejected_slot: IdempotencyStoreUniversalSlotKind::TimingWindow }` with `declaration_error: Some(IdempotencyStoreDeclarationError::ZeroGrantOrSettlementTimestamp)`, extracts all unconsumed `SingleUseCustodySlot`s in encounter order, and emits the error outcome `tracing` event (`duration_millis = 0`).
//!   Dependency: `IdempotencyStoreInputForm::operation_kind`, `ReceiptFormRefusalContext::from_scoped_slot`, `IdempotencyStoreError::from_pre_custody_receipt_refusal`, and `IdempotencyStoreError::instrumentation_summary`.
//!   Outcome: returns a ready future resolving to `Err(IdempotencyStoreError)` (`IdempotencyStoreDisposition::ValueRefusal`, `IdempotencyStoreRefusalDetail::ReceiptFormRefusal` on `IdempotencyStoreSlotKind::TimingWindow` with `Some(IdempotencyStoreDeclarationError::ZeroGrantOrSettlementTimestamp)`, carrying all unconsumed `SingleUseCustodySlot`s by move), with `"idempotency_store_call"` span and `Err` outcome event verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-PRE-DISPATCH-ACCEPTANCE-REFUSAL@v2`: Condition: `params.identifier` resolves to a matching `registered_member`, `payload.execution_context.call_started_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS`, and `accept_idempotency_store_forms(&IdempotencyStoreAcceptanceDeps {}, IdempotencyStoreAcceptanceParams { declaration: registered_member.declaration.clone(), plan_params: params.plan_params.clone() }, IdempotencyStoreAcceptancePayload { input_form: payload.store_payload.input_form.clone(), operation_slots: payload.operation_slots })` returns `Err(composition_refusal)`.
//!   Decision: maps every closed `IdempotencyStoreCompositionRefusal` variant exhaustively (with zero wildcard arm) onto its `OperationScopedReceiptSlot` (`TargetTable` for `UnsupportedTableForHolder`, `TargetTableSlotMismatch`, and `ScopeKindNotAdmittedByTable`; `OperationInputForm` for `UnsupportedOperationForHolder`, `OperationFormSlotMismatch`, `InputFormSlotDescriptorMismatch`, and `ScanBatchCountOutOfBounds`; `TimingWindow` for `LeaseDurationOutsideMemberBounds` and `RetentionDurationOutsideMemberBounds`; `HolderNamespace` for `OperationNotAdmittedForHolder` and `TableNotAdmittedForHolder`; `StageTable` `InputFingerprintRecord`, `SingleUseCustodyBatch`, `ServiceDeduplicationSlot`, and `OutcomeRecordEnvelope` for stage-slot refusals; and `SagaProgressCheckpoint` for `SagaStageCountExceedsMemberCeiling`).
//!   Extracts all unconsumed `SingleUseCustodySlot`s in encounter order without calling `registered_member.port.invoke`, and emits any reached-bound setting `tracing` event plus the error outcome `tracing` event (`duration_millis = 0`).
//!   Dependency: `accept_idempotency_store_forms`, `IdempotencyStoreInputForm::operation_kind`, `ReceiptFormRefusalContext::from_scoped_slot`, `IdempotencyStoreError::from_pre_custody_receipt_refusal`, and `IdempotencyStoreError::instrumentation_summary`.
//!   Outcome: returns a ready future resolving to `Err(IdempotencyStoreError)` (`IdempotencyStoreDisposition::ValueRefusal`, `IdempotencyStoreRefusalDetail::ReceiptFormRefusal` on the mapped `IdempotencyStoreSlotKind` with `member_identifier: Some(params.identifier)` and `declaration_error: None`, carrying all unconsumed `SingleUseCustodySlot`s by move), with `"idempotency_store_call"` span, reached-bound setting events, and `Err` outcome event verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-PRE-DISPATCH-INPUT-ENVELOPE-MISMATCH@v2`: Condition: `accept_idempotency_store_forms` returns `Ok(expected_output_form)`, and `(&params.plan_params, &payload.store_payload.input_form, &payload.store_payload.input)` violates pre-dispatch request-to-descriptor alignment across operation arm or scan `batch_limit` (`OperationInputForm`), `table_kind`, `resume_after_key` scope, or `stage_key` / `run_key` `scope_kind` (`TargetTable`), or `SettleStageOutcome` / `CheckpointSagaRun` record `namespace()` (`HolderNamespace`).
//!   Or violates `AcquireStageLease` `input_fingerprint.slot_forms()` (`InputFingerprintRecord`), strictly ascending `slot_index` order, `SingleUseCustodySlotForm` alignment, or borrow-only `SingleUseCustodySlot::borrow_value` receipt decoding (`SingleUseWrapper::inspect_for_receipt` and `expose_for_custody`, `SingleUseDeploymentId::decode_receipt`, `IssuanceSecretProduct::decode_receipt`, `SignedIntentProduct::decode_receipt`, `ClaimVoucherProduct::decode_receipt`) on `AcquireStageLease`, `SettleStageOutcome`, or `ClaimSingleUseOutputs` (`SingleUseCustodyBatch`).
//!   Or violates `AcquireStageLease` `deduplication_identity` form or embedded `PrincipalId` / `DeploymentId` / `EntitlementId` / `IntervalIndex` `decode_receipt` conformance (`ServiceDeduplicationSlot`), `expected_outcome_form` or `SettleStageOutcome` `fencing_token` / `record_version` / `matches_form` / `observed_fact_kind` / `outcome_record.deduplication_identity()` `decode_receipt` conformance (`OutcomeRecordEnvelope`), or `CheckpointSagaRun` `record_version` / `compensable_stages().len()` (`SagaProgressCheckpoint`).
//!   Decision: refuses request-descriptor drift or malformed product encodings ahead of `registered_member.port.invoke` and before consuming any single-use wrapper, binds `ReceiptFormRefusalContext::from_scoped_slot` to the mismatched `OperationScopedReceiptSlot` (`declaration_error: None`), extracts all unconsumed `SingleUseCustodySlot`s in encounter order, and emits the error outcome `tracing` event (`duration_millis = 0`).
//!   Dependency: `IdempotencyStoreInputForm::operation_kind`, `IdempotencyRecordTableKind::admits_scope_kind`, `InputFingerprintRecord::slot_forms`, `SingleUseCustodySlot::slot_index`, `SingleUseCustodySlot::slot_form`, `SingleUseCustodySlot::borrow_value`, `SingleUseWrapper::inspect_for_receipt`, `SingleUseWrapper::expose_for_custody`, `SingleUseDeploymentId::decode_receipt`, `PrincipalId::decode_receipt`, `DeploymentId::decode_receipt`, `EntitlementId::decode_receipt`, `IntervalIndex::decode_receipt`, `IssuanceSecretProduct::decode_receipt`, `SignedIntentProduct::decode_receipt`, `ClaimVoucherProduct::decode_receipt`, `ServiceDeduplicationIdentity::form_descriptor`, `IdempotencyOutcomeRecord::matches_form`, `ReceiptFormRefusalContext::from_scoped_slot`, and `IdempotencyStoreError::from_pre_custody_receipt_refusal`.
//!   Outcome: returns a ready future resolving to `Err(IdempotencyStoreError)` (`IdempotencyStoreDisposition::ValueRefusal`, `IdempotencyStoreRefusalDetail::ReceiptFormRefusal` on the mismatched `IdempotencyStoreSlotKind` with `member_identifier: Some(params.identifier)`, carrying all unconsumed `SingleUseCustodySlot`s by move), with `"idempotency_store_call"` span and `Err` outcome event verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-PORT-ERROR-PROPAGATED-INTACT@v2`: Condition: member selection, `call_started_at_unix_millis`, `accept_idempotency_store_forms`, and pre-dispatch envelope alignment all succeed, and `registered_member.port.invoke(IdempotencyStorePortParams { plan_params: params.plan_params }, payload.store_payload).await` returns `Err(port_error)`.
//!   Decision: preserves `port_error` verbatim (never altering its `IdempotencyStoreDisposition`, `operation_kind`, `member_identifier`, opaque `BoxedMemberError` downcastable source, `IdempotencyStoreRefusalDetail`, or unconsumed `SingleUseCustodySlot`s), emits a `"timing_policy.lease_duration_millis"` event when `port_error.refusal_detail()` is `Some(IdempotencyStoreRefusalDetail::LeaseLapsed(ctx))` (computing `duration_millis` via `ctx.observed_at_unix_millis().saturating_sub(call_started_at_unix_millis)`, and `0_u64` otherwise), and emits the error outcome `tracing` event inside `"idempotency_store_call"`.
//!   Dependency: `IIdempotencyStorePort::invoke`, `IdempotencyStoreError::refusal_detail`, `LeaseLapsedContext::observed_at_unix_millis`, `u64::saturating_sub`, and `IdempotencyStoreError::instrumentation_summary`.
//!   Outcome: resolves to `Err(port_error)` unchanged, with `"idempotency_store_call"` span, `"timing_policy.lease_duration_millis"` event on `LeaseLapsed`, and `Err` outcome event verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-POST-INVOKE-OUTPUT-FORM-VIOLATION@v2`: Condition: `registered_member.port.invoke(...).await` returns `Ok(output)`, and either `output`'s closed `IdempotencyStoreOutput` arm disagrees with `expected_output_form.operation_kind()` or `output`'s embedded `output_form` differs from the `expected_output_form` computed by `accept_idempotency_store_forms`.
//!   Decision: refuses non-conformant adapter output fail-closed via `IdempotencyStoreError::from_post_custody_emitted_output_refusal` on `IdempotencyStoreSlotKind::EmittedOutputForm` (`member_identifier: Some(params.identifier)`, `declaration_error: None`) under `IdempotencyStorePostCustodyDisposition::SettledPostEffect` for `SettleStageOutcome`, `ClaimSingleUseOutputs`, and `PurgeExpiredRecords` and under `IdempotencyStorePostCustodyDisposition::AmbiguousInFlight` for `AcquireStageLease`, `ResumeStageByKey`, `RenewStageLease`, `CheckpointSagaRun`, and `ListLapsedRecords`, and emits the error outcome `tracing` event.
//!   Dependency: `IIdempotencyStorePort::invoke`, `IdempotencyStoreOutputForm::operation_kind`, `u64::saturating_sub`, `IdempotencyStoreError::from_post_custody_emitted_output_refusal`, and `IdempotencyStoreError::instrumentation_summary`.
//!   Outcome: resolves to `Err(IdempotencyStoreError)` (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`, `IdempotencyStoreRefusalDetail::ReceiptFormRefusal` on `IdempotencyStoreSlotKind::EmittedOutputForm`, zero unconsumed single-use slots), with `"idempotency_store_call"` span and `Err` outcome event verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//! - `BRANCH-DISPATCH-AND-OUTPUT-CONFORMANT@v2`: Condition: member selection, `call_started_at_unix_millis`, `accept_idempotency_store_forms` (`Ok(expected_output_form)`), and pre-dispatch envelope alignment all succeed, and `registered_member.port.invoke(IdempotencyStorePortParams { plan_params: params.plan_params }, payload.store_payload).await` returns `Ok(output)` whose `IdempotencyStoreOutput` arm and embedded `output_form` match `expected_output_form`.
//!   Decision: emits setting-named `tracing` events when `output` reports a reclaimed or listed lapsed lease (`"timing_policy.lease_duration_millis"`), an elapsed retention eviction (`"timing_policy.retention_duration_millis"`), or a reached scan batch ceiling (`"declaration.max_scan_batch_records"`), emits the success outcome `tracing` event carrying `duration_millis` computed via `u64::saturating_sub` against `call_started_at_unix_millis`, and returns `output` directly with zero return wrapper.
//!   Dependency: `IIdempotencyStorePort::invoke`, `IdempotencyStoreOutputForm::operation_kind`, `RetentionAndLeasePolicy::lease_duration_millis`, `RetentionAndLeasePolicy::retention_duration_millis`, `IdempotencyStoreDeclaration::max_scan_batch_records`, and `u64::saturating_sub`.
//!   Outcome: resolves to `Ok(output)`, with `"idempotency_store_call"` span, `Ok` outcome event, and applicable setting-named events verified in `#[cfg(test)]` via `telemetry_capture::capture::arm`.
//!
//! Branches (canonical closed-set and ordered-record ordering across `IdempotencyStoreCallParams`, `IdempotencyCallExecutionContext`, and `test-support` `IdempotencyStoreContractKind`, `IdempotencyStoreOutputConformanceCheck`, `PrepareRegisteredMemberParams`, `PrepareRegisteredMemberPayload`, `IdempotencyStoreContractRunnerParams`, `IdempotencyStoreContractRunnerPayload`, and `IdempotencyStoreContractReport`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `IdempotencyStoreCallParams` and `IdempotencyCallExecutionContext` values (and `IdempotencyStoreContractKind::ALL`, `IdempotencyStoreOutputConformanceCheck::ALL`, `PrepareRegisteredMemberParams`, `PrepareRegisteredMemberPayload`, `IdempotencyStoreContractRunnerParams`, `IdempotencyStoreContractRunnerPayload`, and `IdempotencyStoreContractReport` under `#[cfg(any(test, feature = "test-support"))]`) are compared through `PartialOrd` or `Ord` or collected into `BTreeSet` / `BTreeMap`.
//!   Decision: derived `Ord` orders `IdempotencyStoreContractKind::ALL` and `IdempotencyStoreOutputConformanceCheck::ALL` (each with distinct `name` spellings) in strictly ascending declaration order and orders `IdempotencyStoreCallParams`, `IdempotencyCallExecutionContext`, `PrepareRegisteredMemberParams`, `PrepareRegisteredMemberPayload`, `IdempotencyStoreContractRunnerParams`, `IdempotencyStoreContractRunnerPayload`, and `IdempotencyStoreContractReport` deterministically by fields in declared order.
//!   Dependency: `Ord::cmp`.
//!   Outcome: returns `std::cmp::Ordering` with `IdempotencyStoreContractKind::ALL` and `IdempotencyStoreOutputConformanceCheck::ALL` strictly ascending and `BTreeSet` iteration reproducing each `ALL` slice.

mod dispatch;
mod envelope_validation;
mod instrumentation;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod interface_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance_checks;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_bounds;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_bounds_cases;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_malformed;
#[cfg(any(test, feature = "test-support"))]
mod mock_consumer_protocol;
#[cfg(any(test, feature = "test-support"))]
mod mock_contract_types;
#[cfg(any(test, feature = "test-support"))]
mod mock_function;
#[cfg(any(test, feature = "test-support"))]
mod mock_producer_contract;
#[cfg(any(test, feature = "test-support"))]
mod mock_producer_cycles;
#[cfg(any(test, feature = "test-support"))]
mod mock_producer_fixtures;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_contracts_and_mocks;
#[cfg(test)]
mod test_dispatch_and_tracing;
#[cfg(test)]
mod test_envelope_mismatch;
#[cfg(test)]
mod test_malformed_product_receipts;
#[cfg(test)]
mod test_output_form_violation;
#[cfg(test)]
mod test_pre_dispatch;
#[cfg(test)]
mod test_reference_store;
#[cfg(test)]
mod test_reference_store_helpers;
#[cfg(test)]
mod test_tracing_harness;

pub use self::interface::{
    CallIdempotencyStoreFn, IdempotencyCallExecutionContext, IdempotencyStoreCallDeps,
    IdempotencyStoreCallParams, IdempotencyStoreCallPayload, IdempotencyStoreFamilyCallFuture,
    IdempotencyStoreFamilyReturn, IdempotencyStoreMemberMap, IdempotencyStoreRegisteredMember,
    SharedIdempotencyStorePort,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::interface::{
    IIdempotencyStoreContractSubjectFactory, IdempotencyStoreContractKind,
    IdempotencyStoreContractReport, IdempotencyStoreContractRunnerDeps,
    IdempotencyStoreContractRunnerParams, IdempotencyStoreContractRunnerPayload,
    IdempotencyStoreContractRunnerReturn, IdempotencyStoreContractViolation,
    IdempotencyStoreOutputConformanceCheck, PrepareRegisteredMemberParams,
    PrepareRegisteredMemberPayload, PrepareRegisteredMemberReturn, RunIdempotencyStoreContractFn,
    SharedIdempotencyStoreContractSubjectFactory,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    IdempotencyCallExecutionContextOverrides, IdempotencyStoreCallDepsOverrides,
    IdempotencyStoreCallParamsOverrides, IdempotencyStoreCallPayloadOverrides,
    IdempotencyStoreContractReportOverrides, IdempotencyStoreContractRunnerDepsOverrides,
    IdempotencyStoreContractRunnerParamsOverrides, IdempotencyStoreContractRunnerPayloadOverrides,
    IdempotencyStoreRegisteredMemberOverrides, PrepareRegisteredMemberParamsOverrides,
    PrepareRegisteredMemberPayloadOverrides, build_idempotency_call_execution_context,
    build_idempotency_store_call_deps, build_idempotency_store_call_params,
    build_idempotency_store_call_payload, build_idempotency_store_contract_report,
    build_idempotency_store_contract_runner_deps, build_idempotency_store_contract_runner_params,
    build_idempotency_store_contract_runner_payload, build_idempotency_store_registered_member,
    build_prepare_registered_member_params, build_prepare_registered_member_payload,
    mock_call_idempotency_store, mock_run_idempotency_store_consumer_contract,
    mock_run_idempotency_store_producer_contract, run_idempotency_store_consumer_contract,
    run_idempotency_store_producer_contract,
};

use tracing::Instrument;

use self::dispatch::execute_idempotency_store_call;

/// Sole production family-call entrypoint into `idempotency-store-port`, enforcing member selection, pre-dispatch form acceptance, borrow-only envelope and receipt validation with single-use move recovery, direct workspace `tracing` instrumentation, and post-invoke output-form conformance.
///
/// # Examples
///
/// ```
/// // Covers: XA-03, BRANCH-DISPATCH-AND-OUTPUT-CONFORMANT, BRANCH-UNSELECTED-MEMBER-IDENTIFIER
/// // Contract: call_idempotency_store dispatches admitted operations to the selected registered port member returning conformant outputs unwrapped, and refuses unselected members pre-custody under ValueRefusal.
/// // Arrange: one registered Redb IIdempotencyStorePort member, empty fallback deps, holder-scoped RenewStageLease plan parameters, and a valid RenewStageLease call payload.
/// // Act: invoke call_idempotency_store first against empty deps and second against the registered Redb member.
/// // Assert: empty deps fails with the whole expected ValueRefusal UnselectedIdentifier(Redb) error, and registered deps resolves to Ok(IdempotencyStoreOutput::StageLeaseRenewed) bound to the holder namespace and stage_key.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, FencingToken, IdempotencyScopeKind,
///     STAGE_IDENTITY_DIGEST_BYTE_LENGTH, SettlementOutcomeRecordVersion, StageIdempotencyKey,
///     StageIdempotencyKeyConstructorParams,
/// };
/// use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
/// use idempotency_store_port::call::{
///     IdempotencyCallExecutionContext, IdempotencyStoreCallDeps, IdempotencyStoreCallParams,
///     IdempotencyStoreCallPayload, IdempotencyStoreRegisteredMember, call_idempotency_store,
/// };
/// use idempotency_store_port::declaration::{
///     DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
///     IdempotencyRecordTableKind, IdempotencyStoreDeclaration,
///     IdempotencyStoreDeclarationConstructorParams, IdempotencyStoreIdentifier,
///     IdempotencyStoreInputForm, IdempotencyStoreOperationKind, IdempotencyStoreOutputForm,
///     IdempotencyStorePlanParams, LeaseDurationBounds, LeaseDurationBoundsConstructorParams,
///     MAX_LEASE_DURATION_MILLIS, MAX_RETENTION_DURATION_MILLIS, MIN_LEASE_DURATION_MILLIS,
///     MIN_RETENTION_DURATION_MILLIS, RetentionAndLeasePolicy,
///     RetentionAndLeasePolicyConstructorParams, RetentionBounds,
///     RetentionBoundsConstructorParams,
/// };
/// use idempotency_store_port::error::{
///     IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
///     IdempotencyStorePreCustodyRefusal, PreCustodyRefusalErrorParams,
/// };
/// use idempotency_store_port::port::{
///     IIdempotencyStorePort, IdempotencyStoreCallFuture, IdempotencyStoreInput,
///     IdempotencyStoreOutput, IdempotencyStorePayload, IdempotencyStorePortParams,
///     RenewStageLeaseRequest, StageLeaseRenewedResponse,
/// };
///
/// struct RenewAdapter {
///     fallback_key: StageIdempotencyKey,
/// }
///
/// impl IIdempotencyStorePort for RenewAdapter {
///     fn invoke<'a>(
///         &'a self,
///         params: IdempotencyStorePortParams,
///         payload: IdempotencyStorePayload,
///     ) -> IdempotencyStoreCallFuture<'a> {
///         let stage_key = match payload.input {
///             IdempotencyStoreInput::RenewStageLease(req) => req.stage_key,
///             IdempotencyStoreInput::AcquireStageLease(req) => req.stage_key,
///             IdempotencyStoreInput::ResumeStageByKey(req) => req.stage_key,
///             IdempotencyStoreInput::SettleStageOutcome(req) => req.outcome_record.stage_key(),
///             IdempotencyStoreInput::ClaimSingleUseOutputs(req) => req.stage_key,
///             IdempotencyStoreInput::CheckpointSagaRun(_)
///             | IdempotencyStoreInput::ListLapsedRecords(_)
///             | IdempotencyStoreInput::PurgeExpiredRecords(_) => self.fallback_key,
///         };
///         let out = IdempotencyStoreOutput::StageLeaseRenewed(Box::new(
///             StageLeaseRenewedResponse {
///                 output_form: IdempotencyStoreOutputForm::StageLeaseRenewed {
///                     namespace: params.plan_params.namespace().clone(),
///                     scope_kind: stage_key.scope_kind(),
///                 },
///                 stage_key,
///                 active_fencing_token: FencingToken::initial(),
///                 renewed_at_unix_millis: 1_700_000_001_500,
///                 lease_expires_at_unix_millis: 1_700_000_006_500,
///             },
///         ));
///         Box::pin(std::future::ready(Ok(out)))
///     }
/// }
///
/// // Arrange
/// let declaration = IdempotencyStoreDeclaration::try_new(
///     IdempotencyStoreDeclarationConstructorParams {
///         identifier: IdempotencyStoreIdentifier::Redb,
///         supported_tables: BTreeSet::from(IdempotencyRecordTableKind::ALL),
///         supported_operations: BTreeSet::from(IdempotencyStoreOperationKind::ALL),
///         supported_record_versions: BTreeSet::from(SettlementOutcomeRecordVersion::ALL),
///         lease_duration_bounds: LeaseDurationBounds::try_new(
///             LeaseDurationBoundsConstructorParams {
///                 min_millis: MIN_LEASE_DURATION_MILLIS,
///                 max_millis: MAX_LEASE_DURATION_MILLIS,
///             },
///         )?,
///         retention_bounds: RetentionBounds::try_new(RetentionBoundsConstructorParams {
///             min_millis: MIN_RETENTION_DURATION_MILLIS,
///             max_millis: MAX_RETENTION_DURATION_MILLIS,
///         })?,
///         max_fingerprint_slots: 8,
///         max_single_use_custody_slots: 8,
///         max_saga_compensable_stages: 16,
///         max_scan_batch_records: 128,
///         enforces_at_rest_secret_encryption: true,
///         can_raise_post_admission_failure: true,
///     },
/// )?;
/// let namespace = IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///     namespace: "stage.escrow.call".to_owned(),
/// })?;
/// let timing_policy = RetentionAndLeasePolicy::try_new(
///     RetentionAndLeasePolicyConstructorParams {
///         lease_duration_millis: 5_000,
///         retention_duration_millis: 60_000,
///     },
/// )?;
/// let plan_params = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
///     namespace: namespace.clone(),
///     timing_policy,
///     primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
///     additional_tables: BTreeSet::new(),
///     primary_operation: IdempotencyStoreOperationKind::RenewStageLease,
///     additional_operations: BTreeSet::new(),
/// });
/// let run_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::SagaRun,
///     correlation_id: [0x31_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x32_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let stage_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x31_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x33_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_100,
/// })?;
/// let make_payload = || IdempotencyStoreCallPayload {
///     execution_context: IdempotencyCallExecutionContext {
///         run_key,
///         call_started_at_unix_millis: 1_700_000_001_000,
///     },
///     operation_slots: IdempotencyStoreOperationSlotForms::RenewStageLease {
///         scope_kind: IdempotencyScopeKind::StageExecution,
///     },
///     store_payload: IdempotencyStorePayload {
///         input_form: IdempotencyStoreInputForm::RenewStageLease {
///             scope_kind: IdempotencyScopeKind::StageExecution,
///         },
///         input: IdempotencyStoreInput::RenewStageLease(RenewStageLeaseRequest {
///             stage_key,
///             fencing_token: FencingToken::initial(),
///         }),
///     },
/// };
/// let empty_deps = IdempotencyStoreCallDeps {
///     members: BTreeMap::new(),
/// };
/// let registered_deps = IdempotencyStoreCallDeps {
///     members: BTreeMap::from([(
///         IdempotencyStoreIdentifier::Redb,
///         IdempotencyStoreRegisteredMember {
///             declaration,
///             port: Arc::new(RenewAdapter {
///                 fallback_key: stage_key,
///             }),
///         },
///     )]),
/// };
/// let params = IdempotencyStoreCallParams {
///     identifier: IdempotencyStoreIdentifier::Redb,
///     plan_params,
/// };
/// let expected_refused_err =
///     IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
///         disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
///         operation_kind: IdempotencyStoreOperationKind::RenewStageLease,
///         member_identifier: Some(IdempotencyStoreIdentifier::Redb),
///         refusal: IdempotencyStorePreCustodyRefusal::UnselectedIdentifier {
///             identifier: IdempotencyStoreIdentifier::Redb,
///         },
///         unconsumed_single_use_slots: Vec::new(),
///     });
/// let mut cx = Context::from_waker(Waker::noop());
///
/// // Act
/// let mut refused_fut = call_idempotency_store(&empty_deps, params.clone(), make_payload());
/// let Poll::Ready(Err(refused_err)) = refused_fut.as_mut().poll(&mut cx) else {
///     return Err("expected ready unselected error".into());
/// };
/// let mut ok_fut = call_idempotency_store(&registered_deps, params, make_payload());
/// let Poll::Ready(Ok(output)) = ok_fut.as_mut().poll(&mut cx) else {
///     return Err("expected ready renewed output".into());
/// };
///
/// // Assert
/// assert_eq!(refused_err, expected_refused_err);
/// assert!(matches!(
///     output,
///     IdempotencyStoreOutput::StageLeaseRenewed(ref renewed)
///         if renewed.output_form.namespace() == &namespace && renewed.stage_key == stage_key
/// ));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn call_idempotency_store<'a>(
    deps: &'a IdempotencyStoreCallDeps,
    params: IdempotencyStoreCallParams,
    payload: IdempotencyStoreCallPayload,
) -> IdempotencyStoreFamilyCallFuture<'a> {
    let span = tracing::info_span!(
        "idempotency_store_call",
        run_key_scope = payload.execution_context.run_key.scope_kind().name(),
        run_key_issued_at_unix_millis = payload.execution_context.run_key.issued_at_unix_millis(),
        stage_namespace = params.plan_params.namespace().as_str(),
        operation_kind = payload.store_payload.input_form.operation_kind().name(),
        target_table = payload.store_payload.input_form.target_table_kind().name(),
        member_identifier = params.identifier.name(),
    );
    Box::pin(execute_idempotency_store_call(deps, params, payload).instrument(span))
}

const _: CallIdempotencyStoreFn = call_idempotency_store;
