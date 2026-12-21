//! Lapsed-lease operating-system service registration reconciliation entrypoint over [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`idempotency_store_port::port`], [`idempotency_store_port::acceptance`], [`idempotency_store_port::call`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], and [`protocol_products::merkle_commitment`].
//!
//! This irreversible-family reconciliation folder sits in `lifecycle-port` above [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], and `idempotency-store-port` (`declaration`, `error`, `port`, `acceptance`, and `call`), below `lifecycle-port/port_substitute`, `plan-orchestrator/completer`, `apps/installer`, and `apps/daemon`, with zero dependency on `crate::call`, zero concrete, adapter, or vendor types, and zero direct operating-system clock, entropy, filesystem, or service-supervisor calls.
//! It owns `reconcile_lifecycle`, the single asynchronous four-slot reconciliation entrypoint reclaiming lapsed `FencingToken` stage leases across single-instance lock mutations (`AcquireLock`, `ReleaseLock`), reboot-persistent daemon service mutations (`InstallService`, `StartService`, `StopService`, `RestartService`, `EnableService`, `RemoveService`), and provisional saga completions (`FinalizeService`, `CompensateService`) without duplicating irreversible host mutations, stranding move-only `SingleUseLifecycleAuthorizationProduct` custody, or persisting errors or error codes in durable outcome records.
//! Checking lapsed-lease status first through read-only `ListLapsedRecords` on `call_idempotency_store` prevents touching `ILifecyclePort` on already-settled, currently live, or unknown keys while keeping the record lapsed ahead of OS inspection or key-only `LifecycleInvocationEnvelope::ResumeByKey` port dispatch, eliminating self-inflicted `LiveLeaseConflict` when the selected `ILifecyclePort` adapter shares the holder-scoped `IdempotencyNamespace` and guaranteeing monotonic `FencingToken` advancement before any direct `SettleStageOutcome` write.
//!
//! Requirements:
//! - `XA-03`
//! - `SI-06`
//! - `IC-03`
//!
//! Architectural surface and owned types (decomposed across private single-responsibility submodules wired in `mod.rs` and re-exported flat at `crate::reconcile`, with zero shared word prefix or suffix across every closed enum's variants):
//! - Private-submodule decomposition (keeping every interface, execution, builder, and test file focused on one responsibility below the 600-line ceiling without nested node folders or barrel modules):
//!   - Public contract and trait implementations: `interface.rs` (constants, closed classification identifiers, `LifecycleUnresolvableReason`, four-slot aliases, and collaborator/input records, re-exporting `interface_outcomes` and `interface_errors`), `interface_outcomes.rs` (discrete success-arm records and `LifecycleReconcileSuccessReturn`), `interface_errors.rs` (`LifecycleReconcileValidationError` and `LifecycleReconcileError`), and `types_impl.rs` (canonical `.name()` spellings, resolution projections, descriptor-only `Debug`, `Display`, equality, `std::error::Error`, and inner-error extractors).
//!   - Execution and instrumentation submodules wired by `reconcile_lifecycle` in `mod.rs`: `intake_validation.rs` (pre-call parameter, member, operation, acceptance, execution-scope, and target-command checks), `store_ops.rs` (`ListLapsedRecords` discovery, settled replay, custody/fingerprint checks, and fenced `SettleStageOutcome` commits), `host_observation.rs` (child-key `InspectLock`/`InspectService` queries and deterministic host-state classification), `engine.rs` (`execute_reconcile` state machine), and `telemetry.rs` (`"lifecycle_reconcile"` span and secret-free outcome events).
//!   - Test-support and behavior-scoped unit-test submodules: `mock.rs` and `mock_outcomes.rs` behind `#[cfg(any(test, feature = "test-support"))]` (collaborator/input builders, outcome-flavor builders, and `mock_reconcile_lifecycle`), and `test.rs`, `test_validation.rs`, `test_store_discovery.rs`, `test_lapsed_summary.rs`, `test_inspection_errors.rs`, `test_host_matrix.rs`, `test_host_and_resume.rs`, `test_conflict_and_resume.rs`, `test_port_resume.rs`, `test_harness.rs`, and `test_port_harness.rs` behind `#[cfg(test)]`.
//! - Framing, child-key derivation, and bounded-scan constants:
//!   - `OBSERVED_LIFECYCLE_FACT_BYTE_LENGTH` (`13`, fixed non-secret big-endian observation-fact byte width `[LifecycleEncodingVersion::V1.wire_code(), operation.wire_code(), target_kind.wire_code(), status_or_registration_wire_code, runtime_or_zero_wire_code, ..observed_fencing_token.sequence().to_be_bytes()]` recorded in `ObservedServiceSettlement` within `MAX_OBSERVED_FACT_BYTE_LENGTH` from [`boundary_wrappers::idempotency_primitives`] with zero stored errors or error codes).
//!   - `RECONCILE_INSPECT_CHILD_LABEL_PREFIX` (`"chaintorrent.lifecycle-port.reconcile.inspect.v1"`, canonical prefix combined with `inspection_operation.name()` and `lapsed_fencing_token.sequence()` within `MAX_CHILD_IDENTITY_LABEL_BYTE_LENGTH` (`256`) for `StageIdempotencyKey::derive_child` when minting the deterministic read-only `InnerFamilyCall` inspection key).
//!   - `DEFAULT_RECONCILE_SCAN_BATCH_LIMIT` (`64_u16`, default `ListLapsedRecords` page ceiling within `1..=MAX_SCAN_BATCH_RECORDS` (`1_024_u16`) from [`idempotency_store_port::declaration`] used by `test-support` builders; keys with `issued_at_unix_millis > MIN_ISSUED_AT_UNIX_MILLIS` probe `batch_limit: 1` immediately past their exact `issued_at_unix_millis - 1` predecessor key, while keys at `MIN_ISSUED_AT_UNIX_MILLIS` paginate in `scan_batch_limit` pages until reaching or passing `stage_key`).
//! - Closed reconciliation classification identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`):
//!   - `LifecycleHostObservationKind` (`Applied`, `PendingExecution`, `ConflictObserved`, `UnresolvableState`), exposing `ALL` in strictly ascending `Ord` order, total lowercase snake-case `const fn name(self) -> &'static str` (`"applied"`, `"pending_execution"`, `"conflict_observed"`, `"unresolvable_state"`), and `std::fmt::Display` writing `self.name()`.
//!   - `LifecycleReconcileResolutionKind` (`AlreadySettledReplay`, `SettledFromHostObservation`, `SettledObservedConflict`, `ResumedThroughPort`, `OperatorEscalationRequired`), exposing `ALL` in strictly ascending `Ord` order, total lowercase snake-case `const fn name(self) -> &'static str` (`"already_settled_replay"`, `"settled_from_host_observation"`, `"settled_observed_conflict"`, `"resumed_through_port"`, `"operator_escalation_required"`), and `std::fmt::Display` writing `self.name()`.
//!   - `LifecycleUnresolvableReason` (`FailedRuntimeState`, `TransitionalRuntime { runtime_state: LifecycleServiceRuntimeState }`, `InspectionUnsupportedWithoutCrashRepetition { member: LifecycleIdentifier, operation: LifecycleOperationKind }`), formatting canonical `.name()` spellings from [`crate::declaration`] in `std::fmt::Display` with zero raw secrets or `Debug` text.
//! - Four-slot standalone reconciliation aliases, collaborator `deps`, `params`, and `payload` objects in `interface.rs`, and `reconcile_lifecycle` in `mod.rs`:
//!   - Named collaborator, map, two-arm return, `Send` future, and function-pointer aliases:
//!     - `SharedLifecyclePort` (`Arc<dyn ILifecyclePort>` over `ILifecyclePort` from [`crate::port`]) and `LifecycleReconcileMemberMap` (`BTreeMap<LifecycleIdentifier, LifecycleReconcileMember>` over `LifecycleIdentifier` from [`crate::declaration`], using ordered `BTreeMap` for deterministic member lookup).
//!     - `LifecycleReconcileReturn` (`Result<LifecycleReconcileSuccessReturn, LifecycleReconcileError>`), `LifecycleReconcileFuture<'a>` (`Pin<Box<dyn std::future::Future<Output = LifecycleReconcileReturn> + Send + 'a>>`), and `LifecycleReconcileFn` (`for<'a> fn(&'a LifecycleReconcileDeps, LifecycleReconcileParams, LifecycleReconcilePayload) -> LifecycleReconcileFuture<'a>`), implemented by `pub fn reconcile_lifecycle<'a>(deps: &'a LifecycleReconcileDeps, params: LifecycleReconcileParams, payload: LifecycleReconcilePayload) -> LifecycleReconcileFuture<'a>`.
//!   - `LifecycleReconcileMember { pub declaration: LifecycleMemberDeclaration, pub port: SharedLifecyclePort }` (`Clone`, `Send + Sync + 'static`, custom `std::fmt::Debug` formatting `declaration` alone without requiring `Debug` on `dyn ILifecyclePort` or exposing private adapter state), pairing each registered `ILifecyclePort` handle with its static `LifecycleMemberDeclaration` from [`crate::declaration`].
//!   - `LifecycleReconcileDeps { pub idempotency_store: IdempotencyStoreCallDeps, pub lifecycle_members: LifecycleReconcileMemberMap }` (`Clone`, `Debug`, `Send + Sync + 'static`), holding solely `IdempotencyStoreCallDeps` from [`idempotency_store_port::call`] and the registered `ILifecyclePort` members keyed by `LifecycleIdentifier` with zero unused collaborator handles.
//!   - `LifecycleReconcileParams { pub store_call_params: IdempotencyStoreCallParams, pub lifecycle_member: LifecycleIdentifier, pub stage_plan_params: LifecycleStagePlanParams }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), pairing the holder-scoped `IdempotencyStoreCallParams` (`IdempotencyStoreIdentifier` and `IdempotencyStorePlanParams` from [`idempotency_store_port::declaration`] and [`idempotency_store_port::call`]) with the selected `LifecycleIdentifier` and `LifecycleStagePlanParams` from [`crate::declaration`].
//!   - `LifecycleFingerprintCheck { pub secret: SecretWrapper, pub digest_key: SecretWrapper, pub context: Vec<u8> }` (`Clone`, `Send + Sync + 'static`, custom `std::fmt::Debug` formatting `secret` and `digest_key` via `SecretWrapper`'s form-descriptor-only `Debug` alongside `context_byte_length` with zero raw secret or key bytes, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq` over constant-time `SecretWrapper` equality from [`boundary_wrappers::secret_wrapper`]), enabling optional `LifecycleCommandProduct::input_fingerprint` verification against the store record's `InputFingerprint` on command-only stages (`LifecycleAuthorizationSlotForm::Absent`).
//!   - `LifecycleInspectTarget { pub target_command: LifecycleCommandProduct, pub fingerprint_check: Option<LifecycleFingerprintCheck> }` and closed reconciliation target `LifecycleReconcileTarget` (`InspectWithCommand(Box<LifecycleInspectTarget>)`, `ResumeByKeyOnly`; both `Clone`, `Send + Sync + 'static`, descriptor-only `Debug`, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`), distinguishing command-guided OS state inspection ahead of settlement or resumption from key-only completer resumption (`LifecycleInvocationEnvelope::ResumeByKey`).
//!   - `LifecycleReconcilePayload { pub run_key: StageIdempotencyKey, pub stage_key: ExecutionStageIdempotencyKey, pub observed_at_unix_millis: u64, pub scan_batch_limit: u16, pub lapsed_filter: Option<LapsedRecordFilter>, pub expected_fingerprint: Option<InputFingerprint>, pub target: LifecycleReconcileTarget }` (`Clone`, `Send + Sync + 'static`, descriptor-only `Debug`, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`), carrying the enclosing `run_key` and non-`SagaRun` `stage_key` from [`boundary_wrappers::idempotency_primitives`], the caller's `clock-port`-supplied `observed_at_unix_millis` (`>= MIN_ISSUED_AT_UNIX_MILLIS`), the bounded `ListLapsedRecords` page ceiling (`>= 1`), optional `LapsedRecordFilter` from [`idempotency_store_port::port`], optional `expected_fingerprint`, and `LifecycleReconcileTarget`.
//! - Discrete success-arm flavor records and `LifecycleReconcileSuccessReturn` in `interface_outcomes.rs` (nested inside the `Ok` arm of `LifecycleReconcileReturn`):
//!   - `ReconciledSettledReplay` (`Clone`, `Debug`, `PartialEq`, `Eq`; `pub stage_key: ExecutionStageIdempotencyKey`, `pub settled_fencing_token: FencingToken`, `pub settled_at_unix_millis: u64`, `pub retention_expires_at_unix_millis: u64`, `pub output: LifecycleFamilyOutput`), returned when `stage_key` is already settled in `idempotency-store-port` with `OutputProducts` (`LifecycleOutcomeProduct` restored via `LifecycleOutcomeProduct::decode_from_outcome_slot`) without invoking `ILifecyclePort`.
//!   - `ReconciledHostObservation` (`Clone`, `Debug`, `PartialEq`, `Eq`; `pub stage_key: ExecutionStageIdempotencyKey`, `pub previous_lapsed_token: FencingToken`, `pub settled_fencing_token: FencingToken`, `pub settled_at_unix_millis: u64`, `pub retention_expires_at_unix_millis: u64`, `pub output: LifecycleFamilyOutput`), returned when `InspectLock` or `InspectService` proves the target lock or daemon service mutation already settled on the host (`LifecycleHostObservationKind::Applied`), after reclaiming the lapsed lease via `ResumeStageByKey` and committing `OutputProducts` via `SettleStageOutcome` under `settled_fencing_token` (scrubbing and erasing any in-flight `SingleUseWrapper` custody from [`boundary_wrappers::single_use_wrapper`]).
//!   - `ReconciledConflictSettlement` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, form-descriptor-only `Debug`, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`; `pub stage_key: ExecutionStageIdempotencyKey`, `pub previous_lapsed_token: FencingToken`, `pub settled_fencing_token: FencingToken`, `pub observed_outcome: ObservedSettlementOutcomeRecord`, `pub retention_expires_at_unix_millis: u64`, `pub released_unconsumed_inputs: RecoveredSingleUseInputs`):
//!     Returned when `InspectLock` or `InspectService` observes a definitive non-effect host conflict (`CounterpartyStateOccupied`, `NoEffectObserved`, or `RevertedOnServiceState`), after reclaiming the lapsed lease via `ResumeStageByKey` and committing data-only `ObservedServiceSettlement` (`ObservedSettlementOutcomeRecord` from [`idempotency_store_port::declaration`]) via `SettleStageOutcome`, preserving any `NoEffectObserved`-released single-use inputs by move inside `RecoveredSingleUseInputs` from [`idempotency_store_port::error`].
//!   - `ReconciledPortExecution` (`Clone`, `Debug`, `PartialEq`, `Eq`; `pub stage_key: ExecutionStageIdempotencyKey`, `pub previous_lapsed_token: FencingToken`, `pub settled_fencing_token: FencingToken`, `pub settled_at_unix_millis: u64`, `pub retention_expires_at_unix_millis: u64`, `pub output: LifecycleFamilyOutput`), returned when `LifecycleHostObservationKind::PendingExecution` or `LifecycleReconcileTarget::ResumeByKeyOnly` resumes the unsettled mutation through `ILifecyclePort::invoke` (`LifecycleInvocationEnvelope::ResumeByKey`) and confirms durable `OutputProducts` settlement in `idempotency-store-port` (committing `SettleStageOutcome` directly when the port member left the store record unsettled).
//!   - `ReconcileEscalationNotice` (`Clone`, `Debug`, `PartialEq`, `Eq`; `pub stage_key: ExecutionStageIdempotencyKey`, `pub lapsed_fencing_token: FencingToken`, `pub lease_expires_at_unix_millis: u64`, `pub reason: LifecycleUnresolvableReason`), returned without fabricating a false settlement when the host reports a wedged `Failed` or transitional `Starting`/`Stopping` supervisor state or when the selected member omits `InspectLock`/`InspectService` without `crash_repetition_admitted`, enabling `plan-orchestrator/completer` to escalate the unresolvable record through `operator-escalation-port`.
//!   - `LifecycleReconcileSuccessReturn` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, form-descriptor-only `Debug`, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`) enumerating `AlreadySettled(Box<ReconciledSettledReplay>)`, `SettledFromHost(Box<ReconciledHostObservation>)`, `ObservedConflict(Box<ReconciledConflictSettlement>)`, `Resumed(Box<ReconciledPortExecution>)`, and `EscalationRequired(Box<ReconcileEscalationNotice>)` (boxing multi-field structs with uniquely owned `Box<...>` to prevent `clippy::large_enum_variant` stack inflation), exposing `pub const fn resolution_kind(&self) -> LifecycleReconcileResolutionKind`.
//! - Secret-free uniquely owned thread-safe validation and reconciliation error types in `interface_errors.rs` (`Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes):
//!   - `LifecycleReconcileValidationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`), delegating `std::error::Error::source` on `TargetCommand`, `SettledOutcomeDecode`, `OutcomeRecordAssembly`, and `IdempotencyPrimitive` and returning `None` on local variants:
//!     - Pre-call intake variants: `ZeroObservationTimestamp`, `ScanBatchZero`, `UnselectedMember { identifier: LifecycleIdentifier }`, `ReadOnlyInspection { operation: LifecycleInspectionOperation }`, `ExecutionScopeMismatch { operation: LifecycleOperationKind, actual_scope: ExecutionIdempotencyScopeKind }`, and `TargetCommand(LifecycleDeclarationError)`.
//!     - Store-summary, settlement, and inspection-conformance variants: `CustodySlotMismatch { expected_slots: usize, actual_slots: usize }`, `RecordedFingerprintMismatch { recorded: InputFingerprint, computed: InputFingerprint }`, `UnexpectedStoreOutput { expected_operation: IdempotencyStoreOperationKind, actual_operation: IdempotencyStoreOperationKind }`, `SettledOutcomeDecode(LifecycleDeclarationError)`, `OutcomeRecordAssembly(IdempotencyStoreDeclarationError)`, `IdempotencyPrimitive(IdempotencyPrimitiveError)`, and `UnexpectedInspectionTarget { expected_target: LifecycleTargetKind, actual_target: LifecycleTargetKind, expected_unit: LifecycleUnitName, actual_unit: LifecycleUnitName }`.
//!   - `LifecycleReconcileError` (move-only `!Clone`, `!Copy`, unconditional `PartialEq` and `Eq`, form-descriptor-only `Debug`, secret-free `Display`, `std::error::Error`), enumerating `Validation(Box<LifecycleReconcileValidationError>)` (boxed because `RecordedFingerprintMismatch` carries two `64`-byte `InputFingerprint` digests, keeping `LifecycleReconcileError` below the `128`-byte `clippy::result_large_err` ceiling with zero source-level lint suppressions), `Acceptance(LifecycleCompositionRefusal)` (from [`crate::acceptance`]), `IdempotencyStore(Box<IdempotencyStoreError>)` (from [`idempotency_store_port::error`]), and `LifecyclePort(Box<LifecycleError>)` (from [`crate::error`]).
//!     Surfaces every carried error intact via `std::error::Error::source`, non-consuming borrows `idempotency_store_error(&self) -> Option<&IdempotencyStoreError>` and `lifecycle_error(&self) -> Option<&LifecycleError>`, and consuming extractors `into_idempotency_store_error(self) -> Option<IdempotencyStoreError>` and `into_lifecycle_error(self) -> Option<LifecycleError>`.
//! - Deterministic host-observation rules, direct workspace `tracing` instrumentation, and `#[cfg(any(test, feature = "test-support"))]` builders:
//!   - Host observation compares decoded `LifecycleLockOutcomeView` and `LifecycleServiceOutcomeView` fields (`PrincipalId` and `CompatibilitySuiteId` from [`protocol_products::deployment_identity`], `MerkleRootProduct` over `CtMerkle512Root` from [`protocol_products::merkle_commitment`], `LifecycleUnitName`, `LifecycleLockStatus`, `LifecycleServiceRegistrationState`, `LifecycleServiceRuntimeState`, and `FencingToken::compare_to_grant` against `lapsed_fencing_token`) to classify every `LifecycleOperationKind` and `LifecycleFinalityMode` (`Compensable` vs `Resumable`) deterministically without wildcards.
//!   - Direct workspace `tracing` runs every `reconcile_lifecycle` future inside an `"lifecycle_reconcile"` `tracing::info_span!` (via `tracing::Instrument::instrument` with zero non-`Send` span guard or lock held across `.await`) carrying `run_key_scope`, `run_key_issued_at_unix_millis`, `stage_key_scope`, `stage_namespace`, `stage_operation`, `member_identifier`, and `store_member_identifier`, emits a `"timing_policy.lease_duration_millis"` event whenever a lapsed stage lease is observed, and emits a secret-free outcome `tracing` event on every exit carrying `duration_millis` (via `u64::saturating_sub`) alongside canonical resolution spellings or `LIFECYCLE_CAPABILITY_NAME` / `LifecycleDisposition::name` / `LifecycleRefusalDetail` / `IdempotencyStoreError::instrumentation_summary` identifiers and form descriptors.
//!   - Behind `#[cfg(any(test, feature = "test-support"))]` in `mock.rs` and `mock_outcomes.rs` (zero mock variants in production identifiers, zero `unsafe`, and zero source-level `dead_code` suppressions):
//!     - Collaborator and input builders (`<Type>Overrides` with `#[derive(Default)]` and `build_<type>`): `LifecycleReconcileMember` (taking handed `port: SharedLifecyclePort` ahead of `overrides`), `LifecycleReconcileDeps` (defaulting `idempotency_store` with `build_idempotency_store_port_substitute` from `idempotency_store_port::port_substitute` under `IdempotencyStoreIdentifier::Redb`), `LifecycleReconcileParams`, `LifecycleFingerprintCheck`, `LifecycleInspectTarget`, `LifecycleReconcilePayload`, and closed-union builder `build_lifecycle_reconcile_target`.
//!     - Outcome flavor builders and standalone function mock: `ReconciledSettledReplay`, `ReconciledHostObservation`, `ReconciledConflictSettlement`, `ReconciledPortExecution`, `ReconcileEscalationNotice`, `build_lifecycle_reconcile_success_return`, and `mock_reconcile_lifecycle` implementing `LifecycleReconcileFn` with zero extra parameters and zero call-recording state.
//!
//! Branches (canonical closed-set ordering, identifier spellings, resolution projections, and secret-free diagnostics and error extractors):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: closed-set members of `LifecycleHostObservationKind::ALL` and `LifecycleReconcileResolutionKind::ALL`, parameterized `LifecycleUnresolvableReason` values, or `LifecycleReconcileParams` records are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` ranks `LifecycleHostObservationKind::ALL` and `LifecycleReconcileResolutionKind::ALL` in strictly ascending declaration order and orders `LifecycleUnresolvableReason` and `LifecycleReconcileParams` deterministically by variant then fields in declared order.
//!   Dependency: `Ord::cmp`.
//!   Outcome: every `ALL` slice is strictly ascending under `Ord`, collecting reversed `ALL` into `BTreeSet` reproduces `ALL`, and parameterized records order deterministically.
//! - `BRANCH-IDENTIFIER-SPELLING-AND-PROJECTIONS`:
//!   Condition: any variant of `LifecycleHostObservationKind` or `LifecycleReconcileResolutionKind` is queried via `name(self)` or formatted via `std::fmt::Display`, `LifecycleUnresolvableReason` is formatted via `std::fmt::Display`, or `LifecycleReconcileSuccessReturn` is queried via `resolution_kind(&self)`.
//!   Decision: exhaustive `match` maps each unit identifier to its distinct lowercase snake-case `&'static str` spelling (written verbatim by `Display`), formats `LifecycleUnresolvableReason` from canonical `.name()` spellings (`LifecycleServiceRuntimeState::name`, `LifecycleIdentifier::name`, `LifecycleOperationKind::name` from [`crate::declaration`]), and projects each `LifecycleReconcileSuccessReturn` arm onto its matching `LifecycleReconcileResolutionKind`.
//!   Dependency: `LifecycleServiceRuntimeState::name`, `LifecycleIdentifier::name`, `LifecycleOperationKind::name`, and `std::fmt::Formatter::write_str`.
//!   Outcome: returns distinct static spellings or `LifecycleReconcileResolutionKind` and writes secret-free canonical `Display` output.
//! - `BRANCH-DEBUG-DISPLAY-AND-ERROR-RECOVERY`:
//!   Condition: `LifecycleReconcileMember`, `LifecycleFingerprintCheck`, `LifecycleInspectTarget`, `LifecycleReconcileTarget`, `LifecycleReconcilePayload`, `ReconciledConflictSettlement`, `LifecycleReconcileSuccessReturn`, `LifecycleReconcileValidationError`, or `LifecycleReconcileError` is formatted via `Debug` or `Display`, inspected via `std::error::Error::source`, `idempotency_store_error`, or `lifecycle_error`, or consumed via `into_idempotency_store_error` or `into_lifecycle_error`.
//!   Decision: `Debug` renders `declaration` alone on `LifecycleReconcileMember`, form-descriptor-only `SecretWrapper` output plus `context_byte_length` on `LifecycleFingerprintCheck`, and descriptor-only metadata across custody-bearing records with zero raw secret or single-use nonce bytes; `Display` formats canonical identifier spellings and inner error `Display` messages; `Error::source` delegates to carried inner errors on `TargetCommand`, `SettledOutcomeDecode`, `OutcomeRecordAssembly`, `IdempotencyPrimitive`, `Validation`, `Acceptance`, `IdempotencyStore`, and `LifecyclePort` (returning `None` on local validation variants); and `idempotency_store_error` / `lifecycle_error` / `into_idempotency_store_error` / `into_lifecycle_error` borrow or move out the intact inner family error.
//!   Dependency: `SecretWrapper::fmt` from [`boundary_wrappers::secret_wrapper`], `RecoveredSingleUseInputs::fmt` and `IdempotencyStoreError::fmt` from [`idempotency_store_port::error`], `LifecycleCompositionRefusal::fmt` from [`crate::acceptance`], and `LifecycleError::fmt` from [`crate::error`].
//!   Outcome: emits secret-free diagnostics, surfaces intact `Error::source` references for typed downcasting, and recovers `IdempotencyStoreError` or `LifecycleError` unchanged by reference or by move.
//!
//! Branches (`reconcile_lifecycle` — pre-reconciliation validation and family acceptance):
//! - `BRANCH-RECONCILE-ZERO-TIMESTAMP-OR-BATCH-REFUSAL`:
//!   Condition: `payload.observed_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS` (`0_u64`), or `payload.scan_batch_limit == 0`.
//!   Decision: rejects uninitialized zero observation timestamp or zero-width `ListLapsedRecords` batch limit ahead of member lookup, store calls, or OS port dispatch, and emits the error outcome `tracing` event (`duration_millis = 0`) inside `"lifecycle_reconcile"`.
//!   Dependency: none.
//!   Outcome: returns a ready future resolving to `Err(LifecycleReconcileError::Validation(Box::new(LifecycleReconcileValidationError::ZeroObservationTimestamp)))` or `Err(LifecycleReconcileError::Validation(Box::new(LifecycleReconcileValidationError::ScanBatchZero)))`.
//! - `BRANCH-RECONCILE-UNSELECTED-MEMBER`:
//!   Condition: `payload.observed_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS`, `payload.scan_batch_limit >= 1`, and `deps.lifecycle_members.get(&params.lifecycle_member)` returns `None` or `Some(registered)` with `registered.declaration.identifier() != params.lifecycle_member`.
//!   Decision: refuses dispatch to an unregistered or miskeyed OS lifecycle member ahead of acceptance, store calls, or port invocation, and emits the error outcome `tracing` event (`duration_millis = 0`).
//!   Dependency: `BTreeMap::get` and `LifecycleMemberDeclaration::identifier` from [`crate::declaration`].
//!   Outcome: returns a ready future resolving to `Err(LifecycleReconcileError::Validation(Box::new(LifecycleReconcileValidationError::UnselectedMember { identifier: params.lifecycle_member })))`.
//! - `BRANCH-RECONCILE-READ-ONLY-INSPECTION-REFUSAL`:
//!   Condition: `params.lifecycle_member` resolves to a matching registered member, and `params.stage_plan_params.operation().into_narrowing()` is `LifecycleOperationNarrowing::Inspection(operation)`.
//!   Decision: refuses reconciliation on read-only `InspectLock` and `InspectService` stage plans because non-irreversible inspections hold zero durable idempotency store leases.
//!   Dependency: `LifecycleStagePlanParams::operation` and `LifecycleOperationKind::into_narrowing` from [`crate::declaration`].
//!   Outcome: returns a ready future resolving to `Err(LifecycleReconcileError::Validation(Box::new(LifecycleReconcileValidationError::ReadOnlyInspection { operation })))`.
//! - `BRANCH-RECONCILE-ACCEPTANCE-REFUSAL`:
//!   Condition: `params.stage_plan_params` names an irreversible `PrimaryMutation` or `SagaCompletion` on a registered member, and `accept_lifecycle(&LifecycleAcceptanceDeps, LifecycleAcceptanceParams { declaration: registered.declaration.clone(), plan_params: params.stage_plan_params }, LifecycleAcceptancePayload { input_forms: params.stage_plan_params.expected_input_forms(), received_single_use_form })` returns `Err(composition_refusal)`.
//!   Decision: refuses platform, privilege-scope, lock-scope, principal-width, binary-root-codec, operation, finality, crash-repetition, or single-use custody mismatches ahead of any store or OS supervisor call, surfacing `LifecycleCompositionRefusal` intact.
//!   Dependency: `accept_lifecycle` from [`crate::acceptance`], `LifecycleStagePlanParams::expected_input_forms`, `LifecycleStagePlanParams::authorization_slot`, and `LifecycleAuthorizationFormDescriptor::single_use_form_descriptor` from [`crate::declaration`].
//!   Outcome: returns a ready future resolving to `Err(LifecycleReconcileError::Acceptance(composition_refusal))`.
//! - `BRANCH-RECONCILE-EXECUTION-SCOPE-MISMATCH`:
//!   Condition: `accept_lifecycle` returns `Ok(accepted_forms)`, and `!accepted_forms.admitted_execution_scopes.contains(&payload.stage_key.execution_scope_kind())`.
//!   Decision: refuses `ExecutionStageIdempotencyKey` scopes incompatible with `params.stage_plan_params.operation()` (requiring `SagaFinalizer` on `FinalizeService`, `SagaCompensation` on `CompensateService`, and `StageExecution` or `InnerFamilyCall` on primary mutations) prior to store or OS port calls.
//!   Dependency: `ExecutionStageIdempotencyKey::execution_scope_kind` from [`boundary_wrappers::idempotency_primitives`] and `BTreeSet::contains`.
//!   Outcome: returns a ready future resolving to `Err(LifecycleReconcileError::Validation(Box::new(LifecycleReconcileValidationError::ExecutionScopeMismatch { operation: params.stage_plan_params.operation(), actual_scope: payload.stage_key.execution_scope_kind() })))`.
//! - `BRANCH-RECONCILE-INVALID-TARGET-COMMAND`:
//!   Condition: `accept_lifecycle` and execution-scope checks pass, `payload.target` is `LifecycleReconcileTarget::InspectWithCommand(inspect)`, and either `inspect.target_command.decode_receipt` under `accepted_forms.accepted_command_form` fails or `inspect.fingerprint_check` is `Some(check)` and `inspect.target_command.input_fingerprint` fails.
//!   Decision: validates the caller-supplied target `LifecycleCommandProduct` framing, unit-name syntax, bounded TTL/deadline, upstream `PrincipalId`/`CompatibilitySuiteId`/`MerkleRootProduct` wrappers, and optional `SecretWrapper`-keyed `KMAC256` input fingerprint ahead of external store or OS calls.
//!   Dependency: `LifecycleCommandProduct::decode_receipt` and `LifecycleCommandProduct::input_fingerprint` from [`crate::declaration`], and `SecretWrapper::expose_secret_bytes` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns a ready future resolving to `Err(LifecycleReconcileError::Validation(Box::new(LifecycleReconcileValidationError::TargetCommand(declaration_error))))`.
//!
//! Branches (`reconcile_lifecycle` — lapsed-lease store discovery, non-lapsed replay, and read-only host inspection):
//! - `BRANCH-RECONCILE-STORE-DISCOVERY-OR-REPLAY-ERROR`:
//!   Condition: read-only `ListLapsedRecords` via `call_idempotency_store` returns `Err(store_error)`, or `payload.stage_key` is absent from `ListLapsedRecords` and the subsequent authoritative `ResumeStageByKey` call via `call_idempotency_store` returns `Err(store_error)` (`LiveLeaseConflict`, `RecordNotFound`, `KeyPayloadMismatch`, `ReplayedFailure` carrying `ObservedSettlementOutcomeRecord`, `ReceiptFormRefusal`, `UnselectedIdentifier`, or an opaque store `MemberSource`).
//!   Decision: surfaces `store_error` unchanged inside `LifecycleReconcileError::IdempotencyStore(Box::new(store_error))` without invoking `ILifecyclePort` or altering store dispositions, refusal details, or opaque member error sources, and emits the error outcome `tracing` event.
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`], `IdempotencyStoreOperationSlotForms::to_input_form` from [`idempotency_store_port::acceptance`], and `IdempotencyStoreError::instrumentation_summary` from [`idempotency_store_port::error`].
//!   Outcome: resolves to `Err(LifecycleReconcileError::IdempotencyStore(Box::new(store_error)))`.
//! - `BRANCH-RECONCILE-NON-LAPSED-ALREADY-SETTLED-REPLAY`:
//!   Condition: `payload.stage_key` is absent from `ListLapsedRecords`, and `ResumeStageByKey` via `call_idempotency_store` returns `Ok(IdempotencyStoreOutput::StageResumedOrReplay(res))` with `StageResumeDecision::SettledReplay(settled_replay)`.
//!   Decision: extracts settled slot `0` from `settled_replay.outcome_record.envelope().payload()` and restores `LifecycleOutcomeProduct` via `LifecycleOutcomeProduct::decode_from_outcome_slot` under `accepted_forms.computed_outcome_form` without invoking `ILifecyclePort` (returning `Err(LifecycleReconcileError::Validation(Box::new(validation_error)))` on `SettledOutcomeDecode` or `UnexpectedStoreOutput` if the stored payload or response variant is non-conformant), and emits the `"already_settled_replay"` outcome `tracing` event.
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`], `IdempotencyOutcomeRecord::envelope` from [`idempotency_store_port::declaration`], `SettlementOutcomeEnvelope::payload` from [`boundary_wrappers::idempotency_primitives`], and `LifecycleOutcomeProduct::decode_from_outcome_slot` from [`crate::declaration`].
//!   Outcome: resolves to `Ok(LifecycleReconcileSuccessReturn::AlreadySettled(Box::new(ReconciledSettledReplay { stage_key: payload.stage_key, settled_fencing_token, settled_at_unix_millis, retention_expires_at_unix_millis, output: LifecycleFamilyOutput { outcome } })))` or `Err(LifecycleReconcileError::Validation(Box::new(validation_error)))`.
//! - `BRANCH-RECONCILE-LAPSED-SUMMARY-CUSTODY-OR-FINGERPRINT-MISMATCH`:
//!   Condition: `ListLapsedRecords` locates `lapsed_summary: LapsedStageLeaseSummary` for `payload.stage_key`, and either `lapsed_summary.custodied_slot_summaries` disagrees in count or `SingleUseCustodySlotForm::RawWrapper` descriptor with `accepted_forms.accepted_single_use_form`, `payload.expected_fingerprint` is `Some(expected)` with `lapsed_summary.input_fingerprint != expected`, or `payload.target` is `InspectWithCommand` on an `Absent`-authorization stage with `Some(computed_fingerprint)` differing from `lapsed_summary.input_fingerprint`.
//!   Decision: emits `"timing_policy.lease_duration_millis"` upon observing the lapsed lease and fails closed ahead of OS supervisor queries or lease mutation when persisted custody slots or fingerprints diverge from the reconciliation request.
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`] and `InputFingerprint::eq` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: resolves to `Err(LifecycleReconcileError::Validation(Box::new(LifecycleReconcileValidationError::CustodySlotMismatch { expected_slots, actual_slots })))` or `Err(LifecycleReconcileError::Validation(Box::new(LifecycleReconcileValidationError::RecordedFingerprintMismatch { recorded, computed })))`.
//! - `BRANCH-RECONCILE-INSPECTION-UNSUPPORTED-WITHOUT-CRASH-REPETITION`:
//!   Condition: `ListLapsedRecords` locates a matching `lapsed_summary`, `!registered.declaration.accepted_operations().contains(&inspection_operation.into_operation_kind())` (`InspectLock` on `SingleInstanceLock`, `InspectService` on `DaemonService`), and `!params.stage_plan_params.crash_repetition_admitted()`.
//!   Decision: refuses blind post-crash re-execution when the selected OS lifecycle member cannot query the outside supervisor or lock facility by identity and the stage plan does not admit crash repetition, leaving the lapsed record unsettled for operator escalation.
//!   Dependency: `LifecycleMemberDeclaration::accepted_operations`, `LifecycleInspectionOperation::into_operation_kind`, and `LifecycleStagePlanParams::crash_repetition_admitted` from [`crate::declaration`].
//!   Outcome: resolves to `Ok(LifecycleReconcileSuccessReturn::EscalationRequired(Box::new(ReconcileEscalationNotice { stage_key: payload.stage_key, lapsed_fencing_token: lapsed_summary.lapsed_fencing_token, lease_expires_at_unix_millis: lapsed_summary.lease_expires_at_unix_millis, reason: LifecycleUnresolvableReason::InspectionUnsupportedWithoutCrashRepetition { member: params.lifecycle_member, operation: params.stage_plan_params.operation() } })))`.
//! - `BRANCH-RECONCILE-HOST-INSPECTION-PORT-OR-RECEIPT-ERROR`:
//!   Condition: `ListLapsedRecords` locates a matching `lapsed_summary`, `payload.target` is `InspectWithCommand(inspect)`, `registered.declaration.accepted_operations()` contains `InspectLock` / `InspectService`, and deriving the deterministic `InnerFamilyCall` inspection key via `StageIdempotencyKey::derive_child`, invoking `registered.port.invoke` under `LifecycleStageEffectSpec::Inspection`, decoding `inspected_output.outcome` via `LifecycleOutcomeProduct::decode_receipt`, or verifying `(target_kind, service_unit_id)` agreement fails.
//!   Decision: surfaces `LifecycleError` from `registered.port.invoke` unchanged inside `LifecycleReconcileError::LifecyclePort(Box::new(port_error))` and maps child-key derivation, malformed inspection outcome encodings, or mismatched target/unit inspection responses onto `LifecycleReconcileError::Validation(Box::new(validation_error))` without mutating the lapsed store record.
//!   Dependency: `StageIdempotencyKey::derive_child` and `StageIdempotencyKey::into_narrowing` from [`boundary_wrappers::idempotency_primitives`], `LifecycleStagePlanParams::new` and `LifecycleOutcomeProduct::decode_receipt` from [`crate::declaration`], and `ILifecyclePort::invoke` from [`crate::port`].
//!   Outcome: resolves to `Err(LifecycleReconcileError::LifecyclePort(Box::new(port_error)))` or `Err(LifecycleReconcileError::Validation(Box::new(validation_error)))` (`IdempotencyPrimitive`, `SettledOutcomeDecode`, or `UnexpectedInspectionTarget`).
//!
//! Branches (`reconcile_lifecycle` — deterministic host-state classification, fenced store settlement, port resumption, and escalation):
//! - `BRANCH-RECONCILE-HOST-UNRESOLVABLE-ESCALATION`:
//!   Condition: decoded `InspectService` outcome observes `LifecycleServiceRuntimeState::Failed` on a non-cleanup, non-restart operation (`InstallService`, `StartService`, `StopService`, `EnableService`, or `FinalizeService`), or observes a transitional `LifecycleServiceRuntimeState::Starting` or `Stopping` runtime state across any daemon service operation.
//!   Decision: classifies the host state as `LifecycleHostObservationKind::UnresolvableState` (`FailedRuntimeState` or `TransitionalRuntime { runtime_state }`), leaves the lapsed store record unsettled so zero false settlement is persisted, and returns `EscalationRequired` for `plan-orchestrator/completer` to escalate through `operator-escalation-port`.
//!   Dependency: `LifecycleOutcomeProduct::decode_receipt` from [`crate::declaration`].
//!   Outcome: resolves to `Ok(LifecycleReconcileSuccessReturn::EscalationRequired(Box::new(ReconcileEscalationNotice { stage_key: payload.stage_key, lapsed_fencing_token: lapsed_summary.lapsed_fencing_token, lease_expires_at_unix_millis: lapsed_summary.lease_expires_at_unix_millis, reason })))`.
//! - `BRANCH-RECONCILE-HOST-APPLIED-DIRECT-SETTLEMENT`:
//!   Condition: decoded `InspectLock` or `InspectService` outcome matches `owner_principal` (`PrincipalId` from [`protocol_products::deployment_identity`]), `observed_fencing_token.compare_to_grant(lapsed_summary.lapsed_fencing_token)` is not `AheadOfGrant`, and any installed daemon service matches `(compatibility_suite_id, Some(binary_commitment))` (`CompatibilitySuiteId` and `MerkleRootProduct` over `CtMerkle512Root` from [`protocol_products::merkle_commitment`]).
//!   Also requires the observed lock or service state to satisfy the post-effect state of `params.stage_plan_params.operation()` (`HeldByCaller` at `lapsed_fencing_token` on `AcquireLock`; `Unlocked` on `ReleaseLock`; `ProvisionalPendingFinalize` on `Compensable` `InstallService` or expected `InstalledEnabled`/`InstalledDisabled` on `Resumable` `InstallService` and `FinalizeService`; `Running` on `StartService` and `lapsed_fencing_token`-matching `RestartService`; `Stopped` on `StopService`; strictly `registration_state == LifecycleServiceRegistrationState::InstalledEnabled` on `EnableService`; `NotInstalled` and `Stopped` on `RemoveService` and `CompensateService`).
//!   Because `LifecycleServiceOutcomeView` carries `registration_state` with no separate boot-enablement field, `EnableService` host observation classifies as `LifecycleHostObservationKind::Applied` strictly when `registration_state == LifecycleServiceRegistrationState::InstalledEnabled` (with matching `owner_principal`, `compatibility_suite_id`, `Some(binary_commitment)`, and non-`AheadOfGrant` `fencing_token`), classifying `InstalledDisabled` and `ProvisionalPendingFinalize` on `EnableService` as `LifecycleHostObservationKind::PendingExecution` so `reconcile_lifecycle` defers to `ILifecyclePort::invoke(LifecycleInvocationEnvelope::ResumeByKey)`.
//!   Decision: classifies the host state as `LifecycleHostObservationKind::Applied` without re-running the OS mutation, re-encodes the observed `LifecycleOutcomeView` with `provisional = accepted_forms.computed_outcome_form.is_provisional()` via `LifecycleOutcomeProduct::try_new` and `to_settled_output_slot`, reclaims the lapsed lease via `call_idempotency_store` (`ResumeStageByKey` — returning `Ok(AlreadySettled)` immediately if settled concurrently as `SettledReplay`, or propagating `Err(IdempotencyStore(_))` on `LiveLeaseConflict`/`ReplayedFailure`), and commits the `OutputProducts` `IdempotencyOutcomeRecord` via `call_idempotency_store` (`SettleStageOutcome`) under `resumed_stage.active_fencing_token` (scrubbing and erasing any in-flight `SingleUseWrapper` custody).
//!   Dependency: `FencingToken::compare_to_grant` and `SettlementOutcomeEnvelope::try_new` from [`boundary_wrappers::idempotency_primitives`], `LifecycleOutcomeProduct::try_new` and `LifecycleOutcomeProduct::to_settled_output_slot` from [`crate::declaration`], `IdempotencyOutcomeRecord::try_new` and `IdempotencyOutcomeRecordForm::from_single_output_slot` from [`idempotency_store_port::declaration`], and `call_idempotency_store` from [`idempotency_store_port::call`].
//!   Outcome: resolves to `Ok(LifecycleReconcileSuccessReturn::SettledFromHost(Box::new(ReconciledHostObservation { stage_key: payload.stage_key, previous_lapsed_token, settled_fencing_token, settled_at_unix_millis, retention_expires_at_unix_millis, output: LifecycleFamilyOutput { outcome } })))` (or `Ok(LifecycleReconcileSuccessReturn::AlreadySettled(Box::new(settled_replay)))` on concurrent settlement, or `Err(LifecycleReconcileError::IdempotencyStore(Box::new(store_error)))` / `Err(LifecycleReconcileError::Validation(Box::new(validation_error)))` on store failure).
//! - `BRANCH-RECONCILE-HOST-CONFLICT-OBSERVED-SETTLEMENT`:
//!   Condition: decoded `InspectLock` or `InspectService` outcome proves a definitive non-effect host conflict (`LifecycleHostObservationKind::ConflictObserved`: `CounterpartyStateOccupied` when `observed_fencing_token.compare_to_grant(lapsed_summary.lapsed_fencing_token) == AheadOfGrant`, `owner_principal` differs, `AcquireLock`/`ReleaseLock` observes `HeldByOtherInstance`, `Compensable` `InstallService` observes an existing non-provisional `InstalledDisabled`/`InstalledEnabled` unit, or an installed service disagrees on `compatibility_suite` or `active_binary_commitment`; `NoEffectObserved` when `StartService`, `StopService`, `RestartService`, or `EnableService` observes `NotInstalled`; or `RevertedOnServiceState` when `FinalizeService` observes `NotInstalled`).
//!   Decision: encodes the deterministic `13`-byte non-secret `OBSERVED_LIFECYCLE_FACT_BYTE_LENGTH` service-fact buffer into `ObservedServiceSettlement::try_new` (with zero stored error objects, strings, or error codes), reclaims the lapsed lease via `call_idempotency_store` (`ResumeStageByKey`), and commits data-only `IdempotencyOutcomeRecord` (`ObservedSettlement`) via `call_idempotency_store` (`SettleStageOutcome`) under `resumed_stage.active_fencing_token`, narrowing the committed record via `ObservedSettlementOutcomeRecord::classify` and preserving any `NoEffectObserved`-released single-use custody in `StageOutcomeSettledResponse::released_unconsumed_inputs`.
//!   Dependency: `FencingToken::compare_to_grant`, `FencingToken::sequence`, `ObservedServiceSettlement::try_new`, and `SettlementOutcomeEnvelope::try_new` from [`boundary_wrappers::idempotency_primitives`], `IdempotencyOutcomeRecord::try_new`, `IdempotencyOutcomeRecordForm::from_observed_settlement_form`, and `ObservedSettlementOutcomeRecord::classify` from [`idempotency_store_port::declaration`], and `call_idempotency_store` from [`idempotency_store_port::call`].
//!   Outcome: resolves to `Ok(LifecycleReconcileSuccessReturn::ObservedConflict(Box::new(ReconciledConflictSettlement { stage_key: payload.stage_key, previous_lapsed_token, settled_fencing_token, observed_outcome, retention_expires_at_unix_millis, released_unconsumed_inputs })))` (or `Ok(LifecycleReconcileSuccessReturn::AlreadySettled(Box::new(settled_replay)))` on concurrent output settlement, or `Err(LifecycleReconcileError::IdempotencyStore(Box::new(store_error)))` / `Err(LifecycleReconcileError::Validation(Box::new(validation_error)))` on store failure).
//! - `BRANCH-RECONCILE-RESUME-THROUGH-PORT-ERROR`:
//!   Condition: host classification yields `LifecycleHostObservationKind::PendingExecution` (no effect yet applied on the host, or inspection is omitted with `crash_repetition_admitted == true`), or `payload.target` is `LifecycleReconcileTarget::ResumeByKeyOnly` (with inspection supported or `crash_repetition_admitted == true`), and `registered.port.invoke(LifecyclePortParams { plan_params: params.stage_plan_params }, LifecyclePayload { idempotency_key: payload.stage_key, envelope: LifecycleInvocationEnvelope::ResumeByKey }).await` returns `Err(port_error)`.
//!   Decision: surfaces `port_error` verbatim inside `LifecycleReconcileError::LifecyclePort(Box::new(port_error))` preserving `LifecycleDisposition`, `LifecycleRefusalDetail` (including `LiveLeaseConflict` and `ReplayedFailure`), and any opaque member error source without alteration.
//!   Dependency: `ILifecyclePort::invoke` from [`crate::port`] and `LifecycleError::disposition` from [`crate::error`].
//!   Outcome: resolves to `Err(LifecycleReconcileError::LifecyclePort(Box::new(port_error)))`.
//! - `BRANCH-RECONCILE-RESUME-THROUGH-PORT-AND-SETTLE`:
//!   Condition: `registered.port.invoke(LifecyclePortParams { plan_params: params.stage_plan_params }, LifecyclePayload { idempotency_key: payload.stage_key, envelope: LifecycleInvocationEnvelope::ResumeByKey }).await` returns `Ok(port_output)` whose `port_output.outcome` passes `LifecycleOutcomeProduct::decode_receipt` under `accepted_forms.computed_outcome_form` (returning `Err(LifecycleReconcileError::Validation(Box::new(LifecycleReconcileValidationError::SettledOutcomeDecode(declaration_error))))` if non-conformant).
//!   Decision: confirms durable store settlement via `call_idempotency_store` (`ResumeStageByKey` on `payload.stage_key`); when the port member already settled `payload.stage_key` (`StageResumeDecision::SettledReplay`), validates slot `0` via `LifecycleOutcomeProduct::decode_from_outcome_slot` and records `settled_replay.outcome_record.fencing_token()`, and when the store record remained unsettled (`StageResumeDecision::ReclaimedInFlight(resumed_stage)`), commits `port_output.outcome.to_settled_output_slot` via `call_idempotency_store` (`SettleStageOutcome`) under `resumed_stage.active_fencing_token`.
//!   Dependency: `ILifecyclePort::invoke` from [`crate::port`], `LifecycleOutcomeProduct::decode_receipt`, `LifecycleOutcomeProduct::to_settled_output_slot`, and `LifecycleOutcomeProduct::decode_from_outcome_slot` from [`crate::declaration`], `IdempotencyOutcomeRecord::try_new` from [`idempotency_store_port::declaration`], and `call_idempotency_store` from [`idempotency_store_port::call`].
//!   Outcome: resolves to `Ok(LifecycleReconcileSuccessReturn::Resumed(Box::new(ReconciledPortExecution { stage_key: payload.stage_key, previous_lapsed_token: lapsed_summary.lapsed_fencing_token, settled_fencing_token, settled_at_unix_millis, retention_expires_at_unix_millis, output: LifecycleFamilyOutput { outcome } })))` or `Err(LifecycleReconcileError::IdempotencyStore(Box::new(store_error)))` or `Err(LifecycleReconcileError::Validation(Box::new(validation_error)))`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` owned-object builders and `mock_reconcile_lifecycle`):
//! - `BRANCH-TEST-SUPPORT-BUILDERS-AND-FUNCTION-MOCK`:
//!   Condition: test or downstream `test-support` caller invokes `build_lifecycle_reconcile_member`, `build_lifecycle_reconcile_deps`, `build_lifecycle_reconcile_params`, `build_lifecycle_fingerprint_check`, `build_lifecycle_inspect_target`, `build_lifecycle_reconcile_target`, `build_lifecycle_reconcile_payload`, `build_reconciled_settled_replay`, `build_reconciled_host_observation`, `build_reconciled_conflict_settlement`, `build_reconciled_port_execution`, `build_reconcile_escalation_notice`, `build_lifecycle_reconcile_success_return`, or `mock_reconcile_lifecycle`.
//!   Decision: supplies deterministic valid defaults composing `build_idempotency_store_port_substitute` from `idempotency_store_port::port_substitute`, `build_idempotency_store_call_deps` and `build_idempotency_store_call_params` from [`idempotency_store_port::call`], `build_lifecycle_member_declaration`, `build_lifecycle_stage_plan_params`, `build_lifecycle_command_product`, and `build_lifecycle_outcome_product` from [`crate::declaration`], `build_secret_wrapper` from [`boundary_wrappers::secret_wrapper`], and `build_stage_idempotency_key` and `build_execution_stage_idempotency_key` from [`boundary_wrappers::idempotency_primitives`], and `mock_reconcile_lifecycle` returns a boxed ready `Send` future resolving to `Ok` aligned with `params.stage_plan_params.computed_outcome_form()` and `payload.stage_key`.
//!   Dependency: `build_idempotency_store_port_substitute`, `build_idempotency_store_call_deps`, `build_idempotency_store_call_params`, `build_lifecycle_member_declaration`, `build_lifecycle_stage_plan_params`, `build_lifecycle_command_product`, `build_lifecycle_outcome_product`, `build_secret_wrapper`, `build_stage_idempotency_key`, and `build_execution_stage_idempotency_key`.
//!   Outcome: returns valid owned fixtures and ready `Send` future outcomes with zero mock variants in production identifiers.
#![cfg_attr(
    any(test, feature = "test-support"),
    doc = "",
    doc = " Also cross-references the stateful idempotency-store substitute in [`idempotency_store_port::port_substitute`]."
)]

mod engine;
mod host_observation;
mod intake_validation;
mod interface;
mod interface_errors;
mod interface_outcomes;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_outcomes;
mod store_ops;
mod telemetry;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_conflict_and_resume;
#[cfg(test)]
mod test_harness;
#[cfg(test)]
mod test_host_and_resume;
#[cfg(test)]
mod test_host_matrix;
#[cfg(test)]
mod test_inspection_errors;
#[cfg(test)]
mod test_lapsed_summary;
#[cfg(test)]
mod test_port_harness;
#[cfg(test)]
mod test_port_resume;
#[cfg(test)]
mod test_store_discovery;
#[cfg(test)]
mod test_validation;
mod types_impl;

pub use self::interface::{
    DEFAULT_RECONCILE_SCAN_BATCH_LIMIT, LifecycleFingerprintCheck, LifecycleHostObservationKind,
    LifecycleInspectTarget, LifecycleReconcileDeps, LifecycleReconcileError, LifecycleReconcileFn,
    LifecycleReconcileFuture, LifecycleReconcileMember, LifecycleReconcileMemberMap,
    LifecycleReconcileParams, LifecycleReconcilePayload, LifecycleReconcileResolutionKind,
    LifecycleReconcileReturn, LifecycleReconcileSuccessReturn, LifecycleReconcileTarget,
    LifecycleReconcileValidationError, LifecycleUnresolvableReason,
    OBSERVED_LIFECYCLE_FACT_BYTE_LENGTH, RECONCILE_INSPECT_CHILD_LABEL_PREFIX,
    ReconcileEscalationNotice, ReconciledConflictSettlement, ReconciledHostObservation,
    ReconciledPortExecution, ReconciledSettledReplay, SharedLifecyclePort,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    LifecycleFingerprintCheckOverrides, LifecycleInspectTargetOverrides,
    LifecycleReconcileDepsOverrides, LifecycleReconcileMemberOverrides,
    LifecycleReconcileParamsOverrides, LifecycleReconcilePayloadOverrides,
    LifecycleReconcileSuccessReturnOverrides, LifecycleReconcileTargetOverrides,
    ReconcileEscalationNoticeOverrides, ReconciledConflictSettlementOverrides,
    ReconciledHostObservationOverrides, ReconciledPortExecutionOverrides,
    ReconciledSettledReplayOverrides, build_lifecycle_fingerprint_check,
    build_lifecycle_inspect_target, build_lifecycle_reconcile_deps,
    build_lifecycle_reconcile_member, build_lifecycle_reconcile_params,
    build_lifecycle_reconcile_payload, build_lifecycle_reconcile_success_return,
    build_lifecycle_reconcile_target, build_reconcile_escalation_notice,
    build_reconciled_conflict_settlement, build_reconciled_host_observation,
    build_reconciled_port_execution, build_reconciled_settled_replay, mock_reconcile_lifecycle,
};

use tracing::Instrument;

use self::engine::execute_reconcile;
use self::telemetry::{build_reconcile_span, emit_reconcile_outcome_event};

/// Asynchronous four-slot reconciliation entrypoint reclaiming lapsed `FencingToken` stage leases across single-instance locks, OS daemon services, and provisional saga completions.
///
/// # Examples
///
/// ```
/// // Covers: XA-03, SI-06, IC-03, BRANCH-RECONCILE-ZERO-TIMESTAMP-OR-BATCH-REFUSAL
/// // Contract: reconcile_lifecycle matches LifecycleReconcileFn and fails closed on zero observation timestamp before touching the store or ILifecyclePort.
/// // Arrange: empty LifecycleReconcileDeps, valid Systemd StartService LifecycleReconcileParams, and a payload with observed_at_unix_millis = 0.
/// // Act: invoke reconcile_lifecycle through LifecycleReconcileFn and poll the ready Send future.
/// // Assert: outcome.err() equals Some(LifecycleReconcileError::Validation(Box::new(LifecycleReconcileValidationError::ZeroObservationTimestamp))).
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
///     ExecutionStageIdempotencyKeyConstructorParams, IdempotencyScopeKind,
///     STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey,
///     StageIdempotencyKeyConstructorParams,
/// };
/// use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreCallParams};
/// use idempotency_store_port::declaration::{
///     DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
///     IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
///     IdempotencyStorePlanParams, RetentionAndLeasePolicy,
///     RetentionAndLeasePolicyConstructorParams,
/// };
/// use lifecycle_port::declaration::{
///     LifecycleHostPlatform, LifecycleIdentifier, LifecycleLockScope,
///     LifecyclePrimaryMutationOperation, LifecyclePrivilegeScope,
///     LifecycleStageAuthorizationSpec, LifecycleStageEffectSpec, LifecycleStagePlanParams,
///     LifecycleStagePlanVerifiedParams,
/// };
/// use lifecycle_port::reconcile::{
///     DEFAULT_RECONCILE_SCAN_BATCH_LIMIT, LifecycleReconcileDeps, LifecycleReconcileError,
///     LifecycleReconcileFn, LifecycleReconcileParams, LifecycleReconcilePayload,
///     LifecycleReconcileTarget, LifecycleReconcileValidationError, reconcile_lifecycle,
/// };
/// use protocol_products::deployment_identity::{
///     CompatibilitySuiteIdFormDescriptor, PrincipalIdFormDescriptor,
/// };
/// use protocol_products::merkle_commitment::MerkleCodecKind;
///
/// // Arrange
/// let fn_ptr: LifecycleReconcileFn = reconcile_lifecycle;
/// let deps = LifecycleReconcileDeps {
///     idempotency_store: IdempotencyStoreCallDeps {
///         members: BTreeMap::new(),
///     },
///     lifecycle_members: BTreeMap::new(),
/// };
/// let store_call_params = IdempotencyStoreCallParams {
///     identifier: IdempotencyStoreIdentifier::Redb,
///     plan_params: IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
///         namespace: IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///             namespace: "lifecycle.reconcile.doc".to_owned(),
///         })?,
///         timing_policy: RetentionAndLeasePolicy::try_new(
///             RetentionAndLeasePolicyConstructorParams {
///                 lease_duration_millis: 5_000,
///                 retention_duration_millis: 60_000,
///             },
///         )?,
///         primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
///         additional_tables: BTreeSet::new(),
///         primary_operation: IdempotencyStoreOperationKind::ListLapsedRecords,
///         additional_operations: BTreeSet::from([
///             IdempotencyStoreOperationKind::ResumeStageByKey,
///             IdempotencyStoreOperationKind::SettleStageOutcome,
///         ]),
///     }),
/// };
/// let stage_plan_params = LifecycleStagePlanParams::new(LifecycleStagePlanVerifiedParams {
///     effect_spec: LifecycleStageEffectSpec::ResumableMutation {
///         operation: LifecyclePrimaryMutationOperation::StartService,
///         authorization: LifecycleStageAuthorizationSpec::Absent,
///         crash_repetition_admitted: true,
///     },
///     host_platform: LifecycleHostPlatform::Linux,
///     privilege_scope: LifecyclePrivilegeScope::UserPersistent,
///     lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
///     principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
///     suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
///     binary_root_codec: MerkleCodecKind::FieldFrame,
/// });
/// let params = LifecycleReconcileParams {
///     store_call_params,
///     lifecycle_member: LifecycleIdentifier::Systemd,
///     stage_plan_params,
/// };
/// let payload = LifecycleReconcilePayload {
///     run_key: StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///         scope_kind: IdempotencyScopeKind::SagaRun,
///         correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: 1_700_000_000_000,
///     })?,
///     stage_key: ExecutionStageIdempotencyKey::try_new(
///         ExecutionStageIdempotencyKeyConstructorParams {
///             scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///             correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///             stage_identity_digest: [0x33_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///             issued_at_unix_millis: 1_700_000_000_000,
///         },
///     )?,
///     observed_at_unix_millis: 0,
///     scan_batch_limit: DEFAULT_RECONCILE_SCAN_BATCH_LIMIT,
///     lapsed_filter: None,
///     expected_fingerprint: None,
///     target: LifecycleReconcileTarget::ResumeByKeyOnly,
/// };
///
/// // Act
/// let mut fut = fn_ptr(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let outcome = match fut.as_mut().poll(&mut cx) {
///     Poll::Ready(res) => res,
///     Poll::Pending => return Err("ready validation future unexpectedly pending".into()),
/// };
///
/// // Assert
/// assert_eq!(
///     outcome.err(),
///     Some(LifecycleReconcileError::Validation(Box::new(
///         LifecycleReconcileValidationError::ZeroObservationTimestamp
///     )))
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[must_use]
pub fn reconcile_lifecycle<'a>(
    deps: &'a LifecycleReconcileDeps,
    params: LifecycleReconcileParams,
    payload: LifecycleReconcilePayload,
) -> LifecycleReconcileFuture<'a> {
    let span = build_reconcile_span(&params, &payload);
    let started_at_unix_millis = payload.observed_at_unix_millis;
    Box::pin(
        async move {
            let mut latest_observed = started_at_unix_millis;
            let result = execute_reconcile(deps, params, payload, &mut latest_observed).await;
            emit_reconcile_outcome_event(&result, started_at_unix_millis, latest_observed);
            result
        }
        .instrument(span),
    )
}
