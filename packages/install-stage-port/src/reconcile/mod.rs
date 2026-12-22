//! Lapsed-lease install, migration, repair, signed atomic update, reversible redirect, and state-preserving uninstall saga reconciliation entrypoint over `idempotency-store-port/call` and `IInstallStagePort` (`XA-03`, `SI-06`, `SI-08`, `SI-14` to `SI-18`, `IC-03`, `IC-06`, `IC-07`).
//!
//! Cross-references [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//! Also cross-references [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`idempotency_store_port::port`], [`idempotency_store_port::acceptance`], and [`idempotency_store_port::call`].
//!
//! This irreversible family reconciliation folder sits in `install-stage-port` above [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], and [`idempotency_store_port::call`] with zero concrete or adapter dependencies, zero process-boundary OS clock, entropy, or filesystem calls, zero `port_substitute` surface, and zero mock variants on `InstallStageIdentifier`.
//! It exposes `reconcile_install_stage` as the sole lapsed-lease reconciliation entrypoint consumed by retry callers and `plan-orchestrator/completer` to reclaim expired fencing leases on interrupted clean installs, idempotent reinstalls, interrupted-install resumptions, six-store-root migrations, cross-surface repairs, signed atomic updates, reversible redirect rollbacks, and state-preserving uninstalls, including `Compensable` saga compensation and finalizer records.
//! Reaching `IInstallStagePort` through registered `(InstallStageMemberDeclaration, Arc<dyn IInstallStagePort>)` entries and reaching durable lease custody exclusively through `idempotency_store_port::call::call_idempotency_store` keeps `install-stage-port/reconcile` independent of `install-stage-port/call` and decoupled from `concrete-install-stage` and `adapter-idempotency-store-redb`.
//! All timestamps derive exclusively from caller-supplied `IdempotencyCallExecutionContext` and store responses so reconciliation remains deterministic and free of direct OS clock reads, and all unresolvable records surface structured typed escalation reasons without coupling `install-stage-port` to `operator-escalation-port`.
//!
//! Requirements:
//! - `XA-03`
//! - `SI-06`
//! - `SI-08`
//! - `SI-14`
//! - `SI-15`
//! - `SI-16`
//! - `SI-17`
//! - `SI-18`
//! - `IC-03`
//! - `IC-06`
//! - `IC-07`
//!
//! Architectural surface and owned types (with zero shared word prefix or suffix across any closed enum's variants, zero production `Default` implementations, zero concrete or adapter types, zero `port_substitute` surface, and zero per-function return wrappers):
//! - Named collaborator, map, direct two-arm return, `Send` future, and function-pointer aliases:
//!   - `SharedInstallStagePort` (`Arc<dyn IInstallStagePort>` over [`crate::port`]) and `InstallStageReconcileMemberMap` (`BTreeMap<InstallStageIdentifier, InstallStageReconcileRegisteredMember>` over [`crate::declaration`], using ordered `BTreeMap` for deterministic member lookup and diagnostics).
//!   - `InstallStageReconcileReturn` (`Result<InstallStageReconcileOutcome, InstallStageReconcileError>`), `InstallStageReconcileFuture<'a>` (`Pin<Box<dyn Future<Output = InstallStageReconcileReturn> + Send + 'a>>`, heap-allocated `Send` future because reconciliation awaits both `call_idempotency_store` and `IInstallStagePort::invoke`), and `ReconcileInstallStageFn` (`for<'a> fn(&'a InstallStageReconcileDeps, InstallStageReconcileParams, InstallStageReconcilePayload) -> InstallStageReconcileFuture<'a>`).
//! - Closed-set reconciliation identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each declaring `ALL` in strictly ascending derived `Ord` order and total lowercase snake-case `const fn name(self) -> &'static str` (omitting wire codes because reconciliation dispositions are in-process orchestration and instrumentation classifications rather than persisted wire records):
//!   - `InstallStageReconcileMode` (`SingleKey`, `LapsedBatch`; spellings `"single_key"`, `"lapsed_batch"`).
//!   - `InstallStageReconcileDisposition` (`AlreadySettledOutput`, `AlreadySettledFailure`, `ReconciledOutput`, `ReconciledFailure`, `LiveLeaseSkipped`, `FencingSuperseded`, `RecordAbsent`, `RetryableFailure`, `EscalationNeeded`; spellings `"already_settled_output"` through `"escalation_needed"`), exposing `const fn is_settled(self) -> bool` (returning `true` solely for `AlreadySettledOutput`, `AlreadySettledFailure`, `ReconciledOutput`, and `ReconciledFailure`) and `const fn requires_operator_escalation(self) -> bool` (returning `true` solely for `EscalationNeeded`).
//!   - `InstallStageOutputConformanceFailure` (`MemberIdentifierMismatch`, `OperationMismatch`, `SurfaceOrModeMismatch`, `FinalityOrScopeMismatch`, `FencingTokenMismatch`, `OutcomeVersionMismatch`, `OutputSlotSetMismatch`, `NonPublicMultiUseOutputSlot`, `InvalidCheckpointLedger`, `ServiceActionBoundExceeded`, `SettlementPrecedesKeyIssue`; spellings `"member_identifier_mismatch"` through `"settlement_precedes_key_issue"`).
//!   - `InstallStageEscalationKind` (`KeyPayloadMismatch`, `UnexpectedSagaRunRecord`, `ExecutionScopeDisallowed`, `CustodyFormMismatch`, `NonMonotonicFencingToken`, `OutputConformanceRejected`, `StageValueRefusal`, `StagePostEffectFailure`, `StoreProtocolError`; spellings `"key_payload_mismatch"` through `"store_protocol_error"`).
//! - Four-slot reconciliation input types (`deps`, `params`, `payload`):
//!   - `InstallStageReconcileRegisteredMember` (`Clone`, `Send + Sync + 'static`, custom metadata-only `std::fmt::Debug` rendering `declaration` alone without requiring `Debug` on `dyn IInstallStagePort` or exposing private concrete state): `{ pub declaration: InstallStageMemberDeclaration, pub port: SharedInstallStagePort }`.
//!   - `InstallStageReconcileDeps` (`Clone`, `Debug`, `Send + Sync + 'static`): `{ pub idempotency_store: IdempotencyStoreCallDeps, pub install_stage_members: InstallStageReconcileMemberMap }` holding solely the `idempotency-store-port/call` collaborator map and registered `IInstallStagePort` members that `reconcile_install_stage` invokes.
//!   - `InstallStageReconcileParams` (`Clone`, `Debug`, `PartialEq`, `Eq`): `{ pub member_id: InstallStageIdentifier, pub stage_acceptance_params: InstallStageAcceptancePlanParams, pub store_call_params: IdempotencyStoreCallParams }` binding the selected install-stage member identifier, admitted stage acceptance parameters from [`crate::acceptance`], and holder-scoped `idempotency-store-port` call parameters from [`idempotency_store_port::call`] (`IdempotencyStorePlanParams` from [`idempotency_store_port::declaration`]).
//!   - Closed target sum `InstallStageReconcileTarget` (`Clone`, `Debug`, `PartialEq`, `Eq`):
//!     - `SingleKey { execution_key: ExecutionStageIdempotencyKey, expected_fingerprint: Option<InputFingerprint> }` targeting one narrowed non-`SagaRun` install-stage key over [`boundary_wrappers::idempotency_primitives`] with optional keyed-digest fingerprint verification.
//!     - `LapsedBatch { batch_limit: u16, resume_after_key: Option<StageIdempotencyKey>, filter: Option<LapsedRecordFilter> }` targeting one bounded `ListLapsedRecords` page over `IdempotencyRecordTableKind::StageLeasesAndOutcomes` (`1..=MAX_SCAN_BATCH_RECORDS`) using `LapsedRecordFilter` from [`idempotency_store_port::port`].
//!     - Exposes `pub const fn mode(&self) -> InstallStageReconcileMode`.
//!   - `InstallStageReconcilePayload` (`Clone`, `Debug`, `PartialEq`, `Eq`): `{ pub execution_context: IdempotencyCallExecutionContext, pub stage_input_forms: InstallStageInputForms, pub target: InstallStageReconcileTarget }` carrying the caller's run-key attribution and clock-issued `call_started_at_unix_millis` from [`idempotency_store_port::call`], the admitted stage input slot forms from [`crate::acceptance`] (used to invoke `admit_install_stage_composition` ahead of store or port calls and validate single-use custody and output slots without reading raw secret bytes), and the target key or lapsed-batch cursor.
//! - Per-record reconciliation entry records, escalation reasons, and outcome envelope:
//!   - `AlreadySettledOutputEntry` (`Clone`, `Debug`, `PartialEq`, `Eq`): `{ pub stage_key: ExecutionStageIdempotencyKey, pub outcome_record: IdempotencyOutcomeRecord, pub retention_expires_at_unix_millis: u64, pub output_slot_statuses: Vec<SettledOutputSlotClaimEntry> }`.
//!   - `AlreadySettledFailureEntry` (`Clone`, `Debug`, `PartialEq`, `Eq`): `{ pub stage_key: ExecutionStageIdempotencyKey, pub observed_outcome_record: ObservedSettlementOutcomeRecord, pub retention_expires_at_unix_millis: Option<u64> }`.
//!   - `ReconciledOutputEntry` (`Clone`, `Debug`, `PartialEq`, `Eq`): `{ pub stage_key: ExecutionStageIdempotencyKey, pub previous_lapsed_token: FencingToken, pub authoritative_fencing_token: FencingToken, pub output: InstallStageOutput, pub settled_at_unix_millis: u64, pub retention_expires_at_unix_millis: Option<u64>, pub already_settled_by_port: bool }`.
//!   - `ReconciledFailureEntry` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, secret-free `Debug`, `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`): `{ pub stage_key: ExecutionStageIdempotencyKey, pub previous_lapsed_token: FencingToken, pub authoritative_fencing_token: FencingToken, pub observed_outcome: ObservedSettlementOutcome, pub retention_expires_at_unix_millis: Option<u64>, pub already_settled_by_port: bool, pub released_unconsumed_inputs: RecoveredSingleUseInputs }` — move-only because settling `ObservedSettlementFactKind::NoEffectObserved` releases unconsumed single-use custody wrappers once by move via `RecoveredSingleUseInputs` from [`idempotency_store_port::error`].
//!   - `LiveLeaseSkippedEntry` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `{ pub stage_key: ExecutionStageIdempotencyKey, pub active_fencing_token: Option<FencingToken>, pub lease_expires_at_unix_millis: Option<u64> }`.
//!   - `FencingSupersededEntry` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `{ pub stage_key: ExecutionStageIdempotencyKey, pub reclaimed_fencing_token: FencingToken, pub superseding_fencing_token: Option<FencingToken> }`.
//!   - `RecordAbsentEntry` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): `{ pub stage_key: ExecutionStageIdempotencyKey }`.
//!   - `RetryableFailureEntry` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, secret-free `Debug`, `PartialEq`, `Eq`): `{ pub stage_key: ExecutionStageIdempotencyKey, pub previous_lapsed_token: FencingToken, pub reclaimed_fencing_token: FencingToken, pub stage_error: InstallStageError }` carrying `InstallStageError` unchanged so callers recover opaque member errors via `InstallStageError::downcast_member_source_ref`.
//!   - `InstallStageEscalationReason` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, secret-free `Debug` and `Display`, `PartialEq`, `Eq`):
//!     - Enumerates `KeyPayloadMismatch { stage_key: StageIdempotencyKey }`, `UnexpectedSagaRunRecord { record_key: StageIdempotencyKey }`, `ExecutionScopeDisallowed { key_scope: ExecutionIdempotencyScopeKind, plan_scope: ExecutionIdempotencyScopeKind, finality_mode: InstallStageFinalityMode }`, `CustodyFormMismatch { expected_slot_count: usize, actual_slot_count: usize, operating_mode: InstallOperatingMode }`, `NonMonotonicFencingToken { previous_lapsed_token: FencingToken, returned_token: FencingToken }`, `OutputConformanceRejected { check: InstallStageOutputConformanceFailure }`, `StageValueRefusal { source: Box<InstallStageError> }`, `StagePostEffectFailure { source: Box<InstallStageError> }`, and `StoreProtocolError { operation: IdempotencyStoreOperationKind, source: Box<IdempotencyStoreError> }`.
//!     - Exposes `pub const fn kind(&self) -> InstallStageEscalationKind`, `pub fn install_stage_error(&self) -> Option<&InstallStageError>`, and `pub fn idempotency_store_error(&self) -> Option<&IdempotencyStoreError>`.
//!   - `EscalationNeededEntry` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, secret-free `Debug`, `PartialEq`, `Eq`): `{ pub stage_key: StageIdempotencyKey, pub reclaimed_fencing_token: Option<FencingToken>, pub reason: InstallStageEscalationReason }` — carrying `StageIdempotencyKey` rather than `ExecutionStageIdempotencyKey` so a corrupted `StageLeasesAndOutcomes` scan yielding a `SagaRun` record still surfaces its exact key for operator escalation.
//!   - Closed per-record outcome sum `InstallStageReconcileEntryOutcome` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, secret-free `Debug`, `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`, boxing multi-field variants to avoid `clippy::large_enum_variant` stack inflation):
//!     `AlreadySettledOutput(Box<AlreadySettledOutputEntry>)`, `AlreadySettledFailure(Box<AlreadySettledFailureEntry>)`, `ReconciledOutput(Box<ReconciledOutputEntry>)`, `ReconciledFailure(Box<ReconciledFailureEntry>)`, `LiveLeaseSkipped(LiveLeaseSkippedEntry)`, `FencingSuperseded(FencingSupersededEntry)`, `RecordAbsent(RecordAbsentEntry)`, `RetryableFailure(Box<RetryableFailureEntry>)`, and `EscalationNeeded(Box<EscalationNeededEntry>)`, exposing `pub const fn disposition(&self) -> InstallStageReconcileDisposition` and `pub const fn stage_key(&self) -> StageIdempotencyKey`.
//!   - `InstallStageReconcileOutcome` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, secret-free `Debug`, `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`): `{ pub member_id: InstallStageIdentifier, pub operation: InstallOperationKind, pub namespace: IdempotencyNamespace, pub mode: InstallStageReconcileMode, pub entries: Vec<InstallStageReconcileEntryOutcome>, pub next_cursor: Option<StageIdempotencyKey>, pub observed_at_unix_millis: Option<u64> }`, exposing `settled_count(&self) -> usize`, `escalation_needed_count(&self) -> usize`, `retryable_failure_count(&self) -> usize`, and `has_escalations(&self) -> bool`.
//! - Top-level pre-dispatch and batch-scan error `InstallStageReconcileError` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, secret-free `Debug` and `Display`, `PartialEq`, `Eq`, `std::error::Error`):
//!   - Enumerates `UnselectedMember { member_id: InstallStageIdentifier }`, `DeclarationMemberMismatch { expected: InstallStageIdentifier, actual: InstallStageIdentifier }`, `CompositionRefused(Box<InstallStageCompositionRefusal>)`, `LeaseTtlMismatch { stage_lease_ttl_millis: u64, store_lease_duration_millis: u64 }`, `StoreCapabilitiesInsufficient { missing_table: Option<IdempotencyRecordTableKind>, missing_operation: Option<IdempotencyStoreOperationKind> }`, `ZeroCallTimestamp`, `ScanBatchLimitOutOfBounds { actual_limit: u16, max_limit: u16 }`, `TargetScopeNotAdmitted { key_scope: ExecutionIdempotencyScopeKind, plan_scope: ExecutionIdempotencyScopeKind, finality_mode: InstallStageFinalityMode }`, `LapsedBatchScanFailed { source: Box<IdempotencyStoreError> }`, and `UnexpectedStoreResponse { expected_operation: IdempotencyStoreOperationKind, actual_operation: IdempotencyStoreOperationKind }`.
//!   - Exposes `pub const fn kind_name(&self) -> &'static str`, `pub fn composition_refusal(&self) -> Option<&InstallStageCompositionRefusal>`, `pub fn idempotency_store_error(&self) -> Option<&IdempotencyStoreError>`, and `std::error::Error::source(&self)` delegating to `InstallStageCompositionRefusal` on `CompositionRefused`, to `IdempotencyStoreError` on `LapsedBatchScanFailed`, and to `None` otherwise so callers recover opaque inner store errors by reference.
//! - Primary production reconciliation entrypoint `reconcile_install_stage<'a>(deps: &'a InstallStageReconcileDeps, params: InstallStageReconcileParams, payload: InstallStageReconcilePayload) -> InstallStageReconcileFuture<'a>`:
//!   - Runs inside an `"install_stage_reconcile"` `tracing::info_span!` attached across `.await` via `tracing::Instrument::instrument` (holding zero non-`Send` span guard across `.await`) carrying `run_key_scope`, `run_key_issued_at_unix_millis`, `stage_namespace`, `stage_operation`, `member_identifier`, and `reconcile_mode`.
//!   - Emits a structured outcome `tracing` event on every exit carrying `duration_millis` (computed via `u64::saturating_sub` against `payload.execution_context.call_started_at_unix_millis` using store or settlement timestamps, or `0_u64` when no later timestamp exists) plus closed identifier and form-descriptor summaries, and emits setting-named events for `"checkpoint_lease_ttl_millis"` on every lapsed-lease reclamation or retryable reconciliation failure and `"max_scan_batch_records"` whenever a `LapsedBatch` scan fills `batch_limit` or returns `next_cursor.is_some()`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for `InstallStageReconcileRegisteredMember` (taking handed `port: SharedInstallStagePort` ahead of `overrides`), `InstallStageReconcileDeps`, `InstallStageReconcileParams`, `InstallStageReconcilePayload`, `AlreadySettledOutputEntry`, `AlreadySettledFailureEntry`, `ReconciledOutputEntry`, `ReconciledFailureEntry`, `LiveLeaseSkippedEntry`, `FencingSupersededEntry`, `RecordAbsentEntry`, `RetryableFailureEntry`, `EscalationNeededEntry`, and `InstallStageReconcileOutcome`, with zero builders on closed enums or `InstallStageReconcileError`, zero `Default` bounds on generic parameters, and zero `port_substitute`.
//!   - Production-typed function mock `mock_reconcile_install_stage` implementing `ReconcileInstallStageFn` with zero extra arguments and zero call-recording state, returning a boxed ready `Send` future yielding a valid `Ok(InstallStageReconcileOutcome)` aligned with `(params.member_id, params.stage_acceptance_params.stage_params.operation(), params.store_call_params.plan_params.namespace(), payload.target.mode())`.
//!   - Unit tests in `test.rs` prove end-to-end lapsed-lease reclamation, monotonic fencing, single-use custody preservation and `NoEffectObserved` release, data-only `ObservedServiceSettlement` replay, and bounded batch pagination against `IdempotencyStorePortSubstitute` from `idempotency_store_port::port_substitute` using virtual-clock advancement with zero wall-clock sleeps.
//!
//! Branches (closed-set `Ord` and `ALL` canonical ordering across `InstallStageReconcileMode`, `InstallStageReconcileDisposition`, `InstallStageOutputConformanceFailure`, `InstallStageEscalationKind`, and totally ordered entry structs):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` on `InstallStageReconcileMode`, `InstallStageReconcileDisposition`, `InstallStageOutputConformanceFailure`, and `InstallStageEscalationKind` is inspected across adjacent pairs and `BTreeSet` insertion, and `LiveLeaseSkippedEntry`, `FencingSupersededEntry`, and `RecordAbsentEntry` are compared across single-field differences.
//!   Decision: derived `Ord` ranks every unit closed set in strictly ascending `ALL` order and orders each totally ordered entry struct deterministically by declared field order.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically and single-field struct comparisons order deterministically.
//!
//! Branches (closed-set `name`, classifier predicates, target/reason/entry projections, and outcome summary counters):
//! - `BRANCH-RECONCILE-IDENTIFIER-NAMES`: Condition: any closed variant of `InstallStageReconcileMode`, `InstallStageReconcileDisposition`, `InstallStageOutputConformanceFailure`, or `InstallStageEscalationKind` is queried via `name(self)`.
//!   Decision: exhaustive `match` maps every variant to its distinct canonical lowercase snake-case `&'static str` spelling for structured instrumentation and diagnostics.
//!   Dependency: none.
//!   Outcome: returns the variant's canonical `&'static str` spelling.
//! - `BRANCH-DISPOSITION-SETTLED-PREDICATE`: Condition: `InstallStageReconcileDisposition::is_settled(self)` is called on any closed disposition variant.
//!   Decision: exhaustive `match` classifies `AlreadySettledOutput`, `AlreadySettledFailure`, `ReconciledOutput`, and `ReconciledFailure` as durably settled (`true`) and `LiveLeaseSkipped`, `FencingSuperseded`, `RecordAbsent`, `RetryableFailure`, and `EscalationNeeded` as unsettled (`false`).
//!   Dependency: none.
//!   Outcome: returns `true` iff the record reached durable settlement.
//! - `BRANCH-DISPOSITION-ESCALATION-PREDICATE`: Condition: `InstallStageReconcileDisposition::requires_operator_escalation(self)` is called on any closed disposition variant.
//!   Decision: exhaustive `match` returns `true` solely for `InstallStageReconcileDisposition::EscalationNeeded` and `false` for all other variants so `plan-orchestrator/completer` routes only unresolvable records to operator escalation (`XA-03`).
//!   Dependency: none.
//!   Outcome: returns `true` iff operator escalation is required.
//! - `BRANCH-TARGET-AND-ENTRY-PROJECTIONS`: Condition: `InstallStageReconcileTarget::mode`, `InstallStageEscalationReason::kind`, `InstallStageReconcileEntryOutcome::disposition`, or `InstallStageReconcileEntryOutcome::stage_key` is called.
//!   Decision: exhaustive `match` projects the closed discriminant or widens `ExecutionStageIdempotencyKey` via `into_stage_idempotency_key` (or returns `EscalationNeededEntry::stage_key` directly).
//!   Dependency: `ExecutionStageIdempotencyKey::into_stage_idempotency_key`.
//!   Outcome: returns `InstallStageReconcileMode`, `InstallStageEscalationKind`, `InstallStageReconcileDisposition`, or `StageIdempotencyKey`.
//! - `BRANCH-OUTCOME-SUMMARY-COUNTERS`: Condition: `settled_count`, `escalation_needed_count`, `retryable_failure_count`, or `has_escalations` is called on `InstallStageReconcileOutcome`.
//!   Decision: scans `self.entries` via `InstallStageReconcileEntryOutcome::disposition`, `InstallStageReconcileDisposition::is_settled`, and `InstallStageReconcileDisposition::requires_operator_escalation`.
//!   Dependency: `InstallStageReconcileEntryOutcome::disposition`, `InstallStageReconcileDisposition::is_settled`, and `InstallStageReconcileDisposition::requires_operator_escalation`.
//!   Outcome: returns exact per-batch counts and `has_escalations() == (escalation_needed_count() > 0)`.
//!
//! Branches (`InstallStageReconcileError`, `InstallStageEscalationReason`, and secret-free diagnostic rendering):
//! - `BRANCH-RECONCILE-ERROR-ACCESSORS-AND-SOURCE`: Condition: `kind_name`, `composition_refusal`, `idempotency_store_error`, or `std::error::Error::source` is called on `InstallStageReconcileError`.
//!   Decision: exhaustive `match` maps every variant to its distinct lowercase snake-case `kind_name`, exposes `Some(refusal)` from `composition_refusal` and `source()` on `CompositionRefused`, exposes `Some(store_err)` from `idempotency_store_error` and `source()` on `LapsedBatchScanFailed` (preserving opaque store member error downcasting), and returns `None` on all other variants.
//!   Dependency: none.
//!   Outcome: returns the canonical kind spelling or typed/trait inner error reference.
//! - `BRANCH-ESCALATION-REASON-ERROR-ACCESSORS`: Condition: `install_stage_error` or `idempotency_store_error` is called on `InstallStageEscalationReason`.
//!   Decision: exhaustive `match` returns `Some(source)` from `install_stage_error` on `StageValueRefusal` and `StagePostEffectFailure` (preserving `InstallStageError::downcast_member_source_ref`), returns `Some(source)` from `idempotency_store_error` on `StoreProtocolError` (preserving `IdempotencyStoreError::downcast_member_source`), and returns `None` on all other variants.
//!   Dependency: none.
//!   Outcome: exposes inner family errors intact by reference without dropping opaque sources.
//! - `BRANCH-DIAGNOSTICS-SECRET-FREE`: Condition: `InstallStageReconcileRegisteredMember`, `InstallStageReconcileDeps`, `InstallStageReconcileOutcome`, `InstallStageReconcileEntryOutcome`, `ReconciledFailureEntry`, `RetryableFailureEntry`, `EscalationNeededEntry`, `InstallStageEscalationReason`, or `InstallStageReconcileError` is formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: formats `InstallStageMemberDeclaration`, closed identifier spellings (`name()`), `IdempotencyNamespace::as_str`, fencing tokens, and form-descriptor-only summaries of `RecoveredSingleUseInputs`, `InstallStageError`, and `IdempotencyStoreError`, never reading or emitting raw secret or single-use payload bytes (`XA-03`, `SI-14`, `IC-07`).
//!   Dependency: `InstallStageReconcileDisposition::name`, `InstallStageEscalationKind::name`, `InstallStageOutputConformanceFailure::name`, `InstallStageReconcileError::kind_name`, `RecoveredSingleUseInputs::fmt`, `InstallStageError::fmt`, `IdempotencyStoreError::fmt`, and `std::fmt::Formatter`.
//!   Outcome: writes secret-free diagnostic output and returns `std::fmt::Result`.
//!
//! Branches (`reconcile_install_stage` — pre-dispatch member, composition, timing, store-capability, timestamp, batch-bound, and scope validation):
//! - `BRANCH-RECONCILE-UNSELECTED-MEMBER`: Condition: `params.member_id` is absent from `deps.install_stage_members`.
//!   Decision: refuses unselected `InstallStageIdentifier` ahead of acceptance, store, or port invocation.
//!   Dependency: `BTreeMap::get`.
//!   Outcome: emits outcome `tracing` event with `duration_millis = 0` and returns `Err(InstallStageReconcileError::UnselectedMember { member_id: params.member_id })`.
//! - `BRANCH-RECONCILE-DECLARATION-MEMBER-MISMATCH`: Condition: `deps.install_stage_members.get(&params.member_id)` returns `Some(registered)` with `registered.declaration.member_id() != params.member_id`.
//!   Decision: refuses mismatched `(InstallStageIdentifier, InstallStageMemberDeclaration)` registration before running composition admission.
//!   Dependency: `InstallStageMemberDeclaration::member_id`.
//!   Outcome: emits outcome `tracing` event and returns `Err(InstallStageReconcileError::DeclarationMemberMismatch { expected: params.member_id, actual: registered.declaration.member_id() })`.
//! - `BRANCH-RECONCILE-COMPOSITION-REFUSED`: Condition: registered member matches `params.member_id` and `admit_install_stage_composition(&registered.declaration, params.stage_acceptance_params.clone(), payload.stage_input_forms.clone())` returns `Err(refusal)`.
//!   Decision: enforces full install-stage composition, platform, six-store-root, consent, redirect, and `Compensable`/`Resumable` finality acceptance ahead of store or port invocation (`SI-06`, `SI-08`, `SI-14`..`SI-18`, `IC-03`, `IC-06`, `IC-07`).
//!   Dependency: `crate::acceptance::admit_install_stage_composition`.
//!   Outcome: emits outcome `tracing` event and returns `Err(InstallStageReconcileError::CompositionRefused(Box::new(refusal)))`.
//! - `BRANCH-RECONCILE-LEASE-TTL-MISMATCH`: Condition: composition is admitted and `params.store_call_params.plan_params.timing_policy().lease_duration_millis() != params.stage_acceptance_params.stage_params.checkpoint_lease_ttl_millis()`.
//!   Decision: refuses store timing parameters whose lease duration disagrees with the install stage's declared `checkpoint_lease_ttl_millis` so store reclamation and stage lease expectations never drift (`XA-03`, `SI-15`, `IC-07`).
//!   Dependency: `IdempotencyStorePlanParams::timing_policy`, `RetentionAndLeasePolicy::lease_duration_millis`, and `InstallStagePlanParams::checkpoint_lease_ttl_millis`.
//!   Outcome: emits outcome `tracing` event and returns `Err(InstallStageReconcileError::LeaseTtlMismatch { stage_lease_ttl_millis, store_lease_duration_millis })`.
//! - `BRANCH-RECONCILE-STORE-CAPABILITIES-INSUFFICIENT`: Condition: lease TTL matches and either `params.store_call_params.plan_params.admitted_tables()` omits `IdempotencyRecordTableKind::StageLeasesAndOutcomes` or `admitted_operations()` omits `ResumeStageByKey`, `SettleStageOutcome`, or (when `payload.target` is `LapsedBatch`) `ListLapsedRecords`.
//!   Decision: refuses holder store plan parameters lacking the table or operation authority required to reclaim and settle install-stage records before issuing any store call (`XA-03`).
//!   Dependency: `IdempotencyStorePlanParams::admitted_tables` and `IdempotencyStorePlanParams::admitted_operations`.
//!   Outcome: emits outcome `tracing` event and returns `Err(InstallStageReconcileError::StoreCapabilitiesInsufficient { missing_table, missing_operation })`.
//! - `BRANCH-RECONCILE-ZERO-CALL-TIMESTAMP`: Condition: store capabilities hold and `payload.execution_context.call_started_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS`.
//!   Decision: refuses zero-initialized call timestamps before calling `call_idempotency_store` (`XA-03`).
//!   Dependency: none.
//!   Outcome: emits outcome `tracing` event and returns `Err(InstallStageReconcileError::ZeroCallTimestamp)`.
//! - `BRANCH-RECONCILE-SCAN-BATCH-LIMIT-OUT-OF-BOUNDS`: Condition: timestamp is valid and `payload.target` is `InstallStageReconcileTarget::LapsedBatch { batch_limit, .. }` with `batch_limit == 0` or `batch_limit > MAX_SCAN_BATCH_RECORDS`.
//!   Decision: refuses zero-width or unbounded lapsed-record scans ahead of `call_idempotency_store` (`XA-03`).
//!   Dependency: none.
//!   Outcome: emits outcome `tracing` event and returns `Err(InstallStageReconcileError::ScanBatchLimitOutOfBounds { actual_limit: batch_limit, max_limit: MAX_SCAN_BATCH_RECORDS })`.
//! - `BRANCH-RECONCILE-TARGET-SCOPE-NOT-ADMITTED`: Condition: timestamp is valid and `payload.target` is `InstallStageReconcileTarget::SingleKey { execution_key, .. }` where `key_scope = execution_key.execution_scope_kind()` neither equals `admitted_outputs.idempotency_scope` nor is `SagaCompensation` or `SagaFinalizer` under `admitted_outputs.finality_mode == InstallStageFinalityMode::Compensable`.
//!   Decision: admits forward execution scopes matching the admitted plan alongside `SagaCompensation` and `SagaFinalizer` keys solely on `Compensable` stages (`SI-08`, `SI-17`, `SI-18`, `IC-07`), refusing cross-scope or unwired compensation/finalizer keys before store dispatch.
//!   Dependency: `ExecutionStageIdempotencyKey::execution_scope_kind`.
//!   Outcome: emits outcome `tracing` event and returns `Err(InstallStageReconcileError::TargetScopeNotAdmitted { key_scope, plan_scope: admitted_outputs.idempotency_scope, finality_mode: admitted_outputs.finality_mode })`.
//!
//! Branches (`reconcile_install_stage` — `LapsedBatch` scan and per-entry pre-resume checks):
//! - `BRANCH-RECONCILE-LAPSED-BATCH-SCAN-FAILED`: Condition: `payload.target` is `LapsedBatch` and `call_idempotency_store` with `IdempotencyStoreOperationKind::ListLapsedRecords` on `IdempotencyRecordTableKind::StageLeasesAndOutcomes` returns `Err(store_error)`.
//!   Decision: surfaces the store scan failure intact without swallowing opaque store member errors (`XA-03`).
//!   Dependency: `idempotency_store_port::call::call_idempotency_store`.
//!   Outcome: emits outcome `tracing` event and returns `Err(InstallStageReconcileError::LapsedBatchScanFailed { source: Box::new(store_error) })`.
//! - `BRANCH-RECONCILE-LAPSED-BATCH-UNEXPECTED-RESPONSE`: Condition: `call_idempotency_store` (`ListLapsedRecords`) returns an `Ok(IdempotencyStoreOutput)` variant other than `LapsedRecordsListed`.
//!   Decision: fails closed on mismatched store operation response envelopes.
//!   Dependency: `idempotency_store_port::call::call_idempotency_store`.
//!   Outcome: emits outcome `tracing` event and returns `Err(InstallStageReconcileError::UnexpectedStoreResponse { expected_operation: IdempotencyStoreOperationKind::ListLapsedRecords, actual_operation })`.
//! - `BRANCH-RECONCILE-LAPSED-BATCH-EMPTY`: Condition: `call_idempotency_store` (`ListLapsedRecords`) returns `LapsedRecordsListed(listed)` with `listed.entries.is_empty()`.
//!   Decision: completes the reconciliation pass cleanly without calling `ResumeStageByKey` or `IInstallStagePort::invoke`.
//!   Dependency: `idempotency_store_port::call::call_idempotency_store`.
//!   Outcome: emits outcome `tracing` event and returns `Ok(InstallStageReconcileOutcome)` with empty `entries`, `next_cursor: None`, and `observed_at_unix_millis: Some(listed.observed_at_unix_millis)`.
//! - `BRANCH-RECONCILE-LAPSED-BATCH-UNEXPECTED-SAGA-RECORD`: Condition: iterating `listed.entries` in strictly ascending key order encounters `LapsedRecordEntry::SagaRun(summary)` or `LapsedRecordEntry::StageLease(summary)` whose `summary.stage_key.into_narrowing()` yields `StageIdempotencyKeyNarrowing::SagaRun(run_key)` — continuing remaining batch entries so one corrupted record never blocks healthy sibling records.
//!   Decision: classifies the rogue `SagaRun` entry inside `StageLeasesAndOutcomes` as unresolvable without invoking `ResumeStageByKey` or `IInstallStagePort::invoke`.
//!   Dependency: `StageIdempotencyKey::into_narrowing`.
//!   Outcome: appends `InstallStageReconcileEntryOutcome::EscalationNeeded` carrying `InstallStageEscalationReason::UnexpectedSagaRunRecord { record_key }` and proceeds to the next entry.
//! - `BRANCH-RECONCILE-LAPSED-BATCH-DISALLOWED-SCOPE`: Condition: a scanned `StageLease` entry narrows to `Execution(execution_key)` whose `execution_scope_kind()` neither equals `admitted_outputs.idempotency_scope` nor is `SagaCompensation`/`SagaFinalizer` under `InstallStageFinalityMode::Compensable`.
//!   Decision: refuses out-of-plan execution scope entries as unresolvable without calling `ResumeStageByKey` or `IInstallStagePort::invoke`, and continues processing remaining entries.
//!   Dependency: `ExecutionStageIdempotencyKey::execution_scope_kind`.
//!   Outcome: appends `InstallStageReconcileEntryOutcome::EscalationNeeded` carrying `InstallStageEscalationReason::ExecutionScopeDisallowed { key_scope, plan_scope, finality_mode }`.
//! - `BRANCH-RECONCILE-LAPSED-BATCH-CUSTODY-MISMATCH`: Condition: a scanned `StageLease` entry has an admitted `execution_key`, and `summary.custodied_slot_summaries` disagrees with the expected single-use custody slot list derived from `(admitted_outputs, payload.stage_input_forms, execution_key.execution_scope_kind())` — expecting `[SingleUseCustodySlotForm::RawWrapper(onboarding_secret.single_use_form())]` solely on forward `FullNetworked` executions whose `stage_input_forms` contains `OnboardingSecret`, and expecting zero custody slots on `CacheOnly`, non-`OnboardingSecret` operations, and `SagaCompensation`/`SagaFinalizer` records (`SI-14`, `SI-15`, `IC-07`).
//!   Decision: refuses mismatched or unauthorized custodied slots before reclaiming custody and continues processing remaining entries.
//!   Dependency: none.
//!   Outcome: appends `InstallStageReconcileEntryOutcome::EscalationNeeded` carrying `InstallStageEscalationReason::CustodyFormMismatch { expected_slot_count, actual_slot_count, operating_mode }`.
//!
//! Branches (`reconcile_install_stage` — `ResumeStageByKey` reclamation and already-settled short-circuits):
//! - `BRANCH-RECONCILE-RESUME-ALREADY-SETTLED-OUTPUT`: Condition: `call_idempotency_store` (`ResumeStageByKey` with `stage_key: execution_key.into_stage_idempotency_key()`, `expected_fingerprint`, `expected_outcome_form: None`, and `operation_slots` carrying the admitted `custodied_input_slots` and `OutputProducts` expected outcome form) returns `StageResumedOrReplay` with `StageResumeDecision::SettledReplay(settled)` whose `ObservedSettlementOutcomeRecord::classify(settled.outcome_record)` yields `ClassifiedOutcomeRecord::OutputProducts(outcome_record)`.
//!   Decision: short-circuits without invoking `IInstallStagePort::invoke`, preserving idempotent reinstall and interrupted-install completion (`XA-03`, `SI-14`, `SI-15`).
//!   Dependency: `idempotency_store_port::call::call_idempotency_store` and `ObservedSettlementOutcomeRecord::classify`.
//!   Outcome: emits `InstallStageReconcileEntryOutcome::AlreadySettledOutput` carrying `outcome_record`, `retention_expires_at_unix_millis`, and `output_slot_statuses`.
//! - `BRANCH-RECONCILE-RESUME-ALREADY-SETTLED-FAILURE`: Condition: `call_idempotency_store` (`ResumeStageByKey`) returns either `StageResumeDecision::SettledReplay(settled)` whose `ObservedSettlementOutcomeRecord::classify` yields `ClassifiedOutcomeRecord::ObservedSettlement(observed_record)` or `Err(store_error)` with `IdempotencyStoreRefusalDetail::ReplayedFailure(observed_record)`.
//!   Decision: short-circuits without invoking `IInstallStagePort::invoke`, surfacing the data-only observed service settlement record with zero stored error objects or codes (`XA-03`, `SI-15`, `IC-07`).
//!   Dependency: `idempotency_store_port::call::call_idempotency_store` and `ObservedSettlementOutcomeRecord::classify`.
//!   Outcome: emits `InstallStageReconcileEntryOutcome::AlreadySettledFailure` carrying `observed_outcome_record` and optional `retention_expires_at_unix_millis`.
//! - `BRANCH-RECONCILE-RESUME-LIVE-LEASE-SKIPPED`: Condition: `call_idempotency_store` (`ResumeStageByKey`) returns `Err(store_error)` with `IdempotencyStoreRefusalDetail::LiveLeaseConflict(ctx)`.
//!   Decision: respects the active worker's live lease without invoking `IInstallStagePort::invoke` or escalating (`XA-03`, `SI-15`).
//!   Dependency: `idempotency_store_port::call::call_idempotency_store`.
//!   Outcome: emits `InstallStageReconcileEntryOutcome::LiveLeaseSkipped` carrying `Some(ctx.active_fencing_token())` and `Some(ctx.lease_expires_at_unix_millis())`.
//! - `BRANCH-RECONCILE-RESUME-RECORD-ABSENT`: Condition: `call_idempotency_store` (`ResumeStageByKey`) returns `Err(store_error)` with `IdempotencyStoreRefusalDetail::RecordNotFound(_)`.
//!   Decision: reports absence of a durable record without invoking `IInstallStagePort::invoke`.
//!   Dependency: `idempotency_store_port::call::call_idempotency_store`.
//!   Outcome: emits `InstallStageReconcileEntryOutcome::RecordAbsent` for `execution_key`.
//! - `BRANCH-RECONCILE-RESUME-KEY-PAYLOAD-MISMATCH`: Condition: `call_idempotency_store` (`ResumeStageByKey`) returns `Err(store_error)` with `IdempotencyStoreRefusalDetail::KeyPayloadMismatch(_)`.
//!   Decision: classifies fingerprint or deduplication divergence as unresolvable without invoking `IInstallStagePort::invoke` (`XA-03`, `SI-14`, `IC-07`).
//!   Dependency: `idempotency_store_port::call::call_idempotency_store`.
//!   Outcome: emits `InstallStageReconcileEntryOutcome::EscalationNeeded` carrying `InstallStageEscalationReason::KeyPayloadMismatch { stage_key }`.
//! - `BRANCH-RECONCILE-RESUME-STORE-ERROR-OR-UNEXPECTED-VARIANT`: Condition: `call_idempotency_store` (`ResumeStageByKey`) returns any other `Err(store_error)` or an `Ok(IdempotencyStoreOutput)` variant other than `StageResumedOrReplay`.
//!   Decision: fails closed on mismatched response variants with `UnexpectedStoreResponse`, and preserves any unexpected `IdempotencyStoreError` (including opaque member source downcasting) inside `EscalationNeeded` so remaining batch entries still complete (`XA-03`).
//!   Dependency: `idempotency_store_port::call::call_idempotency_store`.
//!   Outcome: returns `Err(InstallStageReconcileError::UnexpectedStoreResponse)` on variant mismatch, or emits `InstallStageReconcileEntryOutcome::EscalationNeeded` carrying `InstallStageEscalationReason::StoreProtocolError { operation: IdempotencyStoreOperationKind::ResumeStageByKey, source }`.
//! - `BRANCH-RECONCILE-RESUME-NON-MONOTONIC-TOKEN`: Condition: `StageResumeDecision::ReclaimedInFlight(resumed)` carries `resumed.active_fencing_token <= resumed.previous_lapsed_token`.
//!   Decision: drops and zeroizes `resumed.in_flight_custody_slots` without invoking `IInstallStagePort::invoke` and escalates the store fencing-monotonicity violation (`XA-03`, `SI-15`, `IC-07`).
//!   Dependency: `FencingToken::cmp`.
//!   Outcome: emits `InstallStageReconcileEntryOutcome::EscalationNeeded` carrying `InstallStageEscalationReason::NonMonotonicFencingToken { previous_lapsed_token, returned_token }`.
//! - `BRANCH-RECONCILE-RESUME-CUSTODY-MISMATCH`: Condition: `StageResumeDecision::ReclaimedInFlight(resumed)` has strictly monotonic `active_fencing_token > previous_lapsed_token`, and `resumed.in_flight_custody_slots` disagrees in slot count or `SingleUseCustodySlot::slot_form` with the expected custody slot list derived from `(admitted_outputs, payload.stage_input_forms, execution_key.execution_scope_kind())`.
//!   Decision: drops and zeroizes `resumed.in_flight_custody_slots` without invoking `IInstallStagePort::invoke` and escalates the custody-form violation (`SI-14`, `SI-15`, `IC-07`).
//!   Dependency: `SingleUseCustodySlot::slot_form`.
//!   Outcome: emits `InstallStageReconcileEntryOutcome::EscalationNeeded` carrying `InstallStageEscalationReason::CustodyFormMismatch`.
//!
//! Branches (`reconcile_install_stage` — `IInstallStagePort::invoke` dispatch, output conformance, fenced `SettleStageOutcome`, stage error handling, and instrumentation):
//! - `BRANCH-RECONCILE-STAGE-OK-OUTPUT-CONFORMANCE-REJECTED`: Condition: `StageResumeDecision::ReclaimedInFlight(resumed)` passes monotonicity and custody checks (emitting the `"checkpoint_lease_ttl_millis"` lapsed-lease `tracing` event and dropping temporary decrypted `resumed.in_flight_custody_slots` while durable at-rest custody stays intact), `registered.port.invoke` with `InstallStagePortParams { plan_params: params.stage_acceptance_params.stage_params }` and `InstallStagePortPayload { idempotency_key: execution_key, reclaimed_fencing_token: Some(resumed.active_fencing_token), envelope: InstallStageInvocationEnvelope::ResumeByKey }` returns `Ok(output)`, and `output` violates an emitted-output conformance check:
//!   `install_receipt.member_id != params.member_id`; `install_receipt.operation` or `checkpoint_ledger_receipt.operation` disagrees with `admitted_outputs.operation`; `entry_surface`, `control_surface`, or `operating_mode` disagrees; `finality_mode`, `crash_repetition`, or `checkpoint_ledger_receipt.idempotency_scope != execution_key.execution_scope_kind()` disagrees; `authoritative_fencing_token` or `settlement_outcome_envelope.fencing_token()` disagrees with `resumed.active_fencing_token`; or `outcome_record_version` or `settlement_outcome_envelope.record_version()` disagrees.
//!   Also rejected: `output.present_slots()` differs from `admitted_outputs.output_slots` keys; any `OutputProducts` slot has a custody mode other than `OutputSlotCustodyMode::PublicMultiUse`; `completed_checkpoints` exceeds `MAX_COMPLETED_CHECKPOINTS_PER_RUN`, repeats a checkpoint, or omits a required checkpoint; `service_actions_applied.len() > MAX_SERVICE_ACTIONS_PER_RUN`; or `settlement_outcome_envelope.settled_at_unix_millis() < execution_key.issued_at_unix_millis()`.
//!   Decision: refuses non-conformant port output ahead of `SettleStageOutcome` so malformed or unfenced outputs never enter durable settlement (`XA-03`, `SI-06`, `SI-08`, `SI-14`..`SI-18`, `IC-03`, `IC-06`, `IC-07`).
//!   Dependency: `IInstallStagePort::invoke`, `InstallStageOutput::present_slots`, and `SettlementOutcomeEnvelope::payload`.
//!   Outcome: emits `InstallStageReconcileEntryOutcome::EscalationNeeded` carrying `InstallStageEscalationReason::OutputConformanceRejected { check }`.
//! - `BRANCH-RECONCILE-STAGE-OK-SETTLED-OUTPUT`: Condition: `registered.port.invoke` returns a conformant `Ok(output)` whose `output.checkpoint_ledger_receipt.settlement_outcome_envelope` narrows via `into_narrowing()` to `SettlementOutcomeNarrowing::OutputProducts(envelope)`; `call_idempotency_store` (`SettleStageOutcome` with `fencing_token: resumed.active_fencing_token`, `IdempotencyOutcomeRecord` carrying `MultiUseOutputCustodyMode::PublicCanonical` slot declarations, and empty `single_use_output_custody`) returns `Ok(StageOutcomeSettled(settled_resp))` or returns `Err(store_err)` with `IdempotencyStoreRefusalDetail::RecordAlreadySettled(ctx)` where `ctx.settled_fencing_token() == resumed.active_fencing_token` (recognizing a port that already durably settled under the exact reclaimed fencing token).
//!   Decision: records durable fenced `OutputProducts` settlement for the reconciled install, migration, repair, update, redirect, or uninstall operation (`XA-03`, `SI-06`, `SI-08`, `SI-14`..`SI-18`, `IC-03`, `IC-06`, `IC-07`).
//!   Dependency: `IInstallStagePort::invoke`, `SettlementOutcomeEnvelope::into_narrowing`, `IdempotencyOutcomeRecord::try_new`, and `idempotency_store_port::call::call_idempotency_store`.
//!   Outcome: emits `InstallStageReconcileEntryOutcome::ReconciledOutput` carrying `previous_lapsed_token`, `authoritative_fencing_token`, `output`, `settled_at_unix_millis`, `retention_expires_at_unix_millis`, and `already_settled_by_port`.
//! - `BRANCH-RECONCILE-STAGE-SETTLED-OBSERVED-FAILURE`: Condition: either `registered.port.invoke` returns a conformant `Ok(output)` whose `settlement_outcome_envelope` narrows via `into_narrowing()` to `SettlementOutcomeNarrowing::ObservedSettlement(observed_outcome)`, or `registered.port.invoke` returns `Err(stage_err)` with `InstallStageRefusalDetail::ReplayedFailure { outcome: observed_outcome }` matching `resumed.active_fencing_token`, `admitted_outputs.outcome_record_version`, and `settled_at_unix_millis >= execution_key.issued_at_unix_millis()`.
//!   Then `call_idempotency_store` (`SettleStageOutcome` with data-only `ObservedServiceSettlement` and empty `single_use_output_custody`) returns `Ok(StageOutcomeSettled(settled_resp))` (forwarding `settled_resp.released_unconsumed_inputs` by move, carrying recovered single-use onboarding wrappers solely on `ObservedSettlementFactKind::NoEffectObserved`) or returns `RecordAlreadySettled(ctx)` with `ctx.settled_fencing_token() == resumed.active_fencing_token` (yielding empty `RecoveredSingleUseInputs`).
//!   Decision: records data-only observed outside-service settlement under the reclaimed fencing token with zero stored errors or error codes (`XA-03`, `SI-08`, `SI-15`, `IC-07`).
//!   Dependency: `IInstallStagePort::invoke`, `SettlementOutcomeEnvelope::try_new`, `IdempotencyOutcomeRecord::try_new`, and `idempotency_store_port::call::call_idempotency_store`.
//!   Outcome: emits `InstallStageReconcileEntryOutcome::ReconciledFailure` carrying `observed_outcome`, `already_settled_by_port`, and moved `released_unconsumed_inputs`.
//! - `BRANCH-RECONCILE-SETTLE-SUPERSEDED-OR-LAPSED`: Condition: `call_idempotency_store` (`SettleStageOutcome`) returns `Err(store_err)` with `SupersededFencingToken(ctx)`, `LeaseLapsed(_)`, or `RecordAlreadySettled(ctx)` whose `ctx.settled_fencing_token() != resumed.active_fencing_token`.
//!   Decision: obeys the store's monotonic fencing barrier without overwriting a newer holder's lease or settlement (`XA-03`, `SI-15`, `IC-07`).
//!   Dependency: `idempotency_store_port::call::call_idempotency_store`.
//!   Outcome: emits `InstallStageReconcileEntryOutcome::FencingSuperseded` carrying `reclaimed_fencing_token` and optional `superseding_fencing_token`.
//! - `BRANCH-RECONCILE-SETTLE-STORE-ERROR-OR-UNEXPECTED-VARIANT`: Condition: `call_idempotency_store` (`SettleStageOutcome`) returns any other `Err(store_error)` or an `Ok(IdempotencyStoreOutput)` variant other than `StageOutcomeSettled`.
//!   Decision: fails closed on mismatched response variants with `UnexpectedStoreResponse`, and escalates unexpected settlement store errors intact while allowing remaining batch entries to complete (`XA-03`).
//!   Dependency: `idempotency_store_port::call::call_idempotency_store`.
//!   Outcome: returns `Err(InstallStageReconcileError::UnexpectedStoreResponse)` on variant mismatch, or emits `InstallStageReconcileEntryOutcome::EscalationNeeded` carrying `InstallStageEscalationReason::StoreProtocolError { operation: IdempotencyStoreOperationKind::SettleStageOutcome, source }`.
//! - `BRANCH-RECONCILE-STAGE-ERR-LIVE-LEASE`: Condition: `registered.port.invoke` returns `Err(stage_err)` with `InstallStageRefusalDetail::LiveLeaseConflict`.
//!   Decision: respects the live lease reported by the stage without settling or escalating (`XA-03`, `SI-15`).
//!   Dependency: `IInstallStagePort::invoke` and `InstallStageError::refusal_detail`.
//!   Outcome: emits `InstallStageReconcileEntryOutcome::LiveLeaseSkipped` with `active_fencing_token: None` and `lease_expires_at_unix_millis: None`.
//! - `BRANCH-RECONCILE-STAGE-ERR-RETRYABLE`: Condition: `registered.port.invoke` returns `Err(stage_err)` with `InstallStageDisposition::PreEffectFailure` or `InstallStageDisposition::AmbiguousInFlightFailure` (other than `LiveLeaseConflict`).
//!   Decision: leaves the record unsettled in durable custody rather than fabricating a premature `NoEffectObserved` settlement so a crashed prior holder's partial host mutation can still be reconciled after lease lapse, emits a retryable `"checkpoint_lease_ttl_millis"` `tracing` event, and preserves `stage_err` intact for opaque member-source downcasting (`XA-03`, `SI-15`, `IC-07`).
//!   Dependency: `IInstallStagePort::invoke` and `InstallStageError::disposition`.
//!   Outcome: emits `InstallStageReconcileEntryOutcome::RetryableFailure` carrying `previous_lapsed_token`, `reclaimed_fencing_token`, and `stage_error`.
//! - `BRANCH-RECONCILE-STAGE-ERR-KEY-PAYLOAD-MISMATCH`: Condition: `registered.port.invoke` returns `Err(stage_err)` with `InstallStageRefusalDetail::KeyPayloadMismatch`.
//!   Decision: escalates key-payload divergence without settling (`XA-03`, `SI-14`, `IC-07`).
//!   Dependency: `IInstallStagePort::invoke` and `InstallStageError::refusal_detail`.
//!   Outcome: emits `InstallStageReconcileEntryOutcome::EscalationNeeded` carrying `InstallStageEscalationReason::KeyPayloadMismatch { stage_key }`.
//! - `BRANCH-RECONCILE-STAGE-ERR-VALUE-REFUSAL`: Condition: `registered.port.invoke` returns `Err(stage_err)` with `InstallStageDisposition::ValueRefusal` (other than `KeyPayloadMismatch`).
//!   Decision: escalates the non-retryable value refusal intact (preserving opaque member-source downcasting) without settling (`XA-03`, `SI-08`, `IC-07`).
//!   Dependency: `IInstallStagePort::invoke` and `InstallStageError::disposition`.
//!   Outcome: emits `InstallStageReconcileEntryOutcome::EscalationNeeded` carrying `InstallStageEscalationReason::StageValueRefusal { source }`.
//! - `BRANCH-RECONCILE-STAGE-ERR-POST-EFFECT-FAILURE`: Condition: `registered.port.invoke` returns `Err(stage_err)` with `InstallStageDisposition::SettledPostEffectFailure` other than a token-matching settleable `ReplayedFailure` (covering `MemberSource`, `AlreadyClaimedSingleUseOutput`, or `ReplayedFailure` whose `fencing_token`, `record_version`, or `settled_at_unix_millis` violates the reclaimed lease).
//!   Decision: escalates the unresolvable post-effect failure intact (preserving opaque member-source downcasting) so `plan-orchestrator/completer` raises it through `operator-escalation-port` (`XA-03`, `SI-08`, `SI-17`, `SI-18`, `IC-07`).
//!   Dependency: `IInstallStagePort::invoke`, `InstallStageError::disposition`, and `InstallStageError::refusal_detail`.
//!   Outcome: emits `InstallStageReconcileEntryOutcome::EscalationNeeded` carrying `InstallStageEscalationReason::StagePostEffectFailure { source }`.
//! - `BRANCH-RECONCILE-INSTRUMENTATION-AND-BOUND-EVENTS`: Condition: any call to `reconcile_install_stage` runs to completion across `SingleKey` or `LapsedBatch`.
//!   Decision: attaches the `"install_stage_reconcile"` `tracing::info_span!` across `.await` via `tracing::Instrument::instrument` (carrying run key, stage namespace, stage operation, member identifier, and reconcile mode), emits the secret-free outcome event carrying `duration_millis` (via `u64::saturating_sub`), emits `"checkpoint_lease_ttl_millis"` on every lapsed-lease reclamation or retryable failure, and emits `"max_scan_batch_records"` whenever a `LapsedBatch` scan fills `batch_limit` or returns `next_cursor.is_some()` (`XA-03`).
//!   Dependency: `tracing::info_span`, `tracing::Instrument::instrument`, and `tracing::event`.
//!   Outcome: records complete span attribution, secret-free outcome metrics, and governing-setting events without holding any non-`Send` span guard across `.await`.
//!
//! Branches (`mock_reconcile_install_stage` behind `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-MOCK-RECONCILE-INSTALL-STAGE`: Condition: `mock_reconcile_install_stage(deps, params, payload)` is invoked via `ReconcileInstallStageFn`.
//!   Decision: returns a boxed ready `Send` future yielding a valid `Ok(InstallStageReconcileOutcome)` aligned with `(params.member_id, params.stage_acceptance_params.stage_params.operation(), params.store_call_params.plan_params.namespace().clone(), payload.target.mode())` with zero extra arguments and zero call-recording state.
//!   Dependency: `std::future::ready`.
//!   Outcome: resolves to `Ok(InstallStageReconcileOutcome)`.
#![cfg_attr(
    any(test, feature = "test-support"),
    doc = "",
    doc = " Also cross-references the stateful idempotency-store substitute in [`idempotency_store_port::port_substitute`]."
)]

mod batch_scan;
mod classifiers_and_fmt;
mod diagnostics_fmt;
mod dispatch;
mod instrumentation;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod settlement;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_batch;
#[cfg(test)]
mod test_conformance_and_settle;
#[cfg(test)]
mod test_diagnostics_and_mock;
#[cfg(test)]
mod test_harness;
#[cfg(test)]
mod test_preflight_and_batch;
#[cfg(test)]
mod test_resume_and_settle;
#[cfg(test)]
mod test_resume_errors;
#[cfg(test)]
mod test_stage_errors_and_telemetry;
#[cfg(test)]
mod test_telemetry;
mod validation;

pub use self::dispatch::reconcile_install_stage;
pub use self::interface::{
    AlreadySettledFailureEntry, AlreadySettledOutputEntry, EscalationNeededEntry,
    FencingSupersededEntry, InstallStageEscalationKind, InstallStageEscalationReason,
    InstallStageOutputConformanceFailure, InstallStageReconcileDeps,
    InstallStageReconcileDisposition, InstallStageReconcileEntryOutcome,
    InstallStageReconcileError, InstallStageReconcileFuture, InstallStageReconcileMemberMap,
    InstallStageReconcileMode, InstallStageReconcileOutcome, InstallStageReconcileParams,
    InstallStageReconcilePayload, InstallStageReconcileRegisteredMember,
    InstallStageReconcileReturn, InstallStageReconcileTarget, LiveLeaseSkippedEntry,
    ReconcileInstallStageFn, ReconciledFailureEntry, ReconciledOutputEntry, RecordAbsentEntry,
    RetryableFailureEntry, SharedInstallStagePort,
};

#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AlreadySettledFailureEntryOverrides, AlreadySettledOutputEntryOverrides,
    EscalationNeededEntryOverrides, FencingSupersededEntryOverrides,
    InstallStageReconcileDepsOverrides, InstallStageReconcileOutcomeOverrides,
    InstallStageReconcileParamsOverrides, InstallStageReconcilePayloadOverrides,
    InstallStageReconcileRegisteredMemberOverrides, LiveLeaseSkippedEntryOverrides,
    ReconciledFailureEntryOverrides, ReconciledOutputEntryOverrides, RecordAbsentEntryOverrides,
    RetryableFailureEntryOverrides, build_already_settled_failure_entry,
    build_already_settled_output_entry, build_escalation_needed_entry,
    build_fencing_superseded_entry, build_install_stage_reconcile_deps,
    build_install_stage_reconcile_outcome, build_install_stage_reconcile_params,
    build_install_stage_reconcile_payload, build_install_stage_reconcile_registered_member,
    build_live_lease_skipped_entry, build_reconciled_failure_entry, build_reconciled_output_entry,
    build_record_absent_entry, build_retryable_failure_entry, mock_reconcile_install_stage,
};
