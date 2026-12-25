//! Lapsed-lease identity binding, envelope-key registration, `ML-DSA-87` `pq_key_commitment` rotation (`X33`), `Q17g` reader-pairing coordination, device admission, rescoping, and revocation (`LC-13`), revoked-device local purge, `Compensable` in-place custody upgrade, identity recovery, and authority rotation reconciliation entrypoint over [`crate::declaration`], [`crate::error`], [`crate::port`], and [`crate::acceptance`].
//!
//! Cross-references [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//! Also cross-references [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`idempotency_store_port::port`], [`idempotency_store_port::acceptance`], and [`idempotency_store_port::call`].
//!
//! This irreversible family reconciliation folder sits in `identity-stage-port` above [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], and `idempotency-store-port` with zero concrete, adapter, vendor, or OS/outside-service process-boundary dependencies, zero direct operating-system clock reads other than the `std::time::Instant` telemetry duration, and zero `port_substitute`.
//! It exposes `reconcile_lapsed_identity_stage_leases` as the sole lapsed-lease reconciliation entrypoint for `identity-stage-port` so background completers (`plan-orchestrator/completer`) discover bounded lapsed `StageLeasesAndOutcomes` records through [`idempotency_store_port::call`] (`ListLapsedRecords`) and verify stage plan admission (`admit_identity_stage_composition`), irreversible finality (`Compensable`, `Terminal`, or `Resumable`), explicit crash-repetition admission (`MayRepeatAfterCrash`), `X33` `ML-DSA-87` rotation authority, `LC-13` explicit-nonce deduplication coherence, and custody-class policy (`SecretCustodyClass::MemoryOnly` forbidden).
//! For each eligible lapsed record, it resumes strictly via key-only `IdentityStageInvocationEnvelope::ResumeByKey` over dynamically dispatchable `IIdentityStagePort` handles without re-supplying moved single-use wrappers, classifies per-record outcomes deterministically (continuing past individual escalations so one unresolvable record never starves healthy lapsed leases), and surfaces unresolvable records with intact opaque member-source downcasting for operator escalation (`XA-03`).
//!
//! Coupled: `crate::call`
//!
//! Requirements:
//! - `XA-03@v2`
//! - `IW-01@v2`
//! - `IW-02@v2`
//! - `IW-03@v2`
//! - `IW-04@v2`
//! - `IW-05@v2`
//! - `IW-06@v2`
//! - `IW-07@v2`
//! - `LC-13@v2`
//! - `X33@v2`
//!
//! Architectural surface — constants, collaborator handles, four-slot signature, and closed reconciliation classifications (zero concrete types, zero vendor types, zero per-function return wrappers, zero production `Default` implementations, and zero shared variant prefix or suffix across any closed enum):
//! - Bounded scan-batch constants:
//!   - `pub const MIN_RECONCILE_BATCH_RECORDS: u16 = 1;` (refusing zero-record no-op passes that cannot make reconciliation progress).
//!   - `pub const MAX_RECONCILE_BATCH_RECORDS: u16 = MAX_SCAN_BATCH_RECORDS;` (`1_024_u16` from [`idempotency_store_port::declaration`], aligning per-pass reconciliation batches with the store's declared scan ceiling so unbounded B-tree range scans are refused before hitting storage).
//! - Named collaborator, map, direct two-arm return, heap-allocated `Send` future, and function-pointer aliases:
//!   - `pub type SharedIdentityStagePort = std::sync::Arc<dyn IIdentityStagePort>;` over `IIdentityStagePort` from [`crate::port`].
//!   - `pub type IdentityStageReconcileMemberMap = std::collections::BTreeMap<IdentityStageIdentifier, IdentityStageReconcileMember>;` over `IdentityStageIdentifier` from [`crate::declaration`].
//!   - `pub type IdentityStageReconcileReturn = Result<IdentityStageReconcileReport, IdentityStageReconcileError>;` returning the reconciliation report or typed reconciliation error directly with zero per-function return wrapper.
//!   - `pub type IdentityStageReconcileFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = IdentityStageReconcileReturn> + Send + 'a>>;` borrowing `'a` across multi-threaded async executors without imposing `'static` on callers.
//!   - `pub type ReconcileLapsedIdentityStageLeasesFn = for<'a> fn(&'a IdentityStageReconcileDeps, IdentityStageReconcileParams, IdentityStageReconcilePayload) -> IdentityStageReconcileFuture<'a>;`
//! - Registered member and four-slot reconciliation input types:
//!   - `IdentityStageReconcileMember` (`Clone`, custom metadata-only `std::fmt::Debug`, `Send + Sync + 'static`, zero production `Default`): `{ pub declaration: IdentityStageMemberDeclaration, pub port: SharedIdentityStagePort }`.
//!     Rationale: pairing `IdentityStageMemberDeclaration` with `SharedIdentityStagePort` mirrors `IdempotencyStoreRegisteredMember` from [`idempotency_store_port::call`] so reconciliation validates `declaration.identifier() == params.identity_stage_identifier`, runs `admit_identity_stage_composition`, enforces irreversible finality and `admit_crash_repetition`, and checks emitted `IdentityStageOutput` conformance against the computed `IdentityStageOutputFormBundle` without leaking concrete types or calling `crate::call`.
//!   - `IdentityStageReconcileDeps` (`Clone`, custom metadata-only `std::fmt::Debug`, `Send + Sync + 'static`, zero production `Default`): `{ pub idempotency_store: IdempotencyStoreCallDeps, pub identity_stage_members: IdentityStageReconcileMemberMap }`.
//!     Holds solely the `idempotency-store-port` collaborator map handed to `call_idempotency_store` and the ordered `BTreeMap` of `IIdentityStagePort` members invoked by `reconcile_lapsed_identity_stage_leases`, with zero unused collaborators, zero logger/metrics adapters, and zero OS clock or filesystem handles.
//!     Custom `std::fmt::Debug` formats `idempotency_store` metadata and sorted `IdentityStageIdentifier::name()` keys alone without inspecting port internals or secret material (`IW-04`, `IW-05`).
//!   - `IdentityStageReconcileParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero production `Default`): `{ pub store_identifier: IdempotencyStoreIdentifier, pub store_plan_params: IdempotencyStorePlanParams, pub identity_stage_identifier: IdentityStageIdentifier, pub identity_stage_plan_params: IdentityStagePlanParameters, pub expected_input_forms: IdentityStageInputFormBundle, pub max_lapsed_records_per_pass: u16 }`.
//!     Carries closed store and stage member selections, holder-scoped `IdempotencyStorePlanParams`, validated `IdentityStagePlanParameters`, runtime-payload-free `IdentityStageInputFormBundle` for `admit_identity_stage_composition`, and bounded per-pass scan ceiling `max_lapsed_records_per_pass`.
//!   - `IdentityStageReconcilePayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`, zero production `Default`): `{ pub execution_context: IdempotencyCallExecutionContext, pub resume_after_key: Option<StageIdempotencyKey>, pub record_filter: Option<LapsedRecordFilter> }`.
//!     Carries the completer's `run_key` and `clock-port`-issued `call_started_at_unix_millis` via `IdempotencyCallExecutionContext` from [`idempotency_store_port::call`], optional pagination cursor `resume_after_key` from [`boundary_wrappers::idempotency_primitives`], and optional caller narrowing `LapsedRecordFilter` from [`idempotency_store_port::port`].
//! - Closed reconciliation classification and telemetry enums (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each declaring `ALL` in strictly ascending derived `Ord` order and total lowercase snake-case `const fn name(self) -> &'static str`:
//!   - `IdentityStageReconcileEntryKind` (`ALL: [Self; 5]`): `SettledOutput` (`"settled_output"`), `SettledObservedFailure` (`"settled_observed_failure"`), `SettledAlreadyClaimed` (`"settled_already_claimed"`), `DeferredLiveLeaseConflict` (`"deferred_live_lease_conflict"`), and `EscalationRequired` (`"escalation_required"`).
//!   - `IdentityStageEscalationReason` (`ALL: [Self; 10]`): `UnexpectedSagaRunRecord`, `InvalidStageKeyScope`, `MemoryOnlyCustodyViolation`, `DeduplicationMetadataMismatch`, `PqRotationAuthorityViolation`, `OutputConformanceMismatch`, `StageValueRefusal`, `PreEffectMemberFailure`, `SettledPostEffectMemberFailure`, and `AmbiguousInFlightMemberFailure` (canonical snake-case spellings).
//!   - `IdentityStageReconcileErrorKind` (`ALL: [Self; 13]`): `UnselectedIdentityStageMember`, `MemberDeclarationIdentifierMismatch`, `StageCompositionRefused`, `OperationNotIrreversible`, `InvalidScanBatchLimit`, `InvalidRecordFilter`, `ResumeCursorScopeInvalid`, `ExecutionTimestampZero`, `StoreListFailed`, `UnexpectedStoreOutputVariant`, `StoreOutputTableMismatch`, `StoreBatchLimitExceeded`, and `NonAscendingLapsedRecordOrder` (canonical snake-case spellings).
//! - Closed filter-refusal and output-mismatch detail enums (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - `IdentityStageReconcileFilterRefusal`: `MemoryOnlyCustodyClassForbidden`, `PrincipalFormConflict { expected_form: PrincipalIdFormDescriptor, requested_form: PrincipalIdFormDescriptor }`, `Caip2NamespaceConflict { expected_namespace: Caip2ChainNamespace, requested_namespace: Caip2ChainNamespace }`, `KeyRotationNamespaceUnsupported { requested_namespace: Caip2ChainNamespace }`, `ReplayKeyingModeConflict { expected_mode: ReplayKeyingModeIdentifier, requested_mode: ReplayKeyingModeIdentifier }`, `DeduplicationFormConflict { expected_form: ServiceDeduplicationForm, requested_form: ServiceDeduplicationForm }`, `NonMlDsa87RotationSignerScheme { requested_scheme: SignatureSchemeId }`, and `InvalidRotationPqCommitmentForm { requested_form: PqKeyCommitmentFormDescriptor }`.
//!   - `IdentityStageReconcileOutputMismatch`: `DescriptorOperation { expected_output_form: IdentityStageOutputFormDescriptor, actual_output_form: IdentityStageOutputFormDescriptor }`, `BundleOperation { expected_operation: IdentityStageOperationKind, actual_bundle_operation: IdentityStageOperationKind, expected_output_form: IdentityStageOutputFormDescriptor, actual_bundle_output_form: IdentityStageOutputFormDescriptor }`, and `PrincipalForm { expected_principal_form: PrincipalIdFormDescriptor, actual_principal_form: PrincipalIdFormDescriptor }`.
//!
//! Architectural surface — per-record reconciliation outcomes, escalation candidates, report, reconciliation error, primary entrypoint, and `test-support` builders:
//! - Per-record escalation cause and candidate (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, secret-free `Debug`, `PartialEq`, `Eq`):
//!   - `IdentityStageEscalationCause` (also `Display`): `UnexpectedSagaRunEntry { run_key: StageIdempotencyKey }`, `InvalidStageKeyScope { scope_kind: IdempotencyScopeKind }`, `MemoryOnlyCustodySlot { slot_index: u16, slot_form: SingleUseCustodySlotForm }`, `DeduplicationSummaryMismatch { expected_principal_form: PrincipalIdFormDescriptor, actual_summary: DeduplicationDescriptorSummary }`, `OutputMismatch(IdentityStageReconcileOutputMismatch)`, and `PortError(Box<IdentityStageError>)`.
//!     Exposes `fn port_error(&self) -> Option<&IdentityStageError>` and `fn downcast_member_source_ref<E: std::error::Error + 'static>(&self) -> Option<&E>` delegating to `IdentityStageError::downcast_member_source_ref::<E>()` so operator-escalation callers retain full opaque member-source type recovery without converting opaque errors to text.
//!   - `IdentityStageEscalationCandidate`: `{ pub stage_key: StageIdempotencyKey, pub lapsed_fencing_token: FencingToken, pub lease_expires_at_unix_millis: u64, pub operation_kind: IdentityStageOperationKind, pub finality_mode: IdentityStageFinalityMode, pub escalation_reason: IdentityStageEscalationReason, pub failed_capability: IdentityStageFailedCapability, pub recovery_action: IdentityStageRecoveryAction, pub deduplication_summary: Option<DeduplicationDescriptorSummary>, pub custodied_slot_summaries: Vec<RecoveredSingleUseSlotSummary>, pub cause: IdentityStageEscalationCause }`.
//!     Exposes `fn downcast_member_source_ref<E: std::error::Error + 'static>(&self) -> Option<&E>` delegating to `self.cause.downcast_member_source_ref::<E>()`.
//!     Rationale (per-entry escalation inside `IdentityStageReconcileReport`): collecting unresolvable entries inside the returned batch report lets `reconcile_lapsed_identity_stage_leases` finish reconciling every healthy lapsed lease in the bounded pass and preserve `next_cursor` instead of letting a single poisoned record starve the namespace, while handing `plan-orchestrator/completer` every secret-free escalation record and its intact `IdentityStageError` to route to `operator-escalation-port` (`XA-03`).
//! - Per-record outcome, record entry, and batch report (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, secret-free `Debug`, `PartialEq`, `Eq`, zero production `Default`):
//!   - `IdentityStageReconcileEntryOutcome`: `SettledOutput(Box<IdentityStageOutput>)`, `SettledObservedFailure { outcome: ObservedSettlementOutcome, recovery_action: IdentityStageRecoveryAction }`, `SettledAlreadyClaimed { recovery_action: IdentityStageRecoveryAction }`, `DeferredLiveLeaseConflict`, and `EscalationRequired(Box<IdentityStageEscalationCandidate>)`, exposing `const fn kind(&self) -> IdentityStageReconcileEntryKind`.
//!   - `IdentityStageReconcileEntryRecord`: `{ pub stage_key: StageIdempotencyKey, pub lapsed_fencing_token: FencingToken, pub lease_expires_at_unix_millis: u64, pub outcome: IdentityStageReconcileEntryOutcome }`.
//!   - `IdentityStageReconcileReport`: `{ pub store_identifier: IdempotencyStoreIdentifier, pub identity_stage_identifier: IdentityStageIdentifier, pub operation_kind: IdentityStageOperationKind, pub finality_mode: IdentityStageFinalityMode, pub crash_repetition: IdentityStageCrashRepetitionBehavior, pub observed_at_unix_millis: u64, pub scanned_count: usize, pub settled_output_count: usize, pub settled_observed_failure_count: usize, pub settled_already_claimed_count: usize, pub deferred_live_lease_count: usize, pub escalated_count: usize, pub next_cursor: Option<StageIdempotencyKey>, pub entries: Vec<IdentityStageReconcileEntryRecord> }`.
//!     Preserves `entries` in strictly ascending `stage_key` order with `scanned_count == entries.len()` equal to the exact sum of all five per-kind counts (`settled_output_count`, `settled_observed_failure_count`, `settled_already_claimed_count`, `deferred_live_lease_count`, and `escalated_count`, each accumulated via `usize::saturating_add(1)` within the `MAX_RECONCILE_BATCH_RECORDS` ceiling).
//! - Uniquely owned secret-free batch-level reconciliation error `IdentityStageReconcileError` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, secret-free `Debug` and `Display`, `PartialEq`, `Eq`, `std::error::Error`):
//!   - Variants: `UnselectedIdentityStageMember { identifier: IdentityStageIdentifier }`, `MemberDeclarationIdentifierMismatch { expected_identifier: IdentityStageIdentifier, declaration_identifier: IdentityStageIdentifier }`, `StageCompositionRefused(Box<IdentityStageCompositionRefusal>)`, `OperationNotIrreversible { operation: IdentityStageOperationKind }`, `InvalidScanBatchLimit { requested_records: u16, min_records: u16, max_records: u16 }`, `InvalidRecordFilter(IdentityStageReconcileFilterRefusal)`, `ResumeCursorScopeInvalid { scope_kind: IdempotencyScopeKind }`, `ExecutionTimestampZero`, `StoreListFailed(Box<IdempotencyStoreError>)`, `UnexpectedStoreOutputVariant { actual_operation: IdempotencyStoreOperationKind }`, `StoreOutputTableMismatch { actual_table: IdempotencyRecordTableKind }`, `StoreBatchLimitExceeded { actual_count: usize, max_records: u16 }`, and `NonAscendingLapsedRecordOrder { previous_key: Box<StageIdempotencyKey>, offending_key: Box<StageIdempotencyKey> }`.
//!   - Exposes `const fn kind(&self) -> IdentityStageReconcileErrorKind`, `std::error::Error::source(&self)` delegating to `Some(refusal.as_ref())` on `StageCompositionRefused` and `Some(store_error.as_ref())` on `StoreListFailed` (`None` otherwise), and `fn downcast_store_member_source_ref<E: std::error::Error + 'static>(&self) -> Option<&E>` delegating to `IdempotencyStoreError::downcast_member_source::<E>()` on `StoreListFailed`.
//! - Sole exported production entrypoint `pub fn reconcile_lapsed_identity_stage_leases<'a>(deps: &'a IdentityStageReconcileDeps, params: IdentityStageReconcileParams, payload: IdentityStageReconcilePayload) -> IdentityStageReconcileFuture<'a>`:
//!   - Performs zero branching on `IdentityStageIdentifier` or `IdempotencyStoreIdentifier` variants, so adding further concrete members or store adapters changes nothing in `identity-stage-port/reconcile`.
//!   - Direct `tracing` instrumentation and cancel safety: runs inside a `tracing::info_span!("identity_stage_reconcile", ...)` (attached across `.await` via `tracing::Instrument::instrument` with zero span-entry guard or lock guard ever held across an `.await` point) carrying `correlation_id` (lowercase hex of the caller's `run_key` correlation id), `stage_identity_digest` (lowercase hex of the `run_key` digest), `run_key_scope`, `run_key_issued_at_unix_millis`, `stage_namespace = params.store_plan_params.namespace().as_str()`, `operation = params.identity_stage_plan_params.operation_kind().name()`, `chain_forms = params.identity_stage_plan_params.chain_forms().name()`, `identity_stage_member = params.identity_stage_identifier.name()`, and `store_member = params.store_identifier.name()`.
//!   - Every listed record reconciles inside its own child `"identity_stage_reconcile_record"` span carrying `correlation_id` (the run key's), `stage_identity_digest` and `stage_key_scope` (the record stage key's), and `identity_stage_member`, attached by `tracing::Instrument` around the `IIdentityStagePort::invoke` await made for the record, so the port call and the irreversible effect behind it run inside that span.
//!   - `duration_millis` is the elapsed time of the pass, or of the record on a record event, by `std::time::Instant` under `#[cfg(not(target_arch = "wasm32"))]` and `0_u64` on `wasm32`, strictly for observability telemetry and never influencing any branch decision, report field, or error payload.
//!   - Each record emits exactly one outcome event in its record span carrying `outcome_kind` (`IdentityStageReconcileEntryKind::name`), `duration_millis`, and `lapsed_fencing_token`:
//!     - `INFO` `"lapsed identity-stage lease reconciled"` for `SettledOutput`, `SettledObservedFailure`, `SettledAlreadyClaimed`, and `DeferredLiveLeaseConflict`, the last three adding the member error's `disposition`, `refusal_detail_kind`, and `recovery_action`.
//!     - `WARN` `"lapsed identity-stage lease escalated for operator review"` for `EscalationRequired`, adding `escalation_reason`, `failed_capability`, `recovery_action`, `disposition`, and `refusal_detail` (the `IdentityStageEscalationCause` `Display`), with `refusal_detail_kind` on a `PortError` cause.
//!   - Record `disposition` is an `IdentityStageDisposition::name` spelling with one projection, beside `IdentityStageEscalationCause`: `PortError` carries the member error's own disposition; `UnexpectedSagaRunEntry`, `InvalidStageKeyScope`, `MemoryOnlyCustodySlot`, and `DeduplicationSummaryMismatch`, each raised on a record in unsettled in-flight store custody, carry `ambiguous_in_flight_failure`; and `OutputMismatch`, raised on a member's `Ok` output, which reports the stage settled, carries `settled_post_effect_failure`.
//!   - `refusal_detail_kind` is the member error's `IdentityStageError::refusal_detail_label` from [`crate::error`], and a member source's own `Display` text is never emitted.
//!   - Emits one secret-free structured pass outcome event on every exit inside `identity_stage_reconcile`, `"identity-stage reconciliation pass completed"` with `duration_millis` and closed report counts, or `"identity-stage reconciliation pass failed"` with `duration_millis`, `error_kind` (`IdentityStageReconcileErrorKind::name`), `disposition`, and `refusal_detail` (the error's `Display`), never logging raw secret bytes, raw single-use payload bytes, opaque member error text, or concrete type names (`IW-04`, `IW-05`).
//!   - Pass `disposition` has one projection, beside `IdentityStageReconcileError`:
//!     - `UnselectedIdentityStageMember`, `MemberDeclarationIdentifierMismatch`, `StageCompositionRefused`, `OperationNotIrreversible`, `InvalidScanBatchLimit`, `InvalidRecordFilter`, `ResumeCursorScopeInvalid`, and `ExecutionTimestampZero`, each raised before the store is read, carry `value_refusal`.
//!     - `UnexpectedStoreOutputVariant` and `StoreOutputTableMismatch`, each raised on a `ListLapsedRecords` response that is not a listing of stage records, verified ahead of every record, carry `pre_effect_failure`.
//!     - `StoreBatchLimitExceeded` and `NonAscendingLapsedRecordOrder`, each raised on a listing of stage records in unsettled in-flight store custody, carry `ambiguous_in_flight_failure`.
//!     - `StoreListFailed` carries the store error's own `IdempotencyStoreDisposition::name` as `disposition` and `store_disposition`, adding `store_refusal_kind`, which is `"member_source"` on a member-source store error.
//!   - Emits setting-named structured events whenever a bound or lapsed lease is observed. The bounds and lapsed leases a pass governs, each with every variant that reports it, are:
//!     - `"max_lapsed_records_per_pass"` (`params.max_lapsed_records_per_pass`, within `MIN_RECONCILE_BATCH_RECORDS..=MAX_RECONCILE_BATCH_RECORDS`): `IdentityStageReconcileError::InvalidScanBatchLimit` and `IdentityStageReconcileError::StoreBatchLimitExceeded`.
//!     - `"minimum_revocation_tier"` (`PurgeRevokedDevicePlanParams::minimum_revocation_tier`): `StageCompositionRefused` wrapping `IdentityStageCompositionRefusal::RevocationStateViewTierInsufficient`.
//!     - `"min_single_use_byte_length"` (`MIN_SINGLE_USE_BYTE_LENGTH`) and `"max_single_use_byte_length"` (`MAX_SINGLE_USE_BYTE_LENGTH`): `StageCompositionRefused` wrapping `IdentityStageCompositionRefusal::PresenceConfirmationFormInvalid` whose declared byte length lies below or above that constant.
//!     - `"timing_policy.lease_duration_millis"`: every lapsed lease processed, in its record span, and every `LiveLeaseConflict` deferral.
//!     - `"declaration.max_scan_batch_records"`: every pass whose `next_cursor.is_some()` indicates additional lapsed records remain beyond the pass batch ceiling.
//!   - A lapsed lease, lease bound, retention bound, scan-batch bound, fingerprint-slot bound, custody-slot bound, or saga-stage bound that `call_idempotency_store` refuses inside `StoreListFailed` is reported by that call's own setting-named event, which emits none for the byte-length bounds of its slots.
//!     A member governs and reports the bounds behind every error it returns, and a pass governs no deadline or retry of its own.
//!   - Dropping the returned `IdentityStageReconcileFuture<'a>` ahead of `call_idempotency_store` leaves zero state mutation, and dropping it mid-batch leaves settled keys durable in storage and unvisited lapsed keys safely discoverable on the next pass (`XA-03`).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for every owned struct declared in this folder (`IdentityStageReconcileMember` taking handed `port: SharedIdentityStagePort` ahead of `overrides`, `IdentityStageReconcileDeps`, `IdentityStageReconcileParams`, `IdentityStageReconcilePayload`, `IdentityStageEscalationCandidate`, `IdentityStageReconcileEntryRecord`, and `IdentityStageReconcileReport`), omitting enum builders on closed and error enums and reusing upstream builders from [`crate::declaration`], [`crate::error`], [`crate::acceptance`], [`boundary_wrappers::idempotency_primitives`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`idempotency_store_port::port`], and [`idempotency_store_port::call`].
//!   - Exact-signature production-typed function mock `mock_reconcile_lapsed_identity_stage_leases` implementing `ReconcileLapsedIdentityStageLeasesFn` with zero extra parameters, zero configuration bags, and zero call-recording state, returning an immediately ready `Send` future resolving to `Ok(IdentityStageReconcileReport)` aligned with `(params.store_identifier, params.identity_stage_identifier, params.identity_stage_plan_params.operation_kind())`.
//!   - Verification exercises `reconcile_lapsed_identity_stage_leases` against stateful `IdempotencyStorePortSubstitute` with virtual-clock lease expiry (zero wall-clock sleeps, zero mock variants added to `IdentityStageIdentifier` or `IdempotencyStoreIdentifier`) paired with in-test `IIdentityStagePort` stubs across all identity-stage operations (`IW-01` to `IW-07`, `LC-13`, `X33`, `XA-03`).
//!
//! Branches (canonical `Ord` and `ALL` ordering across closed reconciliation enums):
//! - `BRANCH-RECONCILE-CLOSED-SET-ORDER`: Condition: `ALL` on `IdentityStageReconcileEntryKind`, `IdentityStageEscalationReason`, and `IdentityStageReconcileErrorKind` is inspected across adjacent pairs and `BTreeSet` insertion, and parameterized closed enums `IdentityStageReconcileOutputMismatch` and `IdentityStageReconcileFilterRefusal` are compared across variants and carried fields.
//!   Decision: derived `Ord` ranks every parameterless closed set in strictly ascending `ALL` order and orders parameterized closed enums deterministically by declared variant then declared field order.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically in strictly ascending order with deterministic parameterized-enum ordering.
//!
//! Branches (`name` across all parameterless closed reconciliation identifier enums):
//! - `BRANCH-RECONCILE-IDENTIFIER-SPELLING`: Condition: any closed variant of `IdentityStageReconcileEntryKind`, `IdentityStageEscalationReason`, or `IdentityStageReconcileErrorKind` is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each variant onto its distinct canonical lowercase snake-case `&'static str` spelling.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static `&'static str` spelling.
//!
//! Branches (secret-free `Debug`, `Display`, `Error::source`, and downcast helpers across reconciliation deps, escalation, and error types):
//! - `BRANCH-RECONCILE-DEPS-DEBUG-SECRET-FREE`: Condition: `IdentityStageReconcileMember` or `IdentityStageReconcileDeps` is formatted via `std::fmt::Debug`.
//!   Decision: renders `declaration` metadata and ordered `IdentityStageIdentifier::name()` keys alongside `idempotency_store` metadata without inspecting port internals or formatting secret bytes (`IW-04`, `IW-05`).
//!   Dependency: `IdentityStageIdentifier::name` and `std::fmt::Formatter::debug_struct`.
//!   Outcome: writes secret-free collaborator metadata and returns `std::fmt::Result`.
//! - `BRANCH-RECONCILE-ERROR-KIND-DISPLAY-AND-SOURCE`: Condition: any `IdentityStageReconcileError` variant is inspected via `kind(&self)`, `std::fmt::Display::fmt`, `std::error::Error::source`, or `downcast_store_member_source_ref::<E>()`.
//!   Decision: exhaustive `match` returns the one-to-one `IdentityStageReconcileErrorKind`, formats secret-free diagnostics from closed identifier `.name()` spellings and counts alone, returns `Some(refusal.as_ref())` on `StageCompositionRefused` and `Some(store_error.as_ref())` on `StoreListFailed` (`None` otherwise), and delegates `downcast_store_member_source_ref::<E>()` to `IdempotencyStoreError::downcast_member_source::<E>()` on `StoreListFailed` (`None` otherwise) (`XA-03`, `IW-04`).
//!   Dependency: `IdentityStageReconcileErrorKind::name`, `IdempotencyStoreError::downcast_member_source`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: returns the exact `IdentityStageReconcileErrorKind`, writes secret-free `Display` output, returns `Option<&(dyn std::error::Error + 'static)>`, and returns `Option<&E>` preserving opaque store member-source recovery.
//! - `BRANCH-RECONCILE-ESCALATION-PROJECTIONS`: Condition: `IdentityStageReconcileEntryOutcome::kind`, `IdentityStageEscalationCause::port_error`, `IdentityStageEscalationCause::downcast_member_source_ref::<E>()`, `IdentityStageEscalationCandidate::downcast_member_source_ref::<E>()`, or `IdentityStageEscalationCause::fmt` (`Display`) is invoked.
//!   Decision: maps every outcome arm bijectively to `IdentityStageReconcileEntryKind`, returns `Some(err.as_ref())` on `PortError(err)` (`None` otherwise), delegates typed downcasting to `IdentityStageError::downcast_member_source_ref::<E>()`, and renders secret-free diagnostics from closed identifiers and form descriptors alone (`XA-03`, `IW-04`, `IW-05`).
//!   Dependency: `IdentityStageError::downcast_member_source_ref`, closed identifier `name()` methods, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: returns the exact `IdentityStageReconcileEntryKind`, `Option<&IdentityStageError>`, `Option<&E>`, or secret-free `std::fmt::Result`.
//!
//! Branches (`reconcile_lapsed_identity_stage_leases` — pre-scan admission, irreversibility, bound, cursor, and filter refusals; every branch's `"identity_stage_reconcile"` `INFO` span, its one in-span `WARN` pass outcome event, its setting-named bound events, and its zero record spans are verified under `#[cfg(test)]` exclusively through `telemetry_capture::capture::arm` (target `"identity_stage_port::reconcile"`, bounded `max_records`), with zero local subscriber, `set_global_default`, `with_default`, `rebuild_interest_cache`, or harness):
//! - `BRANCH-RECONCILE-UNSELECTED-MEMBER@v2`: Condition: `deps.identity_stage_members.get(&params.identity_stage_identifier)` returns `None`.
//!   Decision: refuses reconciliation ahead of any store scan or stage invocation inside the `identity_stage_reconcile` span and emits a secret-free outcome event carrying its elapsed `duration_millis` and `IdentityStageReconcileErrorKind::UnselectedIdentityStageMember` (`XA-03`, `IW-01`).
//!   Dependency: `BTreeMap::get`, `std::time::Instant`, and `tracing` span/event macros.
//!   Outcome: resolves to `Err(IdentityStageReconcileError::UnselectedIdentityStageMember { identifier: params.identity_stage_identifier })`.
//! - `BRANCH-RECONCILE-DECLARATION-IDENTIFIER-MISMATCH@v2`: Condition: `deps.identity_stage_members.get(&params.identity_stage_identifier)` returns `Some(member)` and `member.declaration.identifier() != params.identity_stage_identifier`.
//!   Decision: refuses a misregistered member entry whose static declaration disagrees with its map key ahead of composition admission and store scanning, emitting a secret-free outcome event carrying its elapsed `duration_millis` and `MemberDeclarationIdentifierMismatch` (`XA-03`).
//!   Dependency: `IdentityStageMemberDeclaration::identifier`, `std::time::Instant`, and `tracing` span/event macros.
//!   Outcome: resolves to `Err(IdentityStageReconcileError::MemberDeclarationIdentifierMismatch { expected_identifier, declaration_identifier })`.
//! - `BRANCH-RECONCILE-COMPOSITION-REFUSED@v2`: Condition: `member` is registered with a matching identifier and `admit_identity_stage_composition(IdentityStageAcceptanceParams { declaration: &member.declaration, plan_params: &params.identity_stage_plan_params, input_forms: params.expected_input_forms })` returns `Err(refusal)`.
//!   Decision: enforces pre-reconciliation composition acceptance across all identity-stage invariants (`IW-01`..`IW-07`, `LC-13`, `X33`, including `Compensable` finality on `UpgradeCustodyInPlace`, explicit `admit_crash_repetition` on `MayRepeatAfterCrash`, `IdempotencyStore` inner-family selection, `ML-DSA-87` rotation guard on `RotatePqKeyCommitment`, `Root` device-role control, and external-wallet signing-only separation) ahead of any store scan, preserving `refusal` intact, emitting the `"minimum_revocation_tier"`, `"min_single_use_byte_length"`, or `"max_single_use_byte_length"` bound event when `refusal` reports that bound, and emitting a secret-free outcome event carrying its elapsed `duration_millis` (`XA-03`).
//!   Dependency: `admit_identity_stage_composition` from [`crate::acceptance`], `std::time::Instant`, and `tracing` span/event macros.
//!   Outcome: resolves to `Err(IdentityStageReconcileError::StageCompositionRefused(Box::new(refusal)))`.
//! - `BRANCH-RECONCILE-OPERATION-NOT-IRREVERSIBLE@v2`: Condition: `admit_identity_stage_composition` returns `Ok(expected_output_form_bundle)` and `member.declaration.side_effect_declaration_for(operation)` is `Some(IdentityStageSideEffectDeclaration::NonIrreversible { .. })` (e.g. a non-irreversible `CoordinateQ17gPairing` or `RecoverIdentity` declaration).
//!   Decision: refuses lapsed-lease reconciliation on an operation declaring no irreversible effect (`XA-03`), emitting a secret-free outcome event carrying its elapsed `duration_millis` and `OperationNotIrreversible`.
//!   Dependency: `IdentityStageMemberDeclaration::side_effect_declaration_for`, `IdentityStageSideEffectDeclaration::performs_irreversible_effect`, `std::time::Instant`, and `tracing` span/event macros.
//!   Outcome: resolves to `Err(IdentityStageReconcileError::OperationNotIrreversible { operation })`.
//! - `BRANCH-RECONCILE-INVALID-SCAN-BATCH-LIMIT@v2`: Condition: stage admission and irreversibility checks pass and `params.max_lapsed_records_per_pass < MIN_RECONCILE_BATCH_RECORDS || params.max_lapsed_records_per_pass > MAX_RECONCILE_BATCH_RECORDS`.
//!   Decision: refuses zero-record or over-ceiling reconciliation batch sizes ahead of store scanning, emits a structured bound event naming `"max_lapsed_records_per_pass"`, and emits a secret-free outcome event carrying its elapsed `duration_millis` (`XA-03`).
//!   Dependency: `std::time::Instant` and `tracing` span/event macros.
//!   Outcome: resolves to `Err(IdentityStageReconcileError::InvalidScanBatchLimit { requested_records, min_records: MIN_RECONCILE_BATCH_RECORDS, max_records: MAX_RECONCILE_BATCH_RECORDS })`.
//! - `BRANCH-RECONCILE-EXECUTION-TIMESTAMP-ZERO@v2`: Condition: batch limit is valid and `payload.execution_context.call_started_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS`.
//!   Decision: refuses an uninitialized zero execution timestamp ahead of store scanning without substituting any operating-system clock reading for the caller's timestamp, emitting a secret-free outcome event carrying its elapsed `duration_millis` and `ExecutionTimestampZero` (`XA-03`).
//!   Dependency: `std::time::Instant` and `tracing` span/event macros.
//!   Outcome: resolves to `Err(IdentityStageReconcileError::ExecutionTimestampZero)`.
//! - `BRANCH-RECONCILE-RESUME-CURSOR-SCOPE-INVALID@v2`: Condition: `payload.resume_after_key` is `Some(cursor)` and `!IdempotencyRecordTableKind::StageLeasesAndOutcomes.admits_scope_kind(cursor.scope_kind())` (`IdempotencyScopeKind::SagaRun`).
//!   Decision: refuses a `SagaRun` pagination cursor on a `StageLeasesAndOutcomes` scan ahead of invoking the store, emitting a secret-free outcome event carrying its elapsed `duration_millis` (`XA-03`).
//!   Dependency: `IdempotencyRecordTableKind::admits_scope_kind`, `StageIdempotencyKey::scope_kind`, `std::time::Instant`, and `tracing` span/event macros.
//!   Outcome: resolves to `Err(IdentityStageReconcileError::ResumeCursorScopeInvalid { scope_kind: cursor.scope_kind() })`.
//! - `BRANCH-RECONCILE-INVALID-RECORD-FILTER@v2`: Condition: `payload.record_filter` is `Some(filter)` carrying a caller-supplied field violating any invariant derived from `params.identity_stage_plan_params` (unspecified `None` filter fields are populated by the mandatory effective filter assembled in `BRANCH-RECONCILE-STORE-LIST-FAILED`):
//!   `filter.custody_class == Some(SecretCustodyClass::MemoryOnly)` (`MemoryOnlyCustodyClassForbidden`, `IW-04`), or `filter.principal_form` is `Some(requested_form)` differing from `expected_principal_form` (`PrincipalFormConflict`, `IW-01`, `IW-05`, `IW-06`, `LC-13`);
//!   on `RotatePqKeyCommitment` (`X33`), `filter.caip2_namespace` is `Some(requested_namespace)` (`KeyRotationNamespaceUnsupported`), `filter.rotation_signer_scheme` is `Some(requested_scheme)` differing from `SignatureSchemeId::MlDsa87` (`NonMlDsa87RotationSignerScheme`), `filter.pq_commitment_form` is `Some(requested_form)` differing from `PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87` (`InvalidRotationPqCommitmentForm`), `filter.replay_keying_mode` is `Some(requested_mode)` differing from `ReplayKeyingModeIdentifier::RotationCounter` (`ReplayKeyingModeConflict`), or `filter.deduplication_form` is `Some(requested_form)` differing from `ServiceDeduplicationForm::KeyRotationCounter { principal_form: expected_principal_form, pq_commitment_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87, signer_scheme: SignatureSchemeId::MlDsa87 }` (`DeduplicationFormConflict`);
//!   or on `ChainIntent` operations (`BindIdentity`, `RegisterEnvelopeKeys`, `AdmitDevice`, `RescopeDevice`, `RevokeDevice`, `RotateAuthority`; `LC-13`), `filter.caip2_namespace` is `Some(requested_namespace)` differing from `plan_params.caip2_chain_id().namespace()` (`Caip2NamespaceConflict`), `filter.replay_keying_mode` is `Some(requested_mode)` differing from `ReplayKeyingModeIdentifier::IntentCounter` (`ReplayKeyingModeConflict`), or `filter.deduplication_form` is `Some(requested_form)` differing from `ServiceDeduplicationForm::ChainIntentNonce { principal_form: expected_principal_form }` (`DeduplicationFormConflict`).
//!   Decision: refuses policy-conflicting or cross-chain caller filters fail-closed ahead of store scanning without weakening `X33` or `LC-13` constraints and emits a secret-free outcome event carrying its elapsed `duration_millis` (`XA-03`, `IW-01`..`IW-07`, `LC-13`, `X33`).
//!   Dependency: `IdentityStagePlanParameters::expected_principal_form`, `IdentityStagePlanParameters::caip2_chain_id`, `Caip2ChainId::namespace`, `std::time::Instant`, and `tracing` span/event macros.
//!   Outcome: resolves to `Err(IdentityStageReconcileError::InvalidRecordFilter(refusal))`.
//!
//! Branches (`reconcile_lapsed_identity_stage_leases` — store scan, scan-response verification, and empty batch; every branch's `"identity_stage_reconcile"` `INFO` span, its one in-span pass outcome event, its setting-named bound events, and its zero record spans are verified under `#[cfg(test)]` exclusively through `telemetry_capture::capture::arm` (target `"identity_stage_port::reconcile"`, bounded `max_records`), with zero local subscriber, `set_global_default`, `with_default`, `rebuild_interest_cache`, or harness):
//! - `BRANCH-RECONCILE-STORE-LIST-FAILED@v2`: Condition: all pre-scan checks pass; the effective `Option<LapsedRecordFilter>` is assembled (applying mandatory `KeyRotationCounter` `MlDsa87` + `RotationGuardedMlDsa87` + `RotationCounter` + `principal_form` predicates on `RotatePqKeyCommitment` per `X33`, mandatory `ChainIntentNonce` + `IntentCounter` + `caip2_namespace` + `principal_form` predicates on `BindIdentity`/`RegisterEnvelopeKeys`/`AdmitDevice`/`RescopeDevice`/`RevokeDevice`/`RotateAuthority` per `LC-13`, and caller-provided `payload.record_filter` on local/custody operations `CoordinateQ17gPairing`/`PurgeRevokedDeviceLocalState`/`UpgradeCustodyInPlace`/`RecoverIdentity`); and `call_idempotency_store` for `IdempotencyStoreOperationKind::ListLapsedRecords` on `IdempotencyRecordTableKind::StageLeasesAndOutcomes` resolves to `Err(store_error)`.
//!   Decision: propagates `store_error` unchanged inside `IdentityStageReconcileError::StoreListFailed` (preserving `IdempotencyStoreError` opaque member-source downcasting) without invoking any `IIdentityStagePort` member and emits a secret-free outcome event carrying its elapsed `duration_millis`, `StoreListFailed`, the store error's `disposition`, and `store_refusal_kind` (`XA-03`).
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`], `IdempotencyStoreOperationSlotForms::ListLapsedRecords` from [`idempotency_store_port::acceptance`], `std::time::Instant`, and `tracing` span/event macros.
//!   Outcome: resolves to `Err(IdentityStageReconcileError::StoreListFailed(Box::new(store_error)))`.
//! - `BRANCH-RECONCILE-STORE-OUTPUT-PROTOCOL-VIOLATION@v2`: Condition: `call_idempotency_store` resolves to `Ok(store_output)` that is not `IdempotencyStoreOutput::LapsedRecordsListed(listed)`, OR `listed.table_kind != IdempotencyRecordTableKind::StageLeasesAndOutcomes`, OR `listed.entries.len() > usize::from(params.max_lapsed_records_per_pass)`, OR any entry in `listed.entries` fails strict ascending `StageIdempotencyKey` ordering relative to `payload.resume_after_key` and the immediately preceding entry (checked across all returned entries ahead of invoking `IIdentityStagePort::invoke`).
//!   Decision: refuses malformed, wrong-table, over-batch, or non-ascending store scan responses fail-closed ahead of resuming any stage record (preventing infinite pagination loops or cross-table corruption), emits the `"max_lapsed_records_per_pass"` bound event on `StoreBatchLimitExceeded`, and emits a secret-free outcome event carrying its elapsed `duration_millis` (`XA-03`).
//!   Dependency: `IdempotencyStoreOutput`, `LapsedRecordsListedResponse`, `StageIdempotencyKey::cmp`, `std::time::Instant`, and `tracing` span/event macros.
//!   Outcome: resolves to `Err(IdentityStageReconcileError)` (`UnexpectedStoreOutputVariant`, `StoreOutputTableMismatch`, `StoreBatchLimitExceeded`, or `NonAscendingLapsedRecordOrder`).
//! - `BRANCH-RECONCILE-EMPTY-BATCH@v2`: Condition: `call_idempotency_store` resolves to a valid `LapsedRecordsListed(listed)` with `listed.entries.is_empty()`.
//!   Decision: invokes zero `IIdentityStagePort` members, emits a `"declaration.max_scan_batch_records"` bound event if `listed.next_cursor.is_some()`, emits a secret-free outcome event carrying its elapsed `duration_millis` and zero counts, and returns an empty `IdentityStageReconcileReport` carrying `observed_at_unix_millis: listed.observed_at_unix_millis` and `next_cursor: listed.next_cursor` (`XA-03`).
//!   Dependency: `std::time::Instant` and `tracing` span/event macros.
//!   Outcome: resolves to `Ok(IdentityStageReconcileReport)` with all counts `0` and `entries: Vec::new()`.
//!
//! Branches (`reconcile_lapsed_identity_stage_leases` — per-entry reconciliation loop over `listed.entries`, emitting `"timing_policy.lease_duration_millis"` per lapsed entry and continuing through every entry in strictly ascending `StageIdempotencyKey` order; every branch's `"identity_stage_reconcile_record"` span, its lapsed-lease and deferral setting events, its one in-span `INFO` or `WARN` record outcome event, and, on `BRANCH-RECONCILE-BATCH-COMPLETE`, the `"declaration.max_scan_batch_records"` event and `INFO` pass outcome event in the `"identity_stage_reconcile"` span are verified under `#[cfg(test)]` exclusively through `telemetry_capture::capture::arm` (target `"identity_stage_port::reconcile"`, bounded `max_records`), with zero local subscriber, `set_global_default`, `with_default`, `rebuild_interest_cache`, or harness):
//! - `BRANCH-RECONCILE-ENTRY-UNEXPECTED-SAGA-OR-INVALID-KEY@v2`: Condition: an entry in `listed.entries` is `LapsedRecordEntry::SagaRun(saga_summary)`, OR `LapsedRecordEntry::StageLease(summary)` whose `summary.stage_key.into_narrowing()` yields `StageIdempotencyKeyNarrowing::SagaRun(_)`.
//!   Decision: refuses to invoke `IIdentityStagePort::invoke` on a `SagaRun` record inside a stage-lease scan; builds `IdentityStageEscalationCandidate` with `UnexpectedSagaRunRecord` (`UnexpectedSagaRunEntry`) or `InvalidStageKeyScope` (`InvalidStageKeyScope`), `IdentityStageFailedCapability::IdempotencyCustody`, and `IdentityStageRecoveryAction::ReconcileInFlightStage`; emits a secret-free escalation record event with `disposition` `"ambiguous_in_flight_failure"`; advances `escalated_count` via `usize::saturating_add(1)`; and proceeds to the next entry (`XA-03`).
//!   Dependency: `StageIdempotencyKey::into_narrowing` from [`boundary_wrappers::idempotency_primitives`], `usize::saturating_add`, `std::time::Instant`, and `tracing` event macros.
//!   Outcome: appends `IdentityStageReconcileEntryRecord` with `IdentityStageReconcileEntryOutcome::EscalationRequired` to `report.entries`.
//! - `BRANCH-RECONCILE-ENTRY-CUSTODY-OR-DEDUP-POLICY-VIOLATION@v2`: Condition: `LapsedRecordEntry::StageLease(summary)` narrows to `ExecutionStageIdempotencyKey`, and either:
//!   any slot in `summary.custodied_slot_summaries` carries `secret_custody_class == Some(SecretCustodyClass::MemoryOnly)` (`MemoryOnlyCustodyViolation`, `IW-04`);
//!   OR `summary.deduplication_summary` is `Some(dedup)` violating `X33` on `RotatePqKeyCommitment` (`rotation_signer_scheme != Some(SignatureSchemeId::MlDsa87)` or `pq_commitment_form != Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87)` or `replay_keying_mode != Some(ReplayKeyingModeIdentifier::RotationCounter)` -> `PqRotationAuthorityViolation`), violating `LC-13` on `ChainIntent` operations (`dedup.principal_form != Some(expected_principal_form)` or `caip2_namespace != Some(expected_namespace)` or `replay_keying_mode != Some(ReplayKeyingModeIdentifier::IntentCounter)` -> `DeduplicationMetadataMismatch`), or violating `expected_principal_form` (`dedup.principal_form != Some(expected_principal_form)` on `RotatePqKeyCommitment`, or `dedup.principal_form` being `Some(actual)` differing from `expected_principal_form` on local/custody operations -> `DeduplicationMetadataMismatch`).
//!   Decision: blocks resume ahead of `IIdentityStagePort::invoke`; records `EscalationRequired` carrying `MemoryOnlyCustodySlot` (`IdentityStageFailedCapability::IdempotencyCustody`, `IdentityStageRecoveryAction::VerifyCustodyAndRollback`) or `DeduplicationSummaryMismatch` (`IdentityStageFailedCapability::from_operation_kind(operation)`, `IdentityStageRecoveryAction::VerifyPrincipalAndAuthorityBindings`) without reading secret bytes; emits a secret-free escalation record event with `disposition` `"ambiguous_in_flight_failure"`; advances `escalated_count` via `usize::saturating_add(1)`; and proceeds to the next entry (`XA-03`, `IW-04`, `LC-13`, `X33`).
//!   Dependency: `IdentityStagePlanParameters::expected_principal_form`, `Caip2ChainId::namespace`, `IdentityStageFailedCapability::from_operation_kind`, `usize::saturating_add`, `std::time::Instant`, and `tracing` event macros.
//!   Outcome: appends `IdentityStageReconcileEntryRecord` with `IdentityStageReconcileEntryOutcome::EscalationRequired` to `report.entries`.
//! - `BRANCH-RECONCILE-ENTRY-SETTLED-OUTPUT@v2`: Condition: pre-resume summary checks pass, `member.port.invoke(IdentityStagePortParams { plan_params: params.identity_stage_plan_params.clone() }, IdentityStagePayload { idempotency_key: execution_key, envelope: IdentityStageInvocationEnvelope::ResumeByKey }).await` resolves to `Ok(output)`, and `output.form_descriptor() == expected_output_form_bundle.output_form()`, `output.output_form_bundle().operation_kind() == expected_output_form_bundle.operation_kind()`, `output.output_form_bundle().output_form() == expected_output_form_bundle.output_form()`, and `output.output_form_bundle().principal_form() == expected_output_form_bundle.principal_form()`.
//!   Decision: accepts the settled or replayed stage output without re-supplying moved single-use inputs or holding any span/lock guard across `.await`, advances `settled_output_count` via `usize::saturating_add(1)`, emits the completed record event, and proceeds to the next entry (`XA-03`, `IW-01`..`IW-07`, `LC-13`, `X33`).
//!   Dependency: `IIdentityStagePort::invoke`, `IdentityStageOutput::form_descriptor`, `IdentityStageOutput::output_form_bundle`, `usize::saturating_add`, `std::time::Instant`, and `tracing` event macros.
//!   Outcome: appends `IdentityStageReconcileEntryRecord` with `IdentityStageReconcileEntryOutcome::SettledOutput(Box::new(output))` to `report.entries`.
//! - `BRANCH-RECONCILE-ENTRY-OUTPUT-MISMATCH-ESCALATION@v2`: Condition: `member.port.invoke(...).await` resolves to `Ok(output)` disagreeing with `expected_output_form_bundle` on `form_descriptor()` (`DescriptorOperation`), `output_form_bundle()` operation/output form (`BundleOperation`), or `output_form_bundle().principal_form()` (`PrincipalForm`), checked in that order.
//!   Decision: refuses to count a form-violating settled output as cleanly reconciled; records `EscalationRequired` with `OutputConformanceMismatch`, `OutputMismatch(...)`, `IdentityStageFailedCapability::from_operation_kind(operation)`, and `IdentityStageRecoveryAction::InspectSettledOutcomeAndReplan`; emits a secret-free escalation record event with `disposition` `"settled_post_effect_failure"`; advances `escalated_count` via `usize::saturating_add(1)`; and proceeds to the next entry (`XA-03`, `IW-01`..`IW-07`, `LC-13`, `X33`).
//!   Dependency: `IIdentityStagePort::invoke`, `IdentityStageOutput::form_descriptor`, `IdentityStageOutput::output_form_bundle`, `IdentityStageFailedCapability::from_operation_kind`, `usize::saturating_add`, `std::time::Instant`, and `tracing` event macros.
//!   Outcome: appends `IdentityStageReconcileEntryRecord` with `IdentityStageReconcileEntryOutcome::EscalationRequired` to `report.entries`.
//! - `BRANCH-RECONCILE-ENTRY-SETTLED-OBSERVED-FAILURE@v2`: Condition: `member.port.invoke(...).await` resolves to `Err(error)` whose `error.refusal_detail()` is `Some(IdentityStageRefusalDetail::ReplayedFailure { outcome })`.
//!   Decision: classifies the record as cleanly settled with a strictly data-only `ObservedSettlementOutcome` (zero stored errors or error codes, zero escalation), advances `settled_observed_failure_count` via `usize::saturating_add(1)`, emits the completed record event with the member error's `disposition` and `refusal_detail_kind`, and proceeds to the next entry (`XA-03`).
//!   Dependency: `IIdentityStagePort::invoke`, `IdentityStageError::refusal_detail`, `IdentityStageError::recovery_action`, `usize::saturating_add`, `std::time::Instant`, and `tracing` event macros.
//!   Outcome: appends `IdentityStageReconcileEntryRecord` with `IdentityStageReconcileEntryOutcome::SettledObservedFailure { outcome, recovery_action }` to `report.entries`.
//! - `BRANCH-RECONCILE-ENTRY-SETTLED-ALREADY-CLAIMED@v2`: Condition: `member.port.invoke(...).await` resolves to `Err(error)` whose `error.refusal_detail()` is `Some(IdentityStageRefusalDetail::AlreadyClaimedSingleUseOutput)`.
//!   Decision: classifies the record as already settled with its claim-once single-use output previously delivered (zero escalation), advances `settled_already_claimed_count` via `usize::saturating_add(1)`, emits the completed record event with the member error's `disposition` and `refusal_detail_kind`, and proceeds to the next entry (`XA-03`).
//!   Dependency: `IIdentityStagePort::invoke`, `IdentityStageError::refusal_detail`, `IdentityStageError::recovery_action`, `usize::saturating_add`, `std::time::Instant`, and `tracing` event macros.
//!   Outcome: appends `IdentityStageReconcileEntryRecord` with `IdentityStageReconcileEntryOutcome::SettledAlreadyClaimed { recovery_action }` to `report.entries`.
//! - `BRANCH-RECONCILE-ENTRY-DEFERRED-LIVE-LEASE-CONFLICT@v2`: Condition: `member.port.invoke(...).await` resolves to `Err(error)` whose `error.refusal_detail()` is `Some(IdentityStageRefusalDetail::LiveLeaseConflict)`.
//!   Decision: emits a structured lease-conflict event naming `"timing_policy.lease_duration_millis"` noting concurrent lease reclamation under a newer monotonic `FencingToken`, leaves the record to its active holder without escalating, advances `deferred_live_lease_count` via `usize::saturating_add(1)`, emits the completed record event with the member error's `disposition` and `refusal_detail_kind`, and proceeds to the next entry (`XA-03`).
//!   Dependency: `IIdentityStagePort::invoke`, `IdentityStageError::refusal_detail`, `usize::saturating_add`, `std::time::Instant`, and `tracing` event macros.
//!   Outcome: appends `IdentityStageReconcileEntryRecord` with `IdentityStageReconcileEntryOutcome::DeferredLiveLeaseConflict` to `report.entries`.
//! - `BRANCH-RECONCILE-ENTRY-PORT-ERROR-ESCALATION@v2`: Condition: `member.port.invoke(...).await` resolves to any other `Err(error)` (`ValueRefusal` -> `StageValueRefusal`, `PreEffectFailure` -> `PreEffectMemberFailure`, `SettledPostEffectFailure` -> `SettledPostEffectMemberFailure`, or `AmbiguousInFlightFailure` -> `AmbiguousInFlightMemberFailure`).
//!   Decision: preserves `error` intact inside `IdentityStageEscalationCause::PortError(Box::new(error))` (retaining opaque member-source downcasting via `downcast_member_source_ref::<E>()`), records `failed_capability: error.failed_capability()` and `recovery_action: error.recovery_action()`, emits a secret-free escalation record event carrying `error`'s own `disposition` and its `refusal_detail_kind` (`"member_source"` on a member-source error) without formatting raw secret bytes or opaque error text, advances `escalated_count` via `usize::saturating_add(1)`, and proceeds to the next entry (`XA-03`, `IW-01`..`IW-07`, `LC-13`, `X33`).
//!   Dependency: `IIdentityStagePort::invoke`, `IdentityStageError::disposition`, `IdentityStageError::failed_capability`, `IdentityStageError::recovery_action`, `usize::saturating_add`, `std::time::Instant`, and `tracing` event macros.
//!   Outcome: appends `IdentityStageReconcileEntryRecord` with `IdentityStageReconcileEntryOutcome::EscalationRequired` to `report.entries`.
//! - `BRANCH-RECONCILE-BATCH-COMPLETE@v2`: Condition: every entry in non-empty `listed.entries` has been classified.
//!   Decision: emits a `"declaration.max_scan_batch_records"` bound event when `listed.next_cursor.is_some()` (signaling additional lapsed records await subsequent pagination passes), emits the secret-free batch outcome event inside `identity_stage_reconcile` carrying its elapsed `duration_millis`, `observed_at_unix_millis`, `finality_mode`, `has_next_cursor`, and all five per-kind counts, and returns `Ok(IdentityStageReconcileReport)` (`XA-03`, `IW-01`..`IW-07`, `LC-13`, `X33`).
//!   Dependency: `std::time::Instant` and `tracing` event macros.
//!   Outcome: resolves to `Ok(IdentityStageReconcileReport)` with `scanned_count == entries.len()` and `next_cursor` preserved verbatim from `listed.next_cursor`.
#![cfg_attr(
    any(test, feature = "test-support"),
    doc = "",
    doc = " Also cross-references the stateful idempotency-store substitute in [`idempotency_store_port::port_substitute`]."
)]
#![cfg_attr(
    test,
    doc = "",
    doc = " Also cross-references [`telemetry_capture::capture`] for `#[cfg(test)]` telemetry assertions via `telemetry-capture` (`[dev-dependencies]`, `features = [\"test-support\"]`)."
)]

mod diagnostics;
mod engine;
mod identifiers;
mod interface;
mod interface_identifiers;
mod interface_outcomes;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod telemetry;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_entries_and_substitute;
#[cfg(test)]
mod test_filter_refusals;
#[cfg(test)]
mod test_harness;
#[cfg(test)]
mod test_pre_scan;
#[cfg(test)]
mod test_projections_and_mocks;
#[cfg(test)]
mod test_store_scan;
#[cfg(test)]
mod test_substitute_batches;
#[cfg(test)]
mod test_substitute_operations;
mod validation;

pub use self::interface::{
    IdentityStageEscalationCandidate, IdentityStageEscalationCause, IdentityStageEscalationReason,
    IdentityStageReconcileDeps, IdentityStageReconcileEntryKind,
    IdentityStageReconcileEntryOutcome, IdentityStageReconcileEntryRecord,
    IdentityStageReconcileError, IdentityStageReconcileErrorKind,
    IdentityStageReconcileFilterRefusal, IdentityStageReconcileFuture,
    IdentityStageReconcileMember, IdentityStageReconcileMemberMap,
    IdentityStageReconcileOutputMismatch, IdentityStageReconcileParams,
    IdentityStageReconcilePayload, IdentityStageReconcileReport, IdentityStageReconcileReturn,
    MAX_RECONCILE_BATCH_RECORDS, MIN_RECONCILE_BATCH_RECORDS, ReconcileLapsedIdentityStageLeasesFn,
    SharedIdentityStagePort,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    IdentityStageEscalationCandidateOverrides, IdentityStageReconcileDepsOverrides,
    IdentityStageReconcileEntryRecordOverrides, IdentityStageReconcileMemberOverrides,
    IdentityStageReconcileParamsOverrides, IdentityStageReconcilePayloadOverrides,
    IdentityStageReconcileReportOverrides, build_identity_stage_escalation_candidate,
    build_identity_stage_reconcile_deps, build_identity_stage_reconcile_entry_record,
    build_identity_stage_reconcile_member, build_identity_stage_reconcile_params,
    build_identity_stage_reconcile_payload, build_identity_stage_reconcile_report,
    mock_reconcile_lapsed_identity_stage_leases,
};

/// Reconciles one bounded batch of lapsed `StageLeasesAndOutcomes` records for the selected irreversible `identity-stage-port` operation using key-only `ResumeByKey` invocations over dynamically dispatchable `IIdentityStagePort` handles (`XA-03`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03, IW-01, BRANCH-RECONCILE-EMPTY-BATCH
/// // Contract: reconcile_lapsed_identity_stage_leases validates composition, irreversibility, bounds, and filters, queries ListLapsedRecords via idempotency-store-port, and resolves an empty batch cleanly with zero stage invocations.
/// // Arrange: a healthy IdempotencyStorePortSubstitute wired into IdempotencyStoreCallDeps, an AccountLifecycle IdentityStageReconcileMember, and valid BindIdentity reconcile params and payload.
/// // Act: call reconcile_lapsed_identity_stage_leases and poll the returned Send future to completion with Waker::noop().
/// // Assert: resolves to Ok(IdentityStageReconcileReport) with scanned_count == 0, finality_mode == Resumable, and next_cursor == None.
/// use std::collections::{BTreeMap, BTreeSet};
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
///
/// use idempotency_store_port::call::{
///     IdempotencyCallExecutionContextOverrides, IdempotencyStoreCallDeps,
///     IdempotencyStoreRegisteredMember, build_idempotency_call_execution_context,
/// };
/// use idempotency_store_port::declaration::{
///     DerivedTablePlanParamsOverrides, IdempotencyRecordTableKind, IdempotencyStoreIdentifier,
///     IdempotencyStoreOperationKind, IdempotencyStorePlanParams, build_derived_table_plan_params,
///     build_idempotency_store_declaration,
/// };
/// use idempotency_store_port::port_substitute::{
///     IdempotencyStorePortSubstituteConstructorParamsOverrides,
///     build_idempotency_store_port_substitute,
/// };
/// use identity_stage_port::declaration::{
///     BindIdentityInputForms, BindIdentityPlanParams, IdentityCustodyCapability, IdentityDeviceRole,
///     IdentitySigningOrigin, IdentityStageCrashRepetitionBehavior, IdentityStageCrossSlotRelation,
///     IdentityStageFinalityDeclaration, IdentityStageFinalityMode, IdentityStageIdentifier,
///     IdentityStageInnerFamilySelection, IdentityStageInputFormBundle,
///     IdentityStageIrreversibleEffectDeclaration, IdentityStageMemberDeclaration,
///     IdentityStageMemberDeclarationConstructorParams, IdentityStageOperationKind,
///     IdentityStageOperationPlanParams, IdentityStagePayload, IdentityStagePlanParameters,
///     IdentityStagePlanParametersConstructorParams, IdentityStagePortParams,
///     IdentityStageSideEffectDeclaration, IdentitySubmissionMode,
/// };
/// use identity_stage_port::port::{IIdentityStagePort, IdentityStageCallFuture};
/// use identity_stage_port::reconcile::{
///     IdentityStageReconcileDeps, IdentityStageReconcileMember, IdentityStageReconcileParams,
///     IdentityStageReconcilePayload, reconcile_lapsed_identity_stage_leases,
/// };
/// use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
/// use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
/// use protocol_products::envelope_and_pop_forms::{
///     EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor, WrapCoinsFormDescriptor,
/// };
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace, SignedIntentFormDescriptor,
/// };
/// use protocol_products::key_commitment::{
///     DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
///     PqKeyCommitmentFormDescriptor,
/// };
///
/// struct UnusedDocStagePort;
///
/// impl IIdentityStagePort for UnusedDocStagePort {
///     fn invoke<'a>(
///         &'a self,
///         _params: IdentityStagePortParams,
///         _payload: IdentityStagePayload,
///     ) -> IdentityStageCallFuture<'a> {
///         unreachable!("empty lapsed-record batch invokes zero stage ports")
///     }
/// }
///
/// // Arrange
/// let store_sub = build_idempotency_store_port_substitute(
///     IdempotencyStorePortSubstituteConstructorParamsOverrides::default(),
/// );
/// let mut store_members = BTreeMap::new();
/// store_members.insert(
///     IdempotencyStoreIdentifier::Redb,
///     IdempotencyStoreRegisteredMember {
///         declaration: build_idempotency_store_declaration(Default::default()),
///         port: Arc::new(store_sub),
///     },
/// );
/// let declaration = IdentityStageMemberDeclaration::try_new(
///     IdentityStageMemberDeclarationConstructorParams {
///         identifier: IdentityStageIdentifier::AccountLifecycle,
///         accepted_operations: BTreeSet::from([IdentityStageOperationKind::BindIdentity]),
///         accepted_chain_forms: BTreeSet::from([SuiteChainFormsIdentifier::Evm]),
///         accepted_intent_forms: BTreeSet::from([SignedIntentFormDescriptor::EvmEip712]),
///         accepted_handshake_forms: BTreeSet::from([
///             HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///         ]),
///         accepted_pq_commitment_forms: BTreeSet::from([
///             PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///         ]),
///         accepted_did_anchor_forms: BTreeSet::from([
///             DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
///         ]),
///         accepted_recipient_envelope_public_key_forms: BTreeSet::from([
///             EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
///         ]),
///         accepted_recipient_pop_forms: BTreeSet::from([
///             PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
///         ]),
///         accepted_pairwise_public_key_forms: BTreeSet::from([
///             EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral,
///         ]),
///         accepted_pairwise_pop_forms: BTreeSet::from([
///             PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding,
///         ]),
///         accepted_pairwise_wrap_coins_forms: BTreeSet::from([
///             WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
///         ]),
///         accepted_signing_origins: BTreeSet::from([IdentitySigningOrigin::LocalCustodyKey]),
///         accepted_device_roles: BTreeSet::from([IdentityDeviceRole::Root]),
///         accepted_custody_capabilities: BTreeSet::from([IdentityCustodyCapability::Signing]),
///         accepted_submission_modes: BTreeSet::from([IdentitySubmissionMode::PaymasterSponsored]),
///         inner_family_selections: BTreeSet::from([
///             IdentityStageInnerFamilySelection::Custody,
///             IdentityStageInnerFamilySelection::Identity,
///             IdentityStageInnerFamilySelection::Chain,
///             IdentityStageInnerFamilySelection::Submission,
///             IdentityStageInnerFamilySelection::IdempotencyStore,
///         ]),
///         required_cross_slot_relations: BTreeSet::from([
///             IdentityStageCrossSlotRelation::PrincipalMatchesChainForms,
///             IdentityStageCrossSlotRelation::SignedIntentMatchesChainAndAction,
///         ]),
///         operation_side_effects: BTreeMap::from([(
///             IdentityStageOperationKind::BindIdentity,
///             IdentityStageSideEffectDeclaration::Irreversible(
///                 IdentityStageIrreversibleEffectDeclaration {
///                     finality: IdentityStageFinalityDeclaration::Resumable {
///                         can_refuse_after_admission: true,
///                     },
///                     crash_repetition:
///                         IdentityStageCrashRepetitionBehavior::DeduplicatedByServiceIdentity,
///                 },
///             ),
///         )]),
///     },
/// )?;
/// let mut stage_members = BTreeMap::new();
/// stage_members.insert(
///     IdentityStageIdentifier::AccountLifecycle,
///     IdentityStageReconcileMember {
///         declaration,
///         port: Arc::new(UnusedDocStagePort),
///     },
/// );
/// let deps = IdentityStageReconcileDeps {
///     idempotency_store: IdempotencyStoreCallDeps {
///         members: store_members,
///     },
///     identity_stage_members: stage_members,
/// };
/// let plan_params = IdentityStagePlanParameters::try_new(
///     IdentityStagePlanParametersConstructorParams {
///         chain_forms: SuiteChainFormsIdentifier::Evm,
///         caip2_chain_id: Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
///             namespace: Caip2ChainNamespace::Eip155,
///             chain_id: 1,
///         })?,
///         signing_origin: IdentitySigningOrigin::LocalCustodyKey,
///         acting_device_role: IdentityDeviceRole::Root,
///         required_custody_capabilities: BTreeSet::from([IdentityCustodyCapability::Signing]),
///         admit_crash_repetition: false,
///         operation_params: IdentityStageOperationPlanParams::BindIdentity(
///             BindIdentityPlanParams {
///                 handshake_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///                 did_anchor_form: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
///                 submission_mode: IdentitySubmissionMode::PaymasterSponsored,
///             },
///         ),
///     },
/// )?;
/// let store_plan_params = IdempotencyStorePlanParams::from_operations(
///     build_derived_table_plan_params(DerivedTablePlanParamsOverrides {
///         primary_table: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
///         primary_operation: Some(IdempotencyStoreOperationKind::ListLapsedRecords),
///         ..Default::default()
///     }),
/// );
/// let params = IdentityStageReconcileParams {
///     store_identifier: IdempotencyStoreIdentifier::Redb,
///     store_plan_params,
///     identity_stage_identifier: IdentityStageIdentifier::AccountLifecycle,
///     identity_stage_plan_params: plan_params,
///     expected_input_forms: IdentityStageInputFormBundle::BindIdentity(BindIdentityInputForms {
///         principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///         signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
///         handshake_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///         pq_key_commitment_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///         did_anchor_form: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
///     }),
///     max_lapsed_records_per_pass: 32,
/// };
/// let payload = IdentityStageReconcilePayload {
///     execution_context: build_idempotency_call_execution_context(
///         IdempotencyCallExecutionContextOverrides::default(),
///     ),
///     resume_after_key: None,
///     record_filter: None,
/// };
///
/// // Act
/// let mut future = reconcile_lapsed_identity_stage_leases(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let report = match future.as_mut().poll(&mut cx) {
///     Poll::Ready(result) => result?,
///     Poll::Pending => return Err("reconcile future unexpectedly pending".into()),
/// };
///
/// // Assert
/// assert_eq!(report.scanned_count, 0);
/// assert_eq!(report.finality_mode, IdentityStageFinalityMode::Resumable);
/// assert_eq!(report.next_cursor, None);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[must_use]
pub fn reconcile_lapsed_identity_stage_leases<'a>(
    deps: &'a IdentityStageReconcileDeps,
    params: IdentityStageReconcileParams,
    payload: IdentityStageReconcilePayload,
) -> IdentityStageReconcileFuture<'a> {
    use tracing::Instrument;

    let span = telemetry::create_reconcile_span(&params, &payload);
    Box::pin(
        engine::execute_reconcile_lapsed_identity_stage_leases(deps, params, payload)
            .instrument(span),
    )
}

const _: ReconcileLapsedIdentityStageLeasesFn = reconcile_lapsed_identity_stage_leases;
