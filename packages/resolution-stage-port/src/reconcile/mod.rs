//! Lapsed-lease grant-request batch and `SET_MATCH` prefetch reconciliation entrypoint over `idempotency-store-port` and `IResolutionStagePort` (`XA-03`, `PR-10`, `PR-11`, `LC-12`).
//!
//! Cross-references [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::swarm_locators`], [`protocol_products::credential_forms`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//! Also cross-references [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`idempotency_store_port::port`], [`idempotency_store_port::acceptance`], and [`idempotency_store_port::call`].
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
//!
//! This irreversible family-reconciliation folder sits in `resolution-stage-port` above [`crate::declaration`], [`crate::error`], [`crate::port`], [`crate::acceptance`], and [`idempotency_store_port::call`] with zero concrete, adapter, or vendor dependencies and zero direct operating-system clock, entropy, or filesystem reads.
//! It exposes `reconcile_resolution_stage` as the sole lapsed-lease reconciliation entrypoint for the two lease-fenced write-path operations of `resolution-stage-port` (`ResolutionStageOperationKind::EnqueueGrantRequestBatch` for `PR-10` and `LC-12`, and `ResolutionStageOperationKind::PrefetchSetMatch` for `PR-11`, both confined strictly to `ResolutionOperatingMode::DefaultHedged`), serving both background `plan-orchestrator/completer` batch sweeps (`ListLapsedRecords` -> `ResumeStageByKey` -> `IResolutionStagePort::invoke` with `ResumeByKey` -> `SettleStageOutcome`) and single-key retries while preserving monotonic `FencingToken` authority, data-only settlement outcome records, by-move single-use `SignedIntentProduct` custody recovery on definitive no-effect refusal, and unresolvable-record flagging for `operator-escalation-port` (`XA-03`).
//!
//! Requirements:
//! - `XA-03@v2`
//! - `PR-10`
//! - `PR-11`
//! - `LC-12`
//!
//! Architectural surface and owned types (with zero shared word prefix or suffix across any closed enum's variants, zero production `Default` implementations, checked integer arithmetic on every production count or length calculation, and zero wildcard match arms over closed sets):
//! - Reconciliation bound and versioned settled-output encoding constants (reusing `MIN_ISSUED_AT_UNIX_MILLIS` and `MAX_OUTCOME_PAYLOAD_BYTE_LENGTH` from [`boundary_wrappers::idempotency_primitives`] and `MAX_SCAN_BATCH_RECORDS` and `MAX_SINGLE_USE_CUSTODY_SLOTS` from [`idempotency_store_port::declaration`] without redeclaring upstream constants):
//!   - `MIN_RECONCILE_SCAN_BATCH_LIMIT` (`1_u16`), refusing zero-record no-op lapsed-lease scans while bounding per-pass batch reclamation to `1..=MAX_SCAN_BATCH_RECORDS` (`1_024`) (`XA-03`).
//!   - `RESOLUTION_RECONCILE_OUTCOME_ENCODING_VERSION_V1` (`1_u8`, nonzero so zero-initialized memory never aliases a valid version), prepended ahead of `operation_kind.wire_code()` and deterministic fixed-width little-endian non-secret encodings of validated `EnqueuedGrantRequestBatchOutput` or `PrefetchedSetMatchOutput` values inside `OutputSlotCustodyMode::PublicMultiUse` `SettledOutputSlot` records (`XA-03`).
//!   - Rationale: `EnqueueGrantRequestBatch` and `PrefetchSetMatch` emit non-secret multi-use outputs and zero single-use output wrappers, so every committed reconciliation output settles into one canonical `slot_index: 0` `OutputSlotCustodyMode::PublicMultiUse` slot whose embedded `PrincipalId`, `DeploymentId`, and `ParameterSetDigest` values pass owning-package `decode_receipt` verification ahead of persistence.
//! - Named collaborator, member-map, direct two-arm return, `Send` future, and function-pointer aliases (eliminating inline `Arc<dyn ...>`, `BTreeMap<...>`, `Pin<Box<dyn Future<...>>>`, and composed `Result<...>` signatures):
//!   - `SharedResolutionStagePort` (`Arc<dyn IResolutionStagePort>` over `IResolutionStagePort` from [`crate::port`]) and `ResolutionStageReconcileMemberMap` (`BTreeMap<ResolutionStageIdentifier, ResolutionStageReconcileMember>` over `ResolutionStageIdentifier` from [`crate::declaration`], using ordered `BTreeMap` rather than `HashMap` for deterministic lookup and diagnostics).
//!   - `ResolutionStageReconcileReturn` (`Result<ResolutionStageReconcileReport, ResolutionStageReconcileError>`), `ResolutionStageReconcileFuture<'a>` (`Pin<Box<dyn Future<Output = ResolutionStageReconcileReturn> + Send + 'a>>`), and `ReconcileResolutionStageFn` (`for<'a> fn(&'a ResolutionStageReconcileDeps, ResolutionStageReconcileParams, ResolutionStageReconcilePayload) -> ResolutionStageReconcileFuture<'a>`).
//! - Standalone four-slot reconciliation input types (`deps`, `params`, `payload`):
//!   - `ResolutionStageReconcileMember` (`Clone`, `Send + Sync + 'static`, custom metadata-only `std::fmt::Debug` formatting `declaration` alone without requiring `Debug` on `dyn IResolutionStagePort`; `pub declaration: ResolutionStageMemberDeclaration`, `pub port: SharedResolutionStagePort`), pairing each member port handle with its static `ResolutionStageMemberDeclaration` so `reconcile_resolution_stage` checks `declaration.member_id() == params.member_id` and executes `admit_resolution_stage_composition` ahead of store or port dispatch.
//!   - `ResolutionStageReconcileDeps` (`Clone`, `Debug`, `Send + Sync + 'static`; `pub idempotency_store_deps: IdempotencyStoreCallDeps` from [`idempotency_store_port::call`], `pub resolution_stage_members: ResolutionStageReconcileMemberMap`), holding solely the two collaborator maps invoked on reconciliation branches with zero unused handles and zero concrete or adapter types.
//!   - `ResolutionStageReconcileParams` (`Clone`, `Debug`, `PartialEq`, `Eq`; `pub member_id: ResolutionStageIdentifier`, `pub plan_parameters: ResolutionStagePlanParameters`, `pub accepted_input_form: ResolutionStageInputForm`, `pub idempotency_store_params: IdempotencyStoreCallParams`, `pub expected_outcome_form: IdempotencyOutcomeRecordForm`, `pub outcome_record_version: SettlementOutcomeRecordVersion`, `pub scan_batch_limit: u16`), binding the admitted `DefaultHedged` reconcilable operation (`EnqueueGrantRequestBatch` or `PrefetchSetMatch`), its input form descriptor, the holder-scoped `idempotency-store-port` call parameters, the canonical `OutputProducts` slot-`0` `PublicMultiUse` expected outcome schema, the additive `SettlementOutcomeRecordVersion`, and the bounded scan ceiling (`MIN_RECONCILE_SCAN_BATCH_LIMIT..=MAX_SCAN_BATCH_RECORDS`).
//!   - Closed reconciliation target selector `ResolutionStageReconcileTarget` (`Clone`, `Debug`, `PartialEq`, `Eq`):
//!     - `ScanLapsedBatch { resume_after_key: Option<StageIdempotencyKey>, filter: Option<LapsedRecordFilter> }` (driving bounded `ListLapsedRecords` pagination over `IdempotencyRecordTableKind::StageLeasesAndOutcomes` for `plan-orchestrator/completer`).
//!     - `SingleStageKey { stage_key: ExecutionStageIdempotencyKey, expected_fingerprint: Option<InputFingerprint>, custodied_input_slots: Vec<SingleUseCustodySlotForm> }` (targeting one known lapsed stage key directly via `ResumeStageByKey`, carrying the key's expected positional single-use custody slot descriptors ordered by `0..slot_count` positional slot index where identical slot-form descriptors may repeat across distinct slots, validated against `params.accepted_input_form`).
//!   - `ResolutionStageReconcilePayload` (`Clone`, `Debug`, `PartialEq`, `Eq`; `pub run_key: StageIdempotencyKey`, `pub reconciled_at_unix_millis: u64`, `pub target: ResolutionStageReconcileTarget`), carrying the enclosing run's `StageIdempotencyKey` for `IdempotencyCallExecutionContext` and `tracing` span attribution alongside the caller's `clock-port`-issued `reconciled_at_unix_millis` (`>= MIN_ISSUED_AT_UNIX_MILLIS`) so duration and settlement timestamps remain deterministic with zero direct operating-system clock reads.
//! - Closed reconciliation outcome classification, per-record outcome records, report, and uniquely owned thread-safe errors (boxing every multi-field outcome arm and carried callee error via uniquely owned `Box<...>` with zero `Arc`/`Rc` to prevent `clippy::large_enum_variant` stack inflation):
//!   - Closed per-record outcome identifier `ResolutionStageReconcileOutcomeKind` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `ALL: [Self; 7]` in strictly ascending derived `Ord` order):
//!     `SettledOutput` (`"settled_output"`), `SettledObservedFailure` (`"settled_observed_failure"`), `AlreadySettledOutput` (`"already_settled_output"`), `AlreadySettledObservedFailure` (`"already_settled_observed_failure"`), `DeferredLiveLeaseConflict` (`"deferred_live_lease_conflict"`), `DeferredForRetry` (`"deferred_for_retry"`), and `UnresolvableForEscalation` (`"unresolvable_for_escalation"`), exposing total `const fn name(self) -> &'static str` and `const fn requires_operator_escalation(self) -> bool` (`true` solely on `UnresolvableForEscalation`).
//!   - Per-record outcome payload structs (`Send + Sync + 'static`, form-descriptor-only `Debug`, outer `PartialEq`/`Eq` with `#[cfg(any(test, feature = "test-support"))]` constant-time custody content equality where `RecoveredSingleUseInputs` is carried):
//!     - `ReconciledSettledOutput` (`Clone`, `Debug`, `PartialEq`, `Eq`; `pub previous_lapsed_token: FencingToken`, `pub settled_fencing_token: FencingToken`, `pub settled_at_unix_millis: u64`, `pub retention_expires_at_unix_millis: u64`, `pub stage_output: ResolutionStageOutput`).
//!     - `ReconciledObservedFailure` (move-only `!Clone`, `!Copy`; `pub previous_lapsed_token: FencingToken`, `pub settled_fencing_token: FencingToken`, `pub observed_fact_kind: ObservedSettlementFactKind`, `pub settled_at_unix_millis: u64`, `pub retention_expires_at_unix_millis: u64`, `pub stage_error: Box<ResolutionStageError>`, `pub released_unconsumed_inputs: RecoveredSingleUseInputs`), preserving the live `ResolutionStageError` (and its opaque member source) unchanged alongside the once-released move-only `SignedIntentProduct` single-use custody from `SettleStageOutcome` on `NoEffectObserved`.
//!     - `ReconciledAlreadySettledOutput` (`Clone`, `Debug`, `PartialEq`, `Eq`; `pub settled_replay: SettledStageReplay`).
//!     - `ReconciledAlreadySettledFailure` (move-only `!Clone`, `!Copy`; `pub store_error: Box<IdempotencyStoreError>` carrying `IdempotencyStoreRefusalDetail::ReplayedFailure(Box<ObservedSettlementOutcomeRecord>)` unchanged).
//!     - `ReconciledLiveLeaseConflict` (move-only `!Clone`, `!Copy`; `pub store_error: Box<IdempotencyStoreError>` carrying `IdempotencyStoreRefusalDetail::LiveLeaseConflict` unchanged).
//!     - `ReconciledDeferredRetry` (move-only `!Clone`, `!Copy`; `pub previous_lapsed_token: FencingToken`, `pub reclaimed_fencing_token: FencingToken`, `pub stage_error: Box<ResolutionStageError>` preserved unchanged while durable custody stays in flight for retry).
//!     - `ReconciledUnresolvableRecord` (move-only `!Clone`, `!Copy`; `pub previous_lapsed_token: Option<FencingToken>`, `pub reclaimed_fencing_token: Option<FencingToken>`, `pub cause: ResolutionStageUnresolvableCause`) flagging an unresolvable lapsed record for `plan-orchestrator/completer` operator escalation via `operator-escalation-port` (`XA-03`).
//!   - Closed per-record outcome sum `ResolutionStageReconcileOutcome` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, outer `PartialEq`/`Eq`) enumerating `SettledOutput(Box<ReconciledSettledOutput>)`, `SettledObservedFailure(Box<ReconciledObservedFailure>)`, `AlreadySettledOutput(Box<ReconciledAlreadySettledOutput>)`, `AlreadySettledObservedFailure(Box<ReconciledAlreadySettledFailure>)`, `DeferredLiveLeaseConflict(Box<ReconciledLiveLeaseConflict>)`, `DeferredForRetry(Box<ReconciledDeferredRetry>)`, and `UnresolvableForEscalation(Box<ReconciledUnresolvableRecord>)`, exposing `const fn outcome_kind(&self) -> ResolutionStageReconcileOutcomeKind` and `const fn requires_operator_escalation(&self) -> bool`.
//!   - Per-record entry `ResolutionStageReconcileEntry` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, outer `PartialEq`/`Eq`; `pub stage_key: ExecutionStageIdempotencyKey`, `pub outcome: ResolutionStageReconcileOutcome`), exposing `const fn outcome_kind(&self) -> ResolutionStageReconcileOutcomeKind` and `const fn requires_operator_escalation(&self) -> bool`.
//!   - Pass report `ResolutionStageReconcileReport` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, outer `PartialEq`/`Eq`; `pub operating_mode: ResolutionOperatingMode`, `pub operation_kind: ResolutionStageOperationKind`, `pub member_id: ResolutionStageIdentifier`, `pub expected_output_form: ResolutionStageOutputForm`, `pub observed_at_unix_millis: u64`, `pub next_cursor: Option<StageIdempotencyKey>`, `pub entries: Vec<ResolutionStageReconcileEntry>` — ordered by strictly ascending `stage_key` matching `ListLapsedRecords` pagination order), exposing `settled_output_count`, `settled_observed_failure_count`, `already_settled_count`, `deferred_count`, `unresolvable_count`, `has_unresolvable_entries`, and consuming `into_entries(self) -> Vec<ResolutionStageReconcileEntry>`.
//!     Rationale: per-record outcomes live inside `ResolutionStageReconcileReport::entries` rather than aborting a multi-record `ScanLapsedBatch` on the first failing entry, so an error or unresolvable record on a later key never drops `ReconciledObservedFailure::released_unconsumed_inputs` already moved out of durable store custody on an earlier key.
//!   - Uniquely owned, thread-safe, secret-free per-record unresolvable cause `ResolutionStageUnresolvableCause` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug` and `Display`, `std::error::Error`, outer `PartialEq`/`Eq`, zero `Arc`/`Rc`, naming every callee-error variant by the callee's distinguishing noun alone):
//!     - Callee errors carried unchanged (`Error::source` delegating to the carried error): `IdempotencyStore(Box<IdempotencyStoreError>)`, `ResolutionStage(Box<ResolutionStageError>)`, `IdempotencyPrimitive(IdempotencyPrimitiveError)`, `IdempotencyStoreDeclaration(IdempotencyStoreDeclarationError)`, `StageDeclaration(ResolutionStageDeclarationError)`, and `DeploymentIdentity(DeploymentIdentityError)`.
//!     - Local conformance violations (`Error::source` returning `None`): `UnexpectedStageOutputForm { expected_form: ResolutionStageOutputForm, actual_form: ResolutionStageOutputForm }`, `UnexpectedStoreOutput { expected_operation: IdempotencyStoreOperationKind, actual_operation: IdempotencyStoreOperationKind }`, `IncompatibleCustodiedSlot { slot_index: usize, slot_form: SingleUseCustodySlotForm }`, `CustodiedSlotCountMismatch { expected_count: usize, actual_count: usize }`, `CustodiedSlotFormMismatch { slot_index: usize, expected_form: SingleUseCustodySlotForm, actual_form: SingleUseCustodySlotForm }`, `TimestampPrecedesKeyIssue { issued_at_unix_millis: u64, reconciled_at_unix_millis: u64 }`, and `TimestampPrecedesObservation { observed_at_unix_millis: u64, reconciled_at_unix_millis: u64 }`.
//!   - Uniquely owned, thread-safe, secret-free pass-level error `ResolutionStageReconcileError` (move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug` and `Display`, `std::error::Error`, outer `PartialEq`/`Eq`, zero `Arc`/`Rc`, returned solely ahead of per-record reclamation or when `ListLapsedRecords` itself fails):
//!     - Callee errors carried unchanged (`Error::source` delegating to the carried error): `IdempotencyStore(Box<IdempotencyStoreError>)` and `Acceptance(ResolutionStageCompositionRefusal)`.
//!     - Local pre-dispatch refusals (`Error::source` returning `None`): `UnselectedMember { member_id: ResolutionStageIdentifier }`, `ZeroReconciliationTimestamp`, `OperationNotReconcilable { operating_mode: ResolutionOperatingMode, operation_kind: ResolutionStageOperationKind }`, `ScanBatchLimitOutOfBounds { actual_limit: u16, min_limit: u16, max_limit: u16 }`, `ExpectedOutcomeFormUnsupported { expected_outcome_form: Box<IdempotencyOutcomeRecordForm> }`, and `OutcomeRecordVersionBelowMinimum { requested_version: SettlementOutcomeRecordVersion, minimum_version: SettlementOutcomeRecordVersion }`.
//!     - Local custody-slot and scan-framing refusals (`Error::source` returning `None`): `CustodiedSlotCountExceedsMaximum { actual_count: usize, max_count: usize }`, `IncompatibleCustodiedSlot { slot_index: usize, operation_kind: ResolutionStageOperationKind, slot_form: SingleUseCustodySlotForm }`, `UnexpectedStoreOutput { expected_operation: IdempotencyStoreOperationKind, actual_operation: IdempotencyStoreOperationKind }`, and `UnexpectedLapsedRecordTable { expected_table: IdempotencyRecordTableKind, actual_table: IdempotencyRecordTableKind }`.
//! - Single primary production entrypoint `reconcile_resolution_stage<'a>(deps: &'a ResolutionStageReconcileDeps, params: ResolutionStageReconcileParams, payload: ResolutionStageReconcilePayload) -> ResolutionStageReconcileFuture<'a>`:
//!   - Instrumentation: runs every pass inside a direct workspace `tracing::info_span!("resolution_stage_reconcile", ...)` attached across `.await` via `tracing::Instrument::instrument` (zero non-`Send` span guard held across `.await`) carrying `run_key_scope`, `run_key_issued_at_unix_millis`, `stage_namespace`, `operating_mode`, `operation_kind`, and `member_id`; emits setting-named `tracing` events (`"reconcile.scan_batch_limit"`, `"timing_policy.lease_duration_millis"`, `"declaration.max_single_use_custody_slots"`) whenever a scan bound is exceeded or saturated, a lapsed lease is reclaimed, or a custody-slot ceiling is exceeded; and emits secret-free structured per-entry and pass-level outcome events carrying `duration_millis` (`u64::saturating_sub` against `payload.reconciled_at_unix_millis`, `0_u64` on pre-dispatch refusals) and closed identifier/form-descriptor summaries.
//!     `#[cfg(test)]` unit tests capture and assert all required `tracing` spans, outcome events, and setting-named events exclusively through `telemetry_capture::capture::arm` (`telemetry-capture` in `[dev-dependencies]` with `features = ["test-support"]`), arming with caller target filter `"resolution_stage_port::reconcile"` and a bounded `max_records` limit, with zero local `tracing::Subscriber`, zero `set_global_default` / `set_default` / `with_default` / `rebuild_interest_cache` calls, and zero local capture-harness wrapper (`XA-03@v2`).
//!   - Concurrency and cancel safety: never blocks executor threads and never holds a lock guard or borrowed cell across an `.await` point; cancelling before `ResumeStageByKey` leaves zero store mutation, cancelling between `ResumeStageByKey` and `SettleStageOutcome` leaves durable at-rest custody in flight to lapse to the next reconciliation pass without losing single-use inputs, and cancelling after `SettleStageOutcome` leaves the settled outcome durably committed for idempotent replay (`XA-03`).
//! - Behind `#[cfg(any(test, feature = "test-support"))]` (`mock.rs`, zero mock variants added to `ResolutionStageIdentifier`, zero `panic!`, `unwrap`, `expect`, or `unsafe`):
//!   - Owned-object `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for `ResolutionStageReconcileMember` (taking handed `port: SharedResolutionStagePort` ahead of `overrides`), `ResolutionStageReconcileDeps`, `ResolutionStageReconcileParams`, `ResolutionStageReconcilePayload`, `ReconciledSettledOutput`, `ReconciledObservedFailure`, `ReconciledAlreadySettledOutput`, `ReconciledAlreadySettledFailure`, `ReconciledLiveLeaseConflict`, `ReconciledDeferredRetry`, `ReconciledUnresolvableRecord`, `ResolutionStageReconcileEntry`, and `ResolutionStageReconcileReport` (reusing upstream `crate::declaration`, `crate::error`, and `idempotency_store_port` builders with zero enum builders on closed sets).
//!   - Production-typed function mock `mock_reconcile_resolution_stage` implementing `ReconcileResolutionStageFn` with identical signature, identical return type, zero extra parameters, and zero call-recording state, returning a boxed ready `Send` future yielding an empty conformant `Ok(ResolutionStageReconcileReport)`.
//!
//! Branches (`ResolutionStageReconcileOutcomeKind` canonical `Ord`, `ALL`, `name`, and `requires_operator_escalation`; `ResolutionStageReconcileOutcome`, `ResolutionStageReconcileEntry`, and `ResolutionStageReconcileReport` projections and count helpers):
//! - `BRANCH-RECONCILE-OUTCOME-KIND-ORDER-AND-PROJECTIONS`: Condition: `ResolutionStageReconcileOutcomeKind::ALL` is inspected across adjacent pairs and `BTreeSet` insertion, or any variant is queried via `name(self)` or `requires_operator_escalation(self)`, or `ResolutionStageReconcileOutcome` / `ResolutionStageReconcileEntry` / `ResolutionStageReconcileReport` projection and count helpers (`outcome_kind`, `requires_operator_escalation`, `settled_output_count`, `settled_observed_failure_count`, `already_settled_count`, `deferred_count`, `unresolvable_count`, `has_unresolvable_entries`, `into_entries`) are invoked.
//!   Decision: derived `Ord` ranks `ResolutionStageReconcileOutcomeKind::ALL` in strictly ascending declaration order; exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling (`"settled_output"` through `"unresolvable_for_escalation"`) and maps `requires_operator_escalation(self)` to `true` solely on `UnresolvableForEscalation` and `false` across all other six variants; `ResolutionStageReconcileReport` count helpers tally matching `entries` deterministically via checked `usize` arithmetic without reading secret or single-use payload bytes.
//!   Dependency: `Ord::cmp`, `ResolutionStageReconcileOutcomeKind::name`, and `ResolutionStageReconcileOutcomeKind::requires_operator_escalation`.
//!   Outcome: `ALL` and `BTreeSet` iteration match in strictly ascending order, `name` returns the variant's distinct static spelling, `requires_operator_escalation` returns `true` iff `UnresolvableForEscalation`, and report helpers return exact per-category counts or move `entries` out intact.
//!
//! Branches (secret-free `Debug`, `Display`, `std::error::Error::source`, and outer `PartialEq`/`Eq` across `ResolutionStageReconcileMember`, `ResolutionStageReconcileDeps`, `ReconciledObservedFailure`, `ResolutionStageReconcileOutcome`, `ResolutionStageReconcileEntry`, `ResolutionStageReconcileReport`, `ResolutionStageUnresolvableCause`, and `ResolutionStageReconcileError`):
//! - `BRANCH-RECONCILE-DEBUG-DISPLAY-SOURCE-AND-EQUALITY`: Condition: any owned reconcile struct, outcome arm, `ResolutionStageUnresolvableCause`, or `ResolutionStageReconcileError` is formatted via `std::fmt::Debug` or `std::fmt::Display`, inspected via `std::error::Error::source`, or compared via `PartialEq::eq`.
//!   Decision: `ResolutionStageReconcileMember::fmt` formats `declaration` alone without requiring `Debug` on `dyn IResolutionStagePort`, and `ReconciledObservedFailure`, `ResolutionStageReconcileOutcome`, `ResolutionStageReconcileEntry`, `ResolutionStageReconcileReport`, `ResolutionStageUnresolvableCause`, and `ResolutionStageReconcileError` render closed identifier spellings (`name()`), form descriptors, fencing tokens, timestamps, and count metadata alone without reading or printing raw secret or single-use payload bytes.
//!   `std::error::Error::source` delegates unchanged to wrapped `IdempotencyStoreError`, `ResolutionStageError`, `ResolutionStageCompositionRefusal`, `IdempotencyPrimitiveError`, `IdempotencyStoreDeclarationError`, `ResolutionStageDeclarationError`, or `DeploymentIdentityError` and returns `None` on local conformance variants; `PartialEq` compares all outer fields (delegating to `IdempotencyStoreError` and `ResolutionStageError` outer equality and comparing `RecoveredSingleUseInputs` via constant-time content equality under `#[cfg(any(test, feature = "test-support"))]` and slot-count/summary metadata in production builds).
//!   Dependency: identifier `name()` helpers, `IdempotencyStoreError::fmt`, `ResolutionStageError::fmt`, `RecoveredSingleUseInputs::fmt`, `RecoveredSingleUseInputs::total_slot_count`, and `std::fmt::Formatter`.
//!   Outcome: writes secret-free metadata- and form-descriptor-only diagnostics, returns exact `Error::source()` references, and evaluates deterministic outer equality.
//!
//! Branches (`reconcile_resolution_stage` — pre-dispatch validation):
//! - `BRANCH-RECONCILE-UNSELECTED-MEMBER@v2`: Condition: `deps.resolution_stage_members.get(&params.member_id)` returns `None`, or returns `Some(registered)` with `registered.declaration.member_id() != params.member_id`.
//!   Decision: refuses dispatch ahead of acceptance, store calls, or port invocation when `params.member_id` is unregistered or miskeyed, and emits the error outcome `tracing` event (`duration_millis = 0`) inside `"resolution_stage_reconcile"`.
//!   Dependency: `BTreeMap::get` and `ResolutionStageMemberDeclaration::member_id`.
//!   Outcome: returns a ready future resolving to `Err(ResolutionStageReconcileError::UnselectedMember { member_id: params.member_id })`.
//! - `BRANCH-RECONCILE-ZERO-TIMESTAMP`: Condition: member selection succeeds and `payload.reconciled_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS` (`0_u64`).
//!   Decision: refuses uninitialized zero `clock-port` timestamp ahead of acceptance, store calls, or port invocation, and emits the error outcome `tracing` event (`duration_millis = 0`).
//!   Dependency: none.
//!   Outcome: returns a ready future resolving to `Err(ResolutionStageReconcileError::ZeroReconciliationTimestamp)`.
//! - `BRANCH-RECONCILE-OPERATION-NOT-RECONCILABLE`: Condition: member selection and timestamp check succeed and either `!params.plan_parameters.operation_kind().requires_reconciliation_on_lease_lapse()` (`ResolvePackage`, `SynthesizeOutagePackument`, or `EvaluateIndependenceHealth`) or `params.plan_parameters.operating_mode() != ResolutionOperatingMode::DefaultHedged`.
//!   Decision: confines reconciliation strictly to lease-fenced write-path `EnqueueGrantRequestBatch` (`PR-10`, `LC-12`) and `PrefetchSetMatch` (`PR-11`) in `DefaultHedged` mode with zero chain or swarm reconciliation in `CacheOnly`, emitting the error outcome `tracing` event (`duration_millis = 0`).
//!   Dependency: `ResolutionStagePlanParameters::operation_kind`, `ResolutionStagePlanParameters::operating_mode`, and `ResolutionStageOperationKind::requires_reconciliation_on_lease_lapse`.
//!   Outcome: returns a ready future resolving to `Err(ResolutionStageReconcileError::OperationNotReconcilable { operating_mode, operation_kind })`.
//! - `BRANCH-RECONCILE-ACCEPTANCE-REFUSED`: Condition: member, timestamp, and reconcilable-operation checks pass and `admit_resolution_stage_composition(ResolutionStageAcceptanceParams { declaration: &registered.declaration, plan_parameters: &params.plan_parameters, input_form: params.accepted_input_form })` from [`crate::acceptance`] returns `Err(composition_refusal)`.
//!   Decision: enforces full family acceptance (`PR-10`, `PR-11`, `LC-12`, consent gates, finality, `SET_MATCH`, and principal/intent descriptor relations) before touching `idempotency-store-port` or `IResolutionStagePort`, carrying `composition_refusal` unchanged and emitting the error outcome `tracing` event (`duration_millis = 0`).
//!   Dependency: `admit_resolution_stage_composition`.
//!   Outcome: returns a ready future resolving to `Err(ResolutionStageReconcileError::Acceptance(composition_refusal))`.
//! - `BRANCH-RECONCILE-SCAN-BATCH-LIMIT-OUT-OF-BOUNDS@v2`: Condition: acceptance succeeds (`Ok(expected_output_form)`) and `params.scan_batch_limit < MIN_RECONCILE_SCAN_BATCH_LIMIT` (`1`) or `params.scan_batch_limit > MAX_SCAN_BATCH_RECORDS` (`1_024`).
//!   Decision: refuses zero or unbounded lapsed-record scan ceilings before store dispatch (`XA-03`), emitting setting-named `tracing` event `"reconcile.scan_batch_limit"` plus the error outcome event (`duration_millis = 0`).
//!   Dependency: none.
//!   Outcome: returns a ready future resolving to `Err(ResolutionStageReconcileError::ScanBatchLimitOutOfBounds { actual_limit: params.scan_batch_limit, min_limit: MIN_RECONCILE_SCAN_BATCH_LIMIT, max_limit: MAX_SCAN_BATCH_RECORDS })`.
//! - `BRANCH-RECONCILE-EXPECTED-OUTCOME-FORM-OR-VERSION-INVALID`: Condition: scan-batch limit is valid and either `params.expected_outcome_form.arm_form()` is not `IdempotencyOutcomeArmForm::OutputProducts { output_slots }` with a single `slot_index == 0` `OutputSlotCustodyMode::PublicMultiUse` declaration, or `params.outcome_record_version < params.expected_outcome_form.minimum_record_version()`.
//!   Decision: enforces the single canonical `PublicMultiUse` slot-`0` output-product outcome schema (admitting both committed stage outputs and data-only `ObservedSettlement` records on definitive refusals in `idempotency-store-port`) and additive `SettlementOutcomeRecordVersion` ordering ahead of any store call (`XA-03`), emitting the error outcome `tracing` event (`duration_millis = 0`).
//!   Dependency: `IdempotencyOutcomeRecordForm::arm_form`, `IdempotencyOutcomeRecordForm::minimum_record_version`, `OutcomeOutputSlotDeclaration::slot_index`, and `OutcomeOutputSlotDeclaration::custody_mode`.
//!   Outcome: returns a ready future resolving to `Err(ResolutionStageReconcileError::ExpectedOutcomeFormUnsupported { expected_outcome_form })` or `Err(ResolutionStageReconcileError::OutcomeRecordVersionBelowMinimum { requested_version, minimum_version })`.
//! - `BRANCH-RECONCILE-SINGLE-KEY-CUSTODY-SLOTS-INVALID@v2`: Condition: `payload.target` is `ResolutionStageReconcileTarget::SingleStageKey { custodied_input_slots, .. }` and either `custodied_input_slots.len() > MAX_SINGLE_USE_CUSTODY_SLOTS` (`16`) or any slot disagrees with `params.accepted_input_form` (any non-empty slot on `PrefetchSetMatch`, or any slot other than `SingleUseCustodySlotForm::SignedIntent(expected_intent_form)` matching `EnqueueGrantRequestBatch { signed_intent_form, .. }`).
//!   Decision: fails closed ahead of `ResumeStageByKey` when a targeted key declares oversized or operation-incompatible single-use custody slot descriptors (`PR-10`, `PR-11`, `LC-12`, `XA-03`), emitting `"declaration.max_single_use_custody_slots"` when the ceiling is exceeded plus the error outcome `tracing` event (`duration_millis = 0`).
//!   Dependency: exhaustive `match` over `ResolutionStageInputForm` and `SingleUseCustodySlotForm`.
//!   Outcome: returns a ready future resolving to `Err(ResolutionStageReconcileError::CustodiedSlotCountExceedsMaximum { actual_count, max_count: MAX_SINGLE_USE_CUSTODY_SLOTS })` or `Err(ResolutionStageReconcileError::IncompatibleCustodiedSlot { slot_index, operation_kind, slot_form })`.
//!
//! Branches (`reconcile_resolution_stage` — lapsed-batch discovery under `ResolutionStageReconcileTarget::ScanLapsedBatch`):
//! - `BRANCH-RECONCILE-LIST-LAPSED-STORE-ERROR`: Condition: all pre-dispatch checks succeed, `payload.target` is `ScanLapsedBatch { resume_after_key, filter }`, and `call_idempotency_store` for `ListLapsedRecords` on `IdempotencyRecordTableKind::StageLeasesAndOutcomes` with `batch_limit: params.scan_batch_limit` returns `Err(store_error)`.
//!   Decision: surfaces `store_error` completely unchanged (preserving disposition, opaque member source, and refusal details) without calling `IResolutionStagePort::invoke`, and emits the error outcome `tracing` event (`XA-03`).
//!   Dependency: `call_idempotency_store` from [`idempotency_store_port::call`].
//!   Outcome: resolves to `Err(ResolutionStageReconcileError::IdempotencyStore(Box::new(store_error)))`.
//! - `BRANCH-RECONCILE-LIST-LAPSED-UNEXPECTED-OUTPUT-OR-TABLE`: Condition: `call_idempotency_store` for `ListLapsedRecords` returns `Ok(other_output)` not matching `IdempotencyStoreOutput::LapsedRecordsListed(listed)`, or `listed.table_kind != IdempotencyRecordTableKind::StageLeasesAndOutcomes`, or any entry is `LapsedRecordEntry::SagaRun(_)` or carries a `stage_key` narrowing via `StageIdempotencyKey::into_narrowing` to `StageIdempotencyKeyNarrowing::SagaRun(_)`.
//!   Decision: fails closed ahead of reclaiming any stage lease when the store returns a wrong operation variant or cross-table `SagaRuns` record, emitting the error outcome `tracing` event (`XA-03`).
//!   Dependency: `call_idempotency_store`, `IdempotencyStoreOutputForm::operation_kind`, and `StageIdempotencyKey::into_narrowing`.
//!   Outcome: resolves to `Err(ResolutionStageReconcileError::UnexpectedStoreOutput { expected_operation: IdempotencyStoreOperationKind::ListLapsedRecords, actual_operation })` or `Err(ResolutionStageReconcileError::UnexpectedLapsedRecordTable { expected_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes, actual_table: IdempotencyRecordTableKind::SagaRuns })`.
//! - `BRANCH-RECONCILE-LIST-LAPSED-EMPTY@v2`: Condition: `ListLapsedRecords` returns `Ok(IdempotencyStoreOutput::LapsedRecordsListed(listed))` on `IdempotencyRecordTableKind::StageLeasesAndOutcomes` with `listed.entries.is_empty()`.
//!   Decision: makes zero `ResumeStageByKey` or `IResolutionStagePort::invoke` calls and emits the pass-outcome `tracing` event carrying `duration_millis = listed.observed_at_unix_millis.saturating_sub(payload.reconciled_at_unix_millis)` (`XA-03`).
//!   Dependency: `call_idempotency_store` and `u64::saturating_sub`.
//!   Outcome: resolves to `Ok(ResolutionStageReconcileReport)` with empty `entries`, `observed_at_unix_millis: listed.observed_at_unix_millis`, and `next_cursor: listed.next_cursor`.
//!
//! Branches (`reconcile_resolution_stage` — per-record lease reclamation, port invocation, and data-only settlement in ascending `stage_key` order):
//! - `BRANCH-RECONCILE-RECORD-SCANNED-CUSTODY-SLOT-INCOMPATIBLE@v2`: Condition: in `ScanLapsedBatch`, a `LapsedStageLeaseSummary`'s `custodied_slot_summaries` exceeds `MAX_SINGLE_USE_CUSTODY_SLOTS` or holds any `slot_form` incompatible with `params.accepted_input_form` (any slot on `PrefetchSetMatch`, or any slot other than `SingleUseCustodySlotForm::SignedIntent(expected_intent_form)` on `EnqueueGrantRequestBatch`).
//!   Decision: refuses reclaiming or invoking `IResolutionStagePort` for that mismatched record without aborting remaining batch records, emits `"declaration.max_single_use_custody_slots"` when the ceiling is exceeded plus the per-entry escalation `tracing` event, and flags the record for operator escalation (`XA-03`, `PR-10`, `PR-11`, `LC-12`).
//!   Dependency: exhaustive `match` over `ResolutionStageInputForm` and `SingleUseCustodySlotForm`.
//!   Outcome: appends `ResolutionStageReconcileEntry` with `UnresolvableForEscalation` carrying `CustodiedSlotCountMismatch` or `IncompatibleCustodiedSlot` and `reclaimed_fencing_token: None`.
//! - `BRANCH-RECONCILE-RECORD-ALREADY-SETTLED-OUTPUT`: Condition: `call_idempotency_store` for `ResumeStageByKey` returns `Ok(IdempotencyStoreOutput::StageResumedOrReplay(resp))` with `StageResumeDecision::SettledReplay(settled)`.
//!   Decision: recognizes that another holder already settled the record with `OutputProducts`, makes zero `IResolutionStagePort::invoke` or `SettleStageOutcome` calls, and emits the per-entry outcome `tracing` event (`XA-03`).
//!   Dependency: `call_idempotency_store`.
//!   Outcome: appends `ResolutionStageReconcileEntry` with `AlreadySettledOutput(Box<ReconciledAlreadySettledOutput>)` carrying `*settled`.
//! - `BRANCH-RECONCILE-RECORD-ALREADY-SETTLED-OBSERVED-FAILURE`: Condition: `call_idempotency_store` for `ResumeStageByKey` returns `Err(store_error)` whose `store_error.refusal_detail()` is `Some(IdempotencyStoreRefusalDetail::ReplayedFailure(_))`.
//!   Decision: recognizes that another holder already settled the record as a data-only `ObservedSettlementOutcomeRecord`, makes zero `IResolutionStagePort::invoke` or `SettleStageOutcome` calls, preserves `store_error` completely unchanged, and emits the per-entry outcome `tracing` event (`XA-03`).
//!   Dependency: `call_idempotency_store` and `IdempotencyStoreError::refusal_detail`.
//!   Outcome: appends `ResolutionStageReconcileEntry` with `AlreadySettledObservedFailure(Box<ReconciledAlreadySettledFailure>)` carrying `store_error` intact.
//! - `BRANCH-RECONCILE-RECORD-LIVE-LEASE-CONFLICT`: Condition: `call_idempotency_store` for `ResumeStageByKey` returns `Err(store_error)` whose `store_error.refusal_detail()` is `Some(IdempotencyStoreRefusalDetail::LiveLeaseConflict(_))`.
//!   Decision: recognizes active renewal or reclamation by a concurrent holder, makes zero `IResolutionStagePort::invoke` or `SettleStageOutcome` calls, preserves `store_error` completely unchanged, and emits the per-entry outcome `tracing` event (`XA-03`).
//!   Dependency: `call_idempotency_store` and `IdempotencyStoreError::refusal_detail`.
//!   Outcome: appends `ResolutionStageReconcileEntry` with `DeferredLiveLeaseConflict(Box<ReconciledLiveLeaseConflict>)` carrying `store_error` intact.
//! - `BRANCH-RECONCILE-RECORD-RESUME-UNRESOLVABLE-STORE-ERROR-OR-DRIFT`: Condition: `call_idempotency_store` for `ResumeStageByKey` returns `Err(store_error)` with any detail other than `ReplayedFailure` or `LiveLeaseConflict` (such as `RecordNotFound`, `KeyPayloadMismatch`, `ReceiptFormRefusal`, or `MemberSource`), OR returns `Ok(other_output)` not matching `StageResumedOrReplay`, OR returns `ReclaimedInFlight(resumed)` whose `resumed.in_flight_custody_slots` count or element-wise `slot_form()` diverges from the expected `custodied_input_slots`.
//!   Decision: makes zero `IResolutionStagePort::invoke` or `SettleStageOutcome` calls, preserves `store_error` unchanged or records the exact `UnexpectedStoreOutput`, `CustodiedSlotCountMismatch`, or `CustodiedSlotFormMismatch` cause while leaving durable custody intact, and emits the per-entry escalation `tracing` event (`XA-03`).
//!   Dependency: `call_idempotency_store`, `IdempotencyStoreError::refusal_detail`, and `SingleUseCustodySlot::slot_form`.
//!   Outcome: appends `ResolutionStageReconcileEntry` with `UnresolvableForEscalation` carrying `IdempotencyStore`, `UnexpectedStoreOutput`, `CustodiedSlotCountMismatch`, or `CustodiedSlotFormMismatch`.
//! - `BRANCH-RECONCILE-RECORD-PORT-SETTLED-OUTPUT@v2`:
//!   Condition: `ResumeStageByKey` returns `ReclaimedInFlight(resumed)` with matching custody slots; `reconcile_resolution_stage` emits `"timing_policy.lease_duration_millis"`, constructs `ResolutionStageExecutionContext` with `fencing_token: Some(resumed.active_fencing_token)` and `ResolutionStageInvocationEnvelope::ResumeByKey(ResolutionStageResumeInput { operation_kind, input_form: params.accepted_input_form, expected_fencing_token: resumed.active_fencing_token, recorded_settlement: None })`, and invokes `registered.port.invoke(port_params, stage_payload).await` returning `Ok(stage_output)` matching `params.plan_parameters.operation_kind()` and `expected_output_form`.
//!   Additionally, `payload.reconciled_at_unix_millis >= resumed.stage_key.issued_at_unix_millis()` holds, embedded product receipts (`PrincipalId::decode_receipt` on `EnqueuedGrantRequestBatchOutput`; `DeploymentId::decode_receipt` and `ParameterSetDigest::decode_receipt` on `PrefetchedSetMatchOutput`) decode cleanly into the canonical versioned data-only `SettledOutputSlot`, and `call_idempotency_store` for `SettleStageOutcome` returns `Ok(IdempotencyStoreOutput::StageOutcomeSettled(settled_resp))`.
//!   Decision: commits the lease-fenced data-only `OutputProducts` record under `resumed.active_fencing_token` (erasing durable single-use input custody on commit, upholding `DurableGrantRequestState::confers_authorization_without_entitlement_view() == false` for `LC-12`, batched sponsored grant requests for `PR-10`, and `SET_MATCH` prefetch status for `PR-11`), and emits the per-entry outcome `tracing` event (`XA-03`, `PR-10`, `PR-11`, `LC-12`).
//!   Dependency: `ResolutionStageExecutionContext::try_new`, `IResolutionStagePort::invoke`, `PrincipalId::decode_receipt`, `DeploymentId::decode_receipt`, `ParameterSetDigest::decode_receipt`, `SettledOutputSlot::try_new`, `SettlementOutcomeEnvelope::try_new`, `IdempotencyOutcomeRecord::try_new`, and `call_idempotency_store`.
//!   Outcome: appends `ResolutionStageReconcileEntry` with `SettledOutput(Box<ReconciledSettledOutput>)` carrying `previous_lapsed_token`, `settled_fencing_token`, `settled_at_unix_millis`, `retention_expires_at_unix_millis`, and `stage_output`.
//! - `BRANCH-RECONCILE-RECORD-PORT-OUTPUT-CONFORMANCE-OR-SETTLE-FAILED`: Condition: `IResolutionStagePort::invoke` returns `Ok(stage_output)` and any post-invoke conformance or settlement step fails: `stage_output.operation_kind() != params.plan_parameters.operation_kind()` or `stage_output.output_form() != expected_output_form`; `payload.reconciled_at_unix_millis < resumed.stage_key.issued_at_unix_millis()`; embedded `decode_receipt` fails; `SettledOutputSlot::try_new`, `SettlementOutcomeEnvelope::try_new`, or `IdempotencyOutcomeRecord::try_new` fails; or `call_idempotency_store` for `SettleStageOutcome` returns `Err(store_error)` (including `SupersededFencingToken` or `RecordAlreadySettled`) or `Ok(other_output)`.
//!   Decision: refuses persisting non-conformant port outputs and preserves every timestamp, `DeploymentIdentityError`, primitive, declaration, or `IdempotencyStoreError` cause unchanged for operator escalation without aborting earlier or later batch entries, emitting the per-entry escalation `tracing` event (`XA-03`).
//!   Dependency: `IResolutionStagePort::invoke`, `ResolutionStageOutput::operation_kind`, `ResolutionStageOutput::output_form`, `PrincipalId::decode_receipt`, `DeploymentId::decode_receipt`, `ParameterSetDigest::decode_receipt`, and `call_idempotency_store`.
//!   Outcome: appends `ResolutionStageReconcileEntry` with `UnresolvableForEscalation` carrying `reclaimed_fencing_token: Some(resumed.active_fencing_token)` and the exact `ResolutionStageUnresolvableCause`.
//! - `BRANCH-RECONCILE-RECORD-PORT-SETTLED-OBSERVED-FAILURE`:
//!   Condition: `IResolutionStagePort::invoke` returns `Err(stage_error)` carrying either `Some(ResolutionStageRefusalDetail::ReplayedFailure { outcome })` (`ValueRefusal` or `SettledPostEffectFailure`, using `outcome.observation().clone()` with `payload.reconciled_at_unix_millis >= outcome.observation().observed_at_unix_millis()`) OR a definitive no-effect `ResolutionStageDisposition::ValueRefusal` whose detail is neither `ReplayedFailure`, `LiveLeaseConflict`, nor `AlreadyClaimedSingleUseOutput` (constructing strictly data-only `ObservedServiceSettlement` with `ObservedSettlementFactKind::NoEffectObserved`, `observed_at_unix_millis: payload.reconciled_at_unix_millis`, and empty `canonical_fact_bytes`, carrying zero stored errors or error codes).
//!   Additionally, `payload.reconciled_at_unix_millis >= resumed.stage_key.issued_at_unix_millis()` holds and `call_idempotency_store` for `SettleStageOutcome` with `IdempotencyOutcomeRecordForm::from_observed_settlement_form` returns `Ok(IdempotencyStoreOutput::StageOutcomeSettled(settled_resp))`.
//!   Decision: commits the lease-fenced strictly data-only `ObservedSettlement` record under `resumed.active_fencing_token` so later retries receive `ReplayedFailure` without re-execution, preserves `stage_error` completely unchanged (including any opaque member source), moves `settled_resp.released_unconsumed_inputs: RecoveredSingleUseInputs` intact into the entry so custodied `SignedIntentProduct` inputs release once on `NoEffectObserved` (and empty on non-`NoEffectObserved` facts), and emits the per-entry outcome `tracing` event (`XA-03`, `PR-10`, `PR-11`, `LC-12`).
//!   Dependency: `IResolutionStagePort::invoke`, `ResolutionStageError::disposition`, `ResolutionStageError::refusal_detail`, `ObservedServiceSettlement::try_new`, `SettlementOutcomeEnvelope::try_new`, `IdempotencyOutcomeRecord::try_new`, `IdempotencyOutcomeRecordForm::from_observed_settlement_form`, and `call_idempotency_store`.
//!   Outcome: appends `ResolutionStageReconcileEntry` with `SettledObservedFailure(Box<ReconciledObservedFailure>)` carrying `stage_error` intact, `observed_fact_kind`, `settled_fencing_token`, and moved `released_unconsumed_inputs`.
//! - `BRANCH-RECONCILE-RECORD-OBSERVED-FAILURE-SETTLE-FAILED`: Condition: `IResolutionStagePort::invoke` returns a settleable `ReplayedFailure` or definitive no-effect `ValueRefusal`, and timestamp validation (`TimestampPrecedesKeyIssue` or `TimestampPrecedesObservation`), record construction, or `call_idempotency_store` for `SettleStageOutcome` returns `Err` or `Ok(other_output)`.
//!   Decision: leaves durable custody intact, preserves the exact timestamp, primitive, declaration, or `IdempotencyStoreError` cause unchanged for operator escalation without losing earlier batch entries, and emits the per-entry escalation `tracing` event (`XA-03`).
//!   Dependency: `ObservedServiceSettlement::try_new`, `SettlementOutcomeEnvelope::try_new`, `IdempotencyOutcomeRecord::try_new`, and `call_idempotency_store`.
//!   Outcome: appends `ResolutionStageReconcileEntry` with `UnresolvableForEscalation` carrying `reclaimed_fencing_token: Some(resumed.active_fencing_token)` and the exact `ResolutionStageUnresolvableCause`.
//! - `BRANCH-RECONCILE-RECORD-PORT-DEFERRED-FOR-RETRY@v2`: Condition: `IResolutionStagePort::invoke` returns `Err(stage_error)` with `ResolutionStageDisposition::PreEffectFailure` OR with `ResolutionStageDisposition::ValueRefusal` carrying `Some(ResolutionStageRefusalDetail::LiveLeaseConflict | ResolutionStageRefusalDetail::AlreadyClaimedSingleUseOutput)`.
//!   Decision: leaves durable in-flight custody unsettled so the reclaimed lease lapses for the next retry or completer pass (preserving queued `PR-10` grant requests across chain, relayer, or key-registration unavailability and constraint-deferred `PR-11` prefetch), makes zero `SettleStageOutcome` call, preserves `stage_error` completely unchanged (including any opaque member source), and emits the per-entry outcome `tracing` event (`XA-03`, `PR-10`, `PR-11`).
//!   Dependency: `IResolutionStagePort::invoke`, `ResolutionStageError::disposition`, and `ResolutionStageError::refusal_detail`.
//!   Outcome: appends `ResolutionStageReconcileEntry` with `DeferredForRetry(Box<ReconciledDeferredRetry>)` carrying `previous_lapsed_token`, `reclaimed_fencing_token`, and `stage_error` intact.
//! - `BRANCH-RECONCILE-RECORD-PORT-UNRESOLVABLE-FOR-ESCALATION@v2`: Condition: `IResolutionStagePort::invoke` returns `Err(stage_error)` with `ResolutionStageDisposition::AmbiguousInFlightFailure`, OR with `ResolutionStageDisposition::SettledPostEffectFailure` whose `refusal_detail()` is not `Some(ResolutionStageRefusalDetail::ReplayedFailure { .. })`.
//!   Decision: leaves durable in-flight custody intact without fabricating an outcome record, preserves `stage_error` completely unchanged (including any opaque member source), flags the entry for operator escalation via `operator-escalation-port` (`requires_operator_escalation() == true`), and emits the per-entry escalation `tracing` event (`XA-03`).
//!   Dependency: `IResolutionStagePort::invoke`, `ResolutionStageError::disposition`, and `ResolutionStageError::refusal_detail`.
//!   Outcome: appends `ResolutionStageReconcileEntry` with `UnresolvableForEscalation(Box<ReconciledUnresolvableRecord>)` carrying `previous_lapsed_token: Some(resumed.previous_lapsed_token)`, `reclaimed_fencing_token: Some(resumed.active_fencing_token)`, and `ResolutionStageUnresolvableCause::ResolutionStage(Box::new(stage_error))`.
//! - `BRANCH-RECONCILE-PASS-COMPLETE@v2`: Condition: all scanned lapsed entries (or the single targeted key) have finished per-record processing.
//!   Decision: emits `"reconcile.scan_batch_limit"` when `ScanLapsedBatch` saturated `params.scan_batch_limit` entries and emits the structured pass-outcome `tracing` event carrying `duration_millis = observed_at_unix_millis.saturating_sub(payload.reconciled_at_unix_millis)` and per-category counts (`XA-03`).
//!   Dependency: `u64::saturating_sub` and `ResolutionStageReconcileReport` count getters.
//!   Outcome: resolves to `Ok(ResolutionStageReconcileReport)` with `entries` ordered by strictly ascending `stage_key` and `next_cursor` preserved from `ListLapsedRecords` (or `None` on `SingleStageKey`).
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` `mock_reconcile_resolution_stage`):
//! - `BRANCH-MOCK-RECONCILE-RESOLUTION-STAGE`: Condition: `mock_reconcile_resolution_stage(deps, params, payload)` is invoked via `ReconcileResolutionStageFn`.
//!   Decision: derives the matching `ResolutionStageOutputForm` from `params.accepted_input_form` and `params.plan_parameters` with zero extra parameters and zero call-recording state, returning an empty conformant report without calling `deps`.
//!   Dependency: none.
//!   Outcome: returns a boxed ready `Send` future resolving to `Ok(ResolutionStageReconcileReport)` with empty `entries` and `observed_at_unix_millis: payload.reconciled_at_unix_millis`.

mod codec;
mod diagnostics;
mod engine;
mod error_fmt;
mod interface;
mod interface_errors;
mod interface_outcomes;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_outcomes;
mod settlement;
mod telemetry;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_batch_and_escalation;
#[cfg(test)]
mod test_harness;
#[cfg(test)]
mod test_pre_dispatch;
#[cfg(test)]
mod test_resume;
#[cfg(test)]
mod test_scan_and_resume;
#[cfg(test)]
mod test_settlement_and_outcomes;
#[cfg(test)]
mod test_telemetry;
mod validation;

use tracing::Instrument;

pub use interface::{
    MIN_RECONCILE_SCAN_BATCH_LIMIT, RESOLUTION_RECONCILE_OUTCOME_ENCODING_VERSION_V1,
    ReconcileResolutionStageFn, ReconciledAlreadySettledFailure, ReconciledAlreadySettledOutput,
    ReconciledDeferredRetry, ReconciledLiveLeaseConflict, ReconciledObservedFailure,
    ReconciledSettledOutput, ReconciledUnresolvableRecord, ResolutionStageReconcileDeps,
    ResolutionStageReconcileEntry, ResolutionStageReconcileError, ResolutionStageReconcileFuture,
    ResolutionStageReconcileMember, ResolutionStageReconcileMemberMap,
    ResolutionStageReconcileOutcome, ResolutionStageReconcileOutcomeKind,
    ResolutionStageReconcileParams, ResolutionStageReconcilePayload,
    ResolutionStageReconcileReport, ResolutionStageReconcileReturn, ResolutionStageReconcileTarget,
    ResolutionStageUnresolvableCause, SharedResolutionStagePort,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    ReconciledAlreadySettledFailureOverrides, ReconciledAlreadySettledOutputOverrides,
    ReconciledDeferredRetryOverrides, ReconciledLiveLeaseConflictOverrides,
    ReconciledObservedFailureOverrides, ReconciledSettledOutputOverrides,
    ReconciledUnresolvableRecordOverrides, ResolutionStageReconcileDepsOverrides,
    ResolutionStageReconcileEntryOverrides, ResolutionStageReconcileMemberOverrides,
    ResolutionStageReconcileParamsOverrides, ResolutionStageReconcilePayloadOverrides,
    ResolutionStageReconcileReportOverrides, build_reconciled_already_settled_failure,
    build_reconciled_already_settled_output, build_reconciled_deferred_retry,
    build_reconciled_live_lease_conflict, build_reconciled_observed_failure,
    build_reconciled_settled_output, build_reconciled_unresolvable_record,
    build_resolution_stage_reconcile_deps, build_resolution_stage_reconcile_entry,
    build_resolution_stage_reconcile_member, build_resolution_stage_reconcile_params,
    build_resolution_stage_reconcile_payload, build_resolution_stage_reconcile_report,
    mock_reconcile_resolution_stage,
};

/// Lapsed-lease grant-request batch (`PR-10`, `LC-12`) and `SET_MATCH` prefetch (`PR-11`) reconciliation entrypoint over `idempotency-store-port` and [`crate::port::IResolutionStagePort`] (`XA-03`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03, PR-10, PR-11, LC-12, BRANCH-RECONCILE-UNSELECTED-MEMBER, BRANCH-RECONCILE-OUTCOME-KIND-ORDER-AND-PROJECTIONS
/// // Contract: reconcile_resolution_stage refuses unregistered members ahead of store or port dispatch and ResolutionStageReconcileOutcomeKind orders all seven outcomes canonically with operator escalation flagged solely on UnresolvableForEscalation.
/// // Arrange: empty ResolutionStageReconcileDeps, valid EnqueueGrantRequestBatch params, and a ScanLapsedBatch payload.
/// // Act: poll reconcile_resolution_stage to completion and inspect ResolutionStageReconcileOutcomeKind::ALL.
/// // Assert: returns Err(UnselectedMember { member_id: HedgedResolution }), ALL has 7 strictly ascending variants, and only UnresolvableForEscalation requires operator escalation.
/// use std::collections::BTreeMap;
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     SettlementOutcomeRecordVersion, StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreCallParams};
/// use idempotency_store_port::declaration::{
///     DerivedTablePlanParams, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
///     IdempotencyOutcomeRecordForm, IdempotencyRecordTableKind, IdempotencyStoreIdentifier,
///     IdempotencyStoreOperationKind, IdempotencyStorePlanParams, MultiUseOutputCustodyMode,
///     OutcomeOutputSlotDeclaration, RetentionAndLeasePolicy,
///     RetentionAndLeasePolicyConstructorParams, SingleOutputOutcomeFormParams,
///     ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
/// };
/// use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
/// use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainNamespace, SignedIntentFormDescriptor,
/// };
/// use resolution_stage_port::declaration::{
///     HealthProbeComponent, ResolutionConsentState, ResolutionConsentStateConstructorParams,
///     ResolutionGrantRequestBatchPolicy, ResolutionGrantRequestBatchPolicyConstructorParams,
///     ResolutionHealthProbePolicy, ResolutionHealthProbePolicyConstructorParams,
///     ResolutionHedgeDeadlinePolicy, ResolutionHedgeDeadlinePolicyConstructorParams,
///     ResolutionOperatingMode, ResolutionPrefetchPolicy, ResolutionPrefetchPolicyConstructorParams,
///     ResolutionStageFinalityMode, ResolutionStageIdentifier, ResolutionStageInputForm,
///     ResolutionStageOperationKind, ResolutionStagePlanParameters,
///     ResolutionStagePlanParametersConstructorParams,
/// };
/// use resolution_stage_port::reconcile::{
///     ReconcileResolutionStageFn, ResolutionStageReconcileDeps, ResolutionStageReconcileError,
///     ResolutionStageReconcileOutcomeKind, ResolutionStageReconcileParams,
///     ResolutionStageReconcilePayload, ResolutionStageReconcileTarget,
///     reconcile_resolution_stage,
/// };
///
/// // Arrange
/// let fn_ptr: ReconcileResolutionStageFn = reconcile_resolution_stage;
/// let deps = ResolutionStageReconcileDeps {
///     idempotency_store_deps: IdempotencyStoreCallDeps {
///         members: BTreeMap::new(),
///     },
///     resolution_stage_members: BTreeMap::new(),
/// };
/// let plan_parameters = ResolutionStagePlanParameters::try_new(
///     ResolutionStagePlanParametersConstructorParams {
///         operating_mode: ResolutionOperatingMode::DefaultHedged,
///         operation_kind: ResolutionStageOperationKind::EnqueueGrantRequestBatch,
///         consent_state: ResolutionConsentState::try_new(
///             ResolutionConsentStateConstructorParams {
///                 operating_mode: ResolutionOperatingMode::DefaultHedged,
///                 automatic_grant_requests_consented: true,
///                 ciphertext_prefetch_consented: true,
///                 first_run_doubling_disclosed: true,
///             },
///         )?,
///         hedge_policy: ResolutionHedgeDeadlinePolicy::try_new(
///             ResolutionHedgeDeadlinePolicyConstructorParams {
///                 operating_mode: ResolutionOperatingMode::DefaultHedged,
///                 hedge_delay_millis: 150,
///                 bounded_grant_wait_millis: 5_000,
///                 source_sequence: ResolutionOperatingMode::DefaultHedged
///                     .canonical_source_sequence()
///                     .to_vec(),
///                 non_blocking_upstream_serve: true,
///             },
///         )?,
///         grant_batch_policy: Some(ResolutionGrantRequestBatchPolicy::try_new(
///             ResolutionGrantRequestBatchPolicyConstructorParams {
///                 max_batch_size: 32,
///                 caip2_namespace: Caip2ChainNamespace::Eip155,
///                 require_zero_price_on_base: true,
///                 skip_held_absent_and_dead_roots: true,
///                 priced_assets_notice_only: true,
///                 require_key_and_pop_registration_ahead: true,
///             },
///         )?),
///         prefetch_policy: Some(ResolutionPrefetchPolicy::try_new(
///             ResolutionPrefetchPolicyConstructorParams {
///                 max_concurrency: 4,
///                 respect_bandwidth_limit: true,
///                 defer_on_metered_network: true,
///                 defer_on_battery_power: true,
///                 enforce_ciphertext_store_quota: true,
///                 pin_and_seed_until_grant_lands: true,
///                 refetch_on_set_mismatch: true,
///             },
///         )?),
///         health_probe_policy: ResolutionHealthProbePolicy::try_new(
///             ResolutionHealthProbePolicyConstructorParams {
///                 operating_mode: ResolutionOperatingMode::DefaultHedged,
///                 probe_deadline_millis: 2_000,
///                 required_components: HealthProbeComponent::ALL.into_iter().collect(),
///             },
///         )?,
///         finality_mode: ResolutionStageFinalityMode::Compensable,
///         outage_packument_max_versions: 64,
///         admitted_release_set_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
///     },
/// )?;
/// let store_params = IdempotencyStoreCallParams {
///     identifier: IdempotencyStoreIdentifier::Redb,
///     plan_params: IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
///         namespace: IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///             namespace: "stage.resolution.doc".to_owned(),
///         })?,
///         timing_policy: RetentionAndLeasePolicy::try_new(
///             RetentionAndLeasePolicyConstructorParams {
///                 lease_duration_millis: 5_000,
///                 retention_duration_millis: 60_000,
///             },
///         )?,
///         primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
///         additional_tables: std::collections::BTreeSet::new(),
///         primary_operation: IdempotencyStoreOperationKind::ListLapsedRecords,
///         additional_operations: std::collections::BTreeSet::from([
///             IdempotencyStoreOperationKind::ResumeStageByKey,
///             IdempotencyStoreOperationKind::SettleStageOutcome,
///         ]),
///     }),
/// };
/// let slot_zero = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
///     slot_index: 0,
///     slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
/// });
/// let expected_outcome_form = IdempotencyOutcomeRecordForm::from_single_output_slot(
///     SingleOutputOutcomeFormParams {
///         minimum_record_version: SettlementOutcomeRecordVersion::V1,
///         output_slot: slot_zero,
///     },
/// );
/// let params = ResolutionStageReconcileParams {
///     member_id: ResolutionStageIdentifier::HedgedResolution,
///     plan_parameters,
///     accepted_input_form: ResolutionStageInputForm::EnqueueGrantRequestBatch {
///         principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///         signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
///         caip2_namespace: Caip2ChainNamespace::Eip155,
///         finality_mode: ResolutionStageFinalityMode::Compensable,
///     },
///     idempotency_store_params: store_params,
///     expected_outcome_form,
///     outcome_record_version: SettlementOutcomeRecordVersion::V1,
///     scan_batch_limit: 16,
/// };
/// let payload = ResolutionStageReconcilePayload {
///     run_key: StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///         scope_kind: IdempotencyScopeKind::SagaRun,
///         correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: 1_700_000_000_000,
///     })?,
///     reconciled_at_unix_millis: 1_700_000_010_000,
///     target: ResolutionStageReconcileTarget::ScanLapsedBatch {
///         resume_after_key: None,
///         filter: None,
///     },
/// };
///
/// // Act
/// let mut fut = fn_ptr(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let outcome = match fut.as_mut().poll(&mut cx) {
///     Poll::Ready(res) => res,
///     Poll::Pending => return Err("ready refusal future unexpectedly pending".into()),
/// };
///
/// // Assert
/// assert_eq!(
///     outcome,
///     Err(ResolutionStageReconcileError::UnselectedMember {
///         member_id: ResolutionStageIdentifier::HedgedResolution,
///     })
/// );
/// assert_eq!(ResolutionStageReconcileOutcomeKind::ALL.len(), 7);
/// assert!(ResolutionStageReconcileOutcomeKind::UnresolvableForEscalation.requires_operator_escalation());
/// assert!(!ResolutionStageReconcileOutcomeKind::SettledOutput.requires_operator_escalation());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn reconcile_resolution_stage<'a>(
    deps: &'a ResolutionStageReconcileDeps,
    params: ResolutionStageReconcileParams,
    payload: ResolutionStageReconcilePayload,
) -> ResolutionStageReconcileFuture<'a> {
    let span = telemetry::build_reconcile_span(&params, &payload);
    Box::pin(engine::execute_reconcile(deps, params, payload).instrument(span))
}
