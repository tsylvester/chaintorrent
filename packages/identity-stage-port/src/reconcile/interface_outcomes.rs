//! Per-record escalation causes, escalation candidates, reconciliation outcomes, batch reports, and batch-level reconciliation errors for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, ObservedSettlementOutcome, StageIdempotencyKey,
};
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    SingleUseCustodySlotForm,
};
use idempotency_store_port::error::{
    DeduplicationDescriptorSummary, IdempotencyStoreError, RecoveredSingleUseSlotSummary,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::acceptance::IdentityStageCompositionRefusal;
use crate::declaration::{
    IdentityStageCrashRepetitionBehavior, IdentityStageFinalityMode, IdentityStageIdentifier,
    IdentityStageOperationKind, IdentityStageOutput,
};
use crate::error::{
    IdentityStageError, IdentityStageFailedCapability, IdentityStageRecoveryAction,
};

use super::interface_identifiers::{
    IdentityStageEscalationReason, IdentityStageReconcileFilterRefusal,
    IdentityStageReconcileOutputMismatch,
};

/// Move-only secret-free escalation cause explaining why a lapsed-lease record could not be resolved cleanly (`XA-03`).
#[derive(Debug, PartialEq, Eq)]
pub enum IdentityStageEscalationCause {
    /// Store returned a `SagaRun` record inside a stage-lease scan.
    UnexpectedSagaRunEntry {
        /// Top-level `SagaRun` key returned unexpectedly by the store.
        run_key: StageIdempotencyKey,
    },
    /// Stage-lease summary carried a `SagaRun`-scoped idempotency key.
    InvalidStageKeyScope {
        /// Disallowed [`IdempotencyScopeKind`] observed on the stage-lease summary.
        scope_kind: IdempotencyScopeKind,
    },
    /// Stage-lease summary carried a forbidden `MemoryOnly` custodied slot (`IW-04`).
    MemoryOnlyCustodySlot {
        /// Zero-based custody slot index carrying the forbidden `MemoryOnly` class.
        slot_index: u16,
        /// Closed [`SingleUseCustodySlotForm`] of the offending slot.
        slot_form: SingleUseCustodySlotForm,
    },
    /// Stage-lease deduplication metadata disagreed with stage operation, chain, or principal invariants (`LC-13`, `X33`).
    DeduplicationSummaryMismatch {
        /// Expected [`PrincipalIdFormDescriptor`] derived from `identity_stage_plan_params`.
        expected_principal_form: PrincipalIdFormDescriptor,
        /// Form-descriptor-only [`DeduplicationDescriptorSummary`] observed on the lapsed record.
        actual_summary: DeduplicationDescriptorSummary,
    },
    /// Resumed stage emitted an output violating expected operation or principal form parity.
    OutputMismatch(IdentityStageReconcileOutputMismatch),
    /// Resumed stage returned an unresolvable [`IdentityStageError`] preserving opaque member-source downcasting.
    PortError(Box<IdentityStageError>),
}

/// Move-only secret-free operator-escalation candidate recorded for one unresolvable lapsed-lease entry (`XA-03`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v4, IW-04@v3, IW-05@v3, BRANCH-RECONCILE-ESCALATION-PROJECTIONS@v2
/// // Contract: IdentityStageEscalationCandidate delegates downcast_member_source_ref to its IdentityStageEscalationCause::PortError while keeping Display secret-free.
/// // Arrange: an IdentityStageEscalationCandidate wrapping an IdentityStageError with a local opaque member error carrying a private sentinel.
/// // Act: read port_error(), downcast the member source via downcast_member_source_ref, and format cause via Display.
/// // Assert: port_error() returns Some, downcast recovers the exact local member error, and Display omits the private sentinel.
/// use std::error::Error;
/// use std::fmt::{self, Display, Formatter};
///
/// use boundary_wrappers::idempotency_primitives::{
///     FencingToken, IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
///     build_stage_idempotency_key,
/// };
/// use identity_stage_port::declaration::{
///     IdentityStageFinalityMode, IdentityStageOperationKind,
/// };
/// use identity_stage_port::error::{
///     IdentityStageError, IdentityStageFailedCapability, IdentityStagePostEffectMemberErrorParams,
///     IdentityStagePostEffectMemberOutcome, IdentityStageRecoveryAction,
/// };
/// use identity_stage_port::reconcile::{
///     IdentityStageEscalationCandidate, IdentityStageEscalationCause,
///     IdentityStageEscalationReason,
/// };
///
/// #[derive(Debug, PartialEq, Eq)]
/// struct DocMemberError(&'static str);
///
/// impl Display for DocMemberError {
///     fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
///         f.write_str(self.0)
///     }
/// }
///
/// impl Error for DocMemberError {}
///
/// // Arrange
/// let stage_err = IdentityStageError::from_post_effect_member_source(
///     IdentityStagePostEffectMemberErrorParams {
///         outcome: IdentityStagePostEffectMemberOutcome::AmbiguousInFlight,
///         failed_capability: IdentityStageFailedCapability::IdentityBinding,
///         member_source: Box::new(DocMemberError("DOC_OPAQUE_SENTINEL_7C")),
///     },
/// );
/// let stage_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
///     scope_kind: Some(IdempotencyScopeKind::StageExecution),
///     ..Default::default()
/// });
/// let candidate = IdentityStageEscalationCandidate {
///     stage_key,
///     lapsed_fencing_token: FencingToken::initial(),
///     lease_expires_at_unix_millis: 1_700_000_005_000,
///     operation_kind: IdentityStageOperationKind::BindIdentity,
///     finality_mode: IdentityStageFinalityMode::Resumable,
///     escalation_reason: IdentityStageEscalationReason::AmbiguousInFlightMemberFailure,
///     failed_capability: IdentityStageFailedCapability::IdentityBinding,
///     recovery_action: IdentityStageRecoveryAction::ReconcileInFlightStage,
///     deduplication_summary: None,
///     custodied_slot_summaries: Vec::new(),
///     cause: IdentityStageEscalationCause::PortError(Box::new(stage_err)),
/// };
///
/// // Act
/// let rendered = candidate.cause.to_string();
/// let recovered = candidate.downcast_member_source_ref::<DocMemberError>();
///
/// // Assert
/// assert!(candidate.cause.port_error().is_some());
/// assert_eq!(recovered, Some(&DocMemberError("DOC_OPAQUE_SENTINEL_7C")));
/// assert!(!rendered.contains("DOC_OPAQUE_SENTINEL_7C"));
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct IdentityStageEscalationCandidate {
    /// Lapsed record [`StageIdempotencyKey`].
    pub stage_key: StageIdempotencyKey,
    /// Lapsed monotonic [`FencingToken`] reported by the store scan.
    pub lapsed_fencing_token: FencingToken,
    /// Expired lease deadline in Unix milliseconds.
    pub lease_expires_at_unix_millis: u64,
    /// Reconciled [`IdentityStageOperationKind`].
    pub operation_kind: IdentityStageOperationKind,
    /// Static irreversible [`IdentityStageFinalityMode`] declared by the member.
    pub finality_mode: IdentityStageFinalityMode,
    /// Closed [`IdentityStageEscalationReason`] classifying why operator escalation is required.
    pub escalation_reason: IdentityStageEscalationReason,
    /// Closed [`IdentityStageFailedCapability`] naming the failed responsibility.
    pub failed_capability: IdentityStageFailedCapability,
    /// Closed safe [`IdentityStageRecoveryAction`] accompanying the escalation.
    pub recovery_action: IdentityStageRecoveryAction,
    /// Optional form-descriptor-only [`DeduplicationDescriptorSummary`] observed on the lapsed record.
    pub deduplication_summary: Option<DeduplicationDescriptorSummary>,
    /// Form-descriptor-only custodied single-use slot summaries observed on the lapsed record.
    pub custodied_slot_summaries: Vec<RecoveredSingleUseSlotSummary>,
    /// Detailed move-only [`IdentityStageEscalationCause`] retaining any opaque [`IdentityStageError`].
    pub cause: IdentityStageEscalationCause,
}

/// Move-only per-entry reconciliation outcome classified deterministically for each scanned lapsed record (`XA-03`).
#[derive(Debug, PartialEq, Eq)]
pub enum IdentityStageReconcileEntryOutcome {
    /// Resumed stage settled or replayed a form-conformant [`IdentityStageOutput`].
    SettledOutput(Box<IdentityStageOutput>),
    /// Resumed stage replayed a strictly data-only [`ObservedSettlementOutcome`] without escalation.
    SettledObservedFailure {
        /// Narrowed lease-fenced data-only settled-failure observation.
        outcome: ObservedSettlementOutcome,
        /// Closed safe [`IdentityStageRecoveryAction`] carried on the replayed refusal.
        recovery_action: IdentityStageRecoveryAction,
    },
    /// Resumed stage confirmed its single-use output was previously claimed without escalation.
    SettledAlreadyClaimed {
        /// Closed safe [`IdentityStageRecoveryAction`] carried on the already-claimed refusal.
        recovery_action: IdentityStageRecoveryAction,
    },
    /// Active holder currently owns a live lease under a newer monotonic fencing token.
    DeferredLiveLeaseConflict,
    /// Resumed stage failed before any irreversible effect entered in-flight store custody and is deferred for retry without escalation.
    DeferredPreEffectRetry {
        /// Closed [`IdentityStageFailedCapability`] naming the failed responsibility.
        failed_capability: IdentityStageFailedCapability,
        /// Closed safe [`IdentityStageRecoveryAction`] accompanying the pre-effect deferral.
        recovery_action: IdentityStageRecoveryAction,
        /// Preserved [`IdentityStageError`] retaining opaque member-source downcasting.
        error: Box<IdentityStageError>,
    },
    /// Record could not be resolved cleanly and is surfaced for operator escalation.
    EscalationRequired(Box<IdentityStageEscalationCandidate>),
}

/// Move-only reconciliation entry pairing a scanned lapsed key and lease metadata with its classified outcome.
#[derive(Debug, PartialEq, Eq)]
pub struct IdentityStageReconcileEntryRecord {
    /// Scanned lapsed record [`StageIdempotencyKey`].
    pub stage_key: StageIdempotencyKey,
    /// Lapsed monotonic [`FencingToken`] observed during the scan.
    pub lapsed_fencing_token: FencingToken,
    /// Expired lease deadline in Unix milliseconds.
    pub lease_expires_at_unix_millis: u64,
    /// Classified [`IdentityStageReconcileEntryOutcome`] for `stage_key`.
    pub outcome: IdentityStageReconcileEntryOutcome,
}

/// Move-only bounded reconciliation pass report preserving strictly ascending `stage_key` entry order and exact per-kind counts (`XA-03`).
#[derive(Debug, PartialEq, Eq)]
pub struct IdentityStageReconcileReport {
    /// Selected durable [`IdempotencyStoreIdentifier`].
    pub store_identifier: IdempotencyStoreIdentifier,
    /// Selected [`IdentityStageIdentifier`] whose lapsed leases were reconciled.
    pub identity_stage_identifier: IdentityStageIdentifier,
    /// Reconciled [`IdentityStageOperationKind`].
    pub operation_kind: IdentityStageOperationKind,
    /// Static irreversible [`IdentityStageFinalityMode`] declared by the reconciled member.
    pub finality_mode: IdentityStageFinalityMode,
    /// Static [`IdentityStageCrashRepetitionBehavior`] declared by the reconciled member.
    pub crash_repetition: IdentityStageCrashRepetitionBehavior,
    /// Store clock Unix timestamp in milliseconds at which lease lapse was observed.
    pub observed_at_unix_millis: u64,
    /// Total count of scanned entries (`== entries.len()`).
    pub scanned_count: usize,
    /// Count of entries classified as `SettledOutput`.
    pub settled_output_count: usize,
    /// Count of entries classified as `SettledObservedFailure`.
    pub settled_observed_failure_count: usize,
    /// Count of entries classified as `SettledAlreadyClaimed`.
    pub settled_already_claimed_count: usize,
    /// Count of entries classified as `DeferredLiveLeaseConflict`.
    pub deferred_live_lease_count: usize,
    /// Count of entries classified as `DeferredPreEffectRetry`.
    pub deferred_pre_effect_retry_count: usize,
    /// Count of entries classified as `EscalationRequired`.
    pub escalated_count: usize,
    /// Pagination cursor preserved verbatim from `LapsedRecordsListedResponse::next_cursor`.
    pub next_cursor: Option<StageIdempotencyKey>,
    /// Per-entry reconciliation results in strictly ascending `stage_key` order.
    pub entries: Vec<IdentityStageReconcileEntryRecord>,
}

/// Move-only secret-free batch-level reconciliation error refusing invalid pre-scan inputs, store scan failures, or store protocol violations (`XA-03`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v4, IW-04@v3, BRANCH-RECONCILE-ERROR-KIND-DISPLAY-AND-SOURCE
/// // Contract: IdentityStageReconcileError projects kind(), delegates Error::source and downcast_store_member_source_ref on StoreListFailed, and keeps Display secret-free.
/// // Arrange: a StoreListFailed error wrapping an IdempotencyStoreError with a local opaque store member error carrying a private sentinel.
/// // Act: inspect kind(), Error::source(), downcast_store_member_source_ref, and Display.
/// // Assert: kind() equals StoreListFailed, source() is Some, downcast recovers the exact store member error, and Display includes "store_list_failed" while omitting the private sentinel.
/// use std::error::Error;
/// use std::fmt::{self, Display, Formatter};
///
/// use idempotency_store_port::declaration::{
///     IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
/// };
/// use idempotency_store_port::error::{
///     IdempotencyStoreError, IdempotencyStorePreCustodyDisposition, PreCustodyMemberErrorParams,
/// };
/// use identity_stage_port::reconcile::{
///     IdentityStageReconcileError, IdentityStageReconcileErrorKind,
/// };
///
/// #[derive(Debug, PartialEq, Eq)]
/// struct DocStoreMemberError(&'static str);
///
/// impl Display for DocStoreMemberError {
///     fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
///         f.write_str(self.0)
///     }
/// }
///
/// impl Error for DocStoreMemberError {}
///
/// // Arrange
/// let store_err = IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
///     disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
///     operation_kind: IdempotencyStoreOperationKind::ListLapsedRecords,
///     member_identifier: Some(IdempotencyStoreIdentifier::Redb),
///     source: Box::new(DocStoreMemberError("DOC_STORE_SENTINEL_3F")),
///     unconsumed_single_use_slots: Vec::new(),
/// });
/// let err = IdentityStageReconcileError::StoreListFailed(Box::new(store_err));
///
/// // Act
/// let rendered = err.to_string();
/// let recovered = err.downcast_store_member_source_ref::<DocStoreMemberError>();
///
/// // Assert
/// assert_eq!(err.kind(), IdentityStageReconcileErrorKind::StoreListFailed);
/// assert!(err.source().is_some());
/// assert_eq!(recovered, Some(&DocStoreMemberError("DOC_STORE_SENTINEL_3F")));
/// assert!(rendered.contains("store_list_failed"));
/// assert!(!rendered.contains("DOC_STORE_SENTINEL_3F"));
/// ```
#[derive(PartialEq, Eq)]
pub enum IdentityStageReconcileError {
    /// Selected [`IdentityStageIdentifier`] is absent from `deps.identity_stage_members`.
    UnselectedIdentityStageMember {
        /// Unregistered closed [`IdentityStageIdentifier`].
        identifier: IdentityStageIdentifier,
    },
    /// Registered member's static declaration identifier disagrees with its map key.
    MemberDeclarationIdentifierMismatch {
        /// Selected map-key [`IdentityStageIdentifier`].
        expected_identifier: IdentityStageIdentifier,
        /// Conflicting [`IdentityStageIdentifier`] carried by `member.declaration.identifier()`.
        declaration_identifier: IdentityStageIdentifier,
    },
    /// Pre-reconciliation [`crate::acceptance::admit_identity_stage_composition`] refused the declaration and plan.
    StageCompositionRefused(Box<IdentityStageCompositionRefusal>),
    /// Selected operation declared a non-irreversible side effect.
    OperationNotIrreversible {
        /// Non-irreversible [`IdentityStageOperationKind`].
        operation: IdentityStageOperationKind,
    },
    /// Requested `max_lapsed_records_per_pass` lies outside `MIN_RECONCILE_BATCH_RECORDS..=MAX_RECONCILE_BATCH_RECORDS`.
    InvalidScanBatchLimit {
        /// Out-of-bounds requested batch size.
        requested_records: u16,
        /// Minimum inclusive allowed batch size.
        min_records: u16,
        /// Maximum inclusive allowed batch size.
        max_records: u16,
    },
    /// Caller-supplied `LapsedRecordFilter` violated stage reconciliation policy.
    InvalidRecordFilter(IdentityStageReconcileFilterRefusal),
    /// Caller-supplied `resume_after_key` carried a scope disallowed on `StageLeasesAndOutcomes`.
    ResumeCursorScopeInvalid {
        /// Disallowed [`IdempotencyScopeKind`] on `resume_after_key`.
        scope_kind: IdempotencyScopeKind,
    },
    /// Caller-supplied `execution_context.call_started_at_unix_millis` was zero.
    ExecutionTimestampZero,
    /// Underlying `call_idempotency_store` (`ListLapsedRecords`) call returned an error.
    StoreListFailed(Box<IdempotencyStoreError>),
    /// Store returned an output variant other than `LapsedRecordsListed`.
    UnexpectedStoreOutputVariant {
        /// Actual [`IdempotencyStoreOperationKind`] corresponding to the unexpected store output variant.
        actual_operation: IdempotencyStoreOperationKind,
    },
    /// Store returned a `LapsedRecordsListed` batch from a table other than `StageLeasesAndOutcomes`.
    StoreOutputTableMismatch {
        /// Unexpected [`IdempotencyRecordTableKind`] returned by the store.
        actual_table: IdempotencyRecordTableKind,
    },
    /// Store returned more entries than `params.max_lapsed_records_per_pass`.
    StoreBatchLimitExceeded {
        /// Actual entry count returned by the store.
        actual_count: usize,
        /// Requested maximum batch ceiling.
        max_records: u16,
    },
    /// Store returned lapsed entries that failed strict ascending [`StageIdempotencyKey`] order.
    NonAscendingLapsedRecordOrder {
        /// Preceding cursor or entry key that was not strictly less than `offending_key` (boxed to keep error size compact).
        previous_key: Box<StageIdempotencyKey>,
        /// Offending entry key violating strict ascending order (boxed to keep error size compact).
        offending_key: Box<StageIdempotencyKey>,
    },
}
