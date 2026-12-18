//! Public bounds constants, closed domain/member/table/operation/saga-state identifiers, holder-scoped namespace, and lease/retention timing bound types for [`super`].

/// Minimum allowed byte length of a canonical holder-scoped [`IdempotencyNamespace`] (`1`).
pub const MIN_NAMESPACE_BYTE_LENGTH: usize = 1;

/// Maximum allowed byte length of a canonical holder-scoped [`IdempotencyNamespace`] (`128`).
pub const MAX_NAMESPACE_BYTE_LENGTH: usize = 128;

/// Minimum allowed in-flight stage or saga lease duration in Unix milliseconds (`100`).
pub const MIN_LEASE_DURATION_MILLIS: u64 = 100;

/// Maximum allowed in-flight stage or saga lease duration in Unix milliseconds (`3_600_000`, 1 hour).
pub const MAX_LEASE_DURATION_MILLIS: u64 = 3_600_000;

/// Minimum allowed settled-outcome retention window in Unix milliseconds (`1_000`, 1 second).
pub const MIN_RETENTION_DURATION_MILLIS: u64 = 1_000;

/// Maximum allowed settled-outcome retention window in Unix milliseconds (`31_536_000_000`, 365 days).
pub const MAX_RETENTION_DURATION_MILLIS: u64 = 31_536_000_000;

/// Maximum number of [`super::InputFingerprintSlot`] entries per [`super::InputFingerprintRecord`] (`16`).
pub const MAX_INPUT_FINGERPRINT_SLOTS: usize = 16;

/// Maximum number of single-use input or claim-once output custody slots per stage record (`16`).
pub const MAX_SINGLE_USE_CUSTODY_SLOTS: usize = 16;

/// Minimum byte length of an authenticated at-rest custody ciphertext (`17`, 1 payload byte + 16-byte AEAD tag).
pub const MIN_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES: usize = 17;

/// Maximum byte length of an authenticated at-rest custody ciphertext (`16_777_216`, 16 MiB).
pub const MAX_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES: usize = 16_777_216;

/// Minimum byte length of a host-scoped resource deduplication label (`1`).
pub const MIN_LOCAL_DEDUPLICATION_LABEL_BYTES: usize = 1;

/// Maximum byte length of a host-scoped resource deduplication label (`512`).
pub const MAX_LOCAL_DEDUPLICATION_LABEL_BYTES: usize = 512;

/// Maximum number of ordered [`super::SagaStageProgressEntry`] checkpoints per [`super::SagaRunProgressRecord`] (`64`).
pub const MAX_SAGA_STAGE_PROGRESS_ENTRIES: usize = 64;

/// Maximum per-call record batch count for `ListLapsedRecords` and `PurgeExpiredRecords` (`1_024`).
pub const MAX_SCAN_BATCH_RECORDS: u16 = 1_024_u16;

/// Closed identifier naming every closed identifier and descriptor domain in [`super`] for typed boundary refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdempotencyStoreDomain {
    /// Domain identifier set itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Selectable idempotency-store adapter member identifier set (`"member_identifier"`, wire code `2_u8`).
    MemberIdentifier,
    /// Durable store table-kind identifier set (`"record_table"`, wire code `3_u8`).
    RecordTable,
    /// Store operation-kind identifier set (`"store_operation"`, wire code `4_u8`).
    StoreOperation,
    /// Input-fingerprint slot-source descriptor domain (`"fingerprint_slot_source"`, wire code `5_u8`).
    FingerprintSlotSource,
    /// Single-use custody slot-kind descriptor domain (`"custody_slot_kind"`, wire code `6_u8`).
    CustodySlotKind,
    /// External-service deduplication-kind descriptor domain (`"deduplication_kind"`, wire code `7_u8`).
    DeduplicationKind,
    /// Per-stage saga progress state identifier set (`"saga_stage_state"`, wire code `8_u8`).
    SagaStageState,
    /// Run-level saga lifecycle state identifier set (`"saga_lifecycle"`, wire code `9_u8`).
    SagaLifecycle,
    /// Run-level saga operator escalation state identifier set (`"saga_escalation"`, wire code `10_u8`).
    SagaEscalation,
}

/// Closed family member identifier selecting a durable idempotency-store adapter implementation.
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// // Contract: IdempotencyStoreIdentifier maps Redb to ("redb", 1_u8) and admits both canonical spelling and nonzero wire code.
/// // Arrange: IdempotencyStoreIdentifier::Redb.
/// // Act: project name() and wire_code() and admit back via try_from_name and try_from_wire_code.
/// // Assert: name equals "redb", wire_code equals 1_u8, and both boundary admissions return Ok(Redb).
/// use idempotency_store_port::declaration::{
///     IdempotencyStoreDeclarationError, IdempotencyStoreIdentifier,
/// };
///
/// // Arrange
/// let member = IdempotencyStoreIdentifier::Redb;
///
/// // Act
/// let spelling = member.name();
/// let code = member.wire_code();
/// let from_text = IdempotencyStoreIdentifier::try_from_name(spelling)?;
/// let from_code = IdempotencyStoreIdentifier::try_from_wire_code(code)?;
///
/// // Assert
/// assert_eq!(spelling, "redb");
/// assert_eq!(code, 1_u8);
/// assert_eq!(from_text, IdempotencyStoreIdentifier::Redb);
/// assert_eq!(from_code, IdempotencyStoreIdentifier::Redb);
/// # Ok::<(), IdempotencyStoreDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdempotencyStoreIdentifier {
    /// Embedded ACID B-tree `redb` durable idempotency-store adapter (`"redb"`, wire code `1_u8`).
    Redb,
}

/// Closed durable table-kind identifier isolating stage lease/outcome records from run-level saga progress records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdempotencyRecordTableKind {
    /// Durable table holding stage, inner-call, compensation, and finalizer leases, single-use custody, and settled outcome records (`"stage_leases_and_outcomes"`, wire code `1_u8`).
    StageLeasesAndOutcomes,
    /// Durable table holding run-level `SagaRun` progress checkpoints (`"saga_runs"`, wire code `2_u8`).
    SagaRuns,
}

/// Closed store operation-kind identifier classifying every [`super`]-governed port call.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdempotencyStoreOperationKind {
    /// Acquire a stage lease (taking in-flight single-use custody) or replay an already-settled outcome (`"acquire_stage_lease"`, wire code `1_u8`).
    AcquireStageLease,
    /// Reclaim a lapsed in-flight stage lease by key alone without re-supplying moved single-use inputs (`"resume_stage_by_key"`, wire code `2_u8`).
    ResumeStageByKey,
    /// Extend an active stage lease under its current authoritative fencing token (`"renew_stage_lease"`, wire code `3_u8`).
    RenewStageLease,
    /// Persist a fenced data-only stage settlement outcome record (`"settle_stage_outcome"`, wire code `4_u8`).
    SettleStageOutcome,
    /// Claim recorded single-use settled output slots by move at most once (`"claim_single_use_outputs"`, wire code `5_u8`).
    ClaimSingleUseOutputs,
    /// Record or reclaim a fenced run-level `saga_runs` progress checkpoint (`"checkpoint_saga_run"`, wire code `6_u8`).
    CheckpointSagaRun,
    /// List bounded batches of lapsed unsettled records within the holder's namespace (`"list_lapsed_records"`, wire code `7_u8`).
    ListLapsedRecords,
    /// Purge bounded batches of retention-expired settled records within the holder's namespace (`"purge_expired_records"`, wire code `8_u8`).
    PurgeExpiredRecords,
}

/// Closed per-stage progress state inside a run-level [`super::SagaRunProgressRecord`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SagaStageProgressState {
    /// Stage committed provisionally during forward saga execution (`"provisionally_committed"`, wire code `1_u8`).
    ProvisionallyCommitted,
    /// Reverse-topological compensation call is currently in flight (`"compensation_in_flight"`, wire code `2_u8`).
    CompensationInFlight,
    /// Reverse-topological compensation settled cleanly (`"compensated"`, wire code `3_u8`).
    Compensated,
    /// Post-refusal-window finalizer call is currently in flight (`"finalizer_in_flight"`, wire code `4_u8`).
    FinalizerInFlight,
    /// Post-refusal-window finalizer settled cleanly (`"finalized"`, wire code `5_u8`).
    Finalized,
    /// Compensation failed unresolvably and requires operator escalation (`"compensation_unresolvable"`, wire code `6_u8`).
    CompensationUnresolvable,
}

/// Closed run-level lifecycle state of a [`super::SagaRunProgressRecord`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SagaRunLifecycleState {
    /// Forward topological execution of saga stages is in progress (`"executing_forward"`, wire code `1_u8`).
    ExecutingForward,
    /// Reverse-topological compensation of provisionally committed stages is in progress (`"compensating_reverse"`, wire code `2_u8`).
    CompensatingReverse,
    /// Post-refusal-window finalization of provisionally committed stages is in progress (`"finalizing"`, wire code `3_u8`).
    Finalizing,
    /// Every forward stage and finalizer completed (`"completed"`, wire code `4_u8`).
    Completed,
    /// Saga aborted cleanly after compensating every provisional stage (`"compensated_aborted"`, wire code `5_u8`).
    CompensatedAborted,
    /// Saga halted with an unresolvable compensation failure awaiting operator intervention (`"escalated_unresolvable"`, wire code `6_u8`).
    EscalatedUnresolvable,
}

/// Closed operator escalation state recorded on a [`super::SagaRunProgressRecord`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SagaEscalationState {
    /// No unresolvable failure has occurred (`"clear"`, wire code `1_u8`).
    Clear,
    /// Unresolvable compensation failure recorded and awaiting operator alert dispatch (`"pending_operator_alert"`, wire code `2_u8`).
    PendingOperatorAlert,
    /// Operator alert dispatched while record remains retained for manual resolution (`"alert_dispatched"`, wire code `3_u8`).
    AlertDispatched,
}

/// Constructor parameters for [`IdempotencyNamespace::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdempotencyNamespaceConstructorParams {
    /// Candidate lowercase ASCII holder-scoped namespace string (`MIN_NAMESPACE_BYTE_LENGTH..=MAX_NAMESPACE_BYTE_LENGTH`).
    pub namespace: String,
}

/// Validated canonical holder-scoped idempotency store namespace isolating least-authority store handles.
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, BRANCH-NAMESPACE-VALID, BRANCH-NAMESPACE-INVALID-SYNTAX
/// // Contract: IdempotencyNamespace::try_new admits canonical lowercase ASCII namespaces and refuses traversal or uppercase syntax.
/// // Arrange: one valid hierarchical namespace string and one invalid traversal string containing "..".
/// // Act: construct both via IdempotencyNamespace::try_new and inspect as_str() and Display.
/// // Assert: valid string admits verbatim while traversal string fails with InvalidNamespaceSyntax.
/// use idempotency_store_port::declaration::{
///     IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
///     IdempotencyStoreDeclarationError,
/// };
///
/// // Arrange
/// let valid_params = IdempotencyNamespaceConstructorParams {
///     namespace: "surface.holder_01.stage-commit".to_owned(),
/// };
/// let invalid_params = IdempotencyNamespaceConstructorParams {
///     namespace: "surface..stage".to_owned(),
/// };
///
/// // Act
/// let admitted = IdempotencyNamespace::try_new(valid_params)?;
/// let refused = IdempotencyNamespace::try_new(invalid_params);
///
/// // Assert
/// assert_eq!(admitted.as_str(), "surface.holder_01.stage-commit");
/// assert_eq!(admitted.to_string(), "surface.holder_01.stage-commit");
/// assert_eq!(refused, Err(IdempotencyStoreDeclarationError::InvalidNamespaceSyntax));
/// # Ok::<(), IdempotencyStoreDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdempotencyNamespace {
    pub(super) namespace: String,
}

/// Constructor parameters for [`LeaseDurationBounds::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LeaseDurationBoundsConstructorParams {
    /// Inclusive minimum lease duration in Unix milliseconds (`>= MIN_LEASE_DURATION_MILLIS`).
    pub min_millis: u64,
    /// Inclusive maximum lease duration in Unix milliseconds (`<= MAX_LEASE_DURATION_MILLIS`).
    pub max_millis: u64,
}

/// Validated inclusive `[min_millis, max_millis]` lease-duration window declared by a store member.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LeaseDurationBounds {
    pub(super) min_millis: u64,
    pub(super) max_millis: u64,
}

/// Constructor parameters for [`RetentionBounds::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RetentionBoundsConstructorParams {
    /// Inclusive minimum retention duration in Unix milliseconds (`>= MIN_RETENTION_DURATION_MILLIS`).
    pub min_millis: u64,
    /// Inclusive maximum retention duration in Unix milliseconds (`<= MAX_RETENTION_DURATION_MILLIS`).
    pub max_millis: u64,
}

/// Validated inclusive `[min_millis, max_millis]` settled-outcome retention window declared by a store member.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RetentionBounds {
    pub(super) min_millis: u64,
    pub(super) max_millis: u64,
}

/// Constructor parameters for [`RetentionAndLeasePolicy::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RetentionAndLeasePolicyConstructorParams {
    /// In-flight lease duration in Unix milliseconds (`MIN_LEASE_DURATION_MILLIS..=MAX_LEASE_DURATION_MILLIS`).
    pub lease_duration_millis: u64,
    /// Settled-outcome retention duration in Unix milliseconds (`>= lease_duration_millis`).
    pub retention_duration_millis: u64,
}

/// Validated holder timing policy pairing a lease duration with an enclosing (`>=`) retention window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RetentionAndLeasePolicy {
    pub(super) lease_duration_millis: u64,
    pub(super) retention_duration_millis: u64,
}
