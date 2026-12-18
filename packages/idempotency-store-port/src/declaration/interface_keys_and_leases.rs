//! Table-partitioned namespaced record keys and lease-grant, lease-lapse, and fencing-comparison protocol witness types for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, FencingTokenComparison,
    SettlementOutcomeRecordVersion, StageIdempotencyKey,
};

use super::interface_identifiers::{IdempotencyNamespace, IdempotencyRecordTableKind};
use super::interface_narrowing_and_plan::ValidSagaLifecycleAndEscalation;
use super::interface_records_and_error::SagaRunProgressRecord;

/// Infallible constructor parameters deriving a [`NamespacedRecordKey`] from [`IdempotencyNamespace`] and [`StageIdempotencyKey`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NamespacedRecordKeyPartsParams {
    /// Holder-scoped [`IdempotencyNamespace`] confining the record key.
    pub namespace: IdempotencyNamespace,
    /// Validated [`StageIdempotencyKey`] whose scope kind selects its durable table.
    pub key: StageIdempotencyKey,
}

/// Fallible constructor parameters for [`NamespacedRecordKey::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NamespacedRecordKeyConstructorParams {
    /// Holder-scoped [`IdempotencyNamespace`] confining the record key.
    pub namespace: IdempotencyNamespace,
    /// Target durable table checked against `key.scope_kind()`.
    pub table_kind: IdempotencyRecordTableKind,
    /// Candidate [`StageIdempotencyKey`].
    pub key: StageIdempotencyKey,
}

/// Decomposed owned components extracted via [`NamespacedRecordKey::into_parts`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NamespacedRecordKeyParts {
    /// Holder-scoped [`IdempotencyNamespace`] confining the record key.
    pub namespace: IdempotencyNamespace,
    /// Validated durable table kind admitting `key.scope_kind()`.
    pub table_kind: IdempotencyRecordTableKind,
    /// Validated [`StageIdempotencyKey`].
    pub key: StageIdempotencyKey,
}

/// Validated table-partitioned namespaced key pairing [`IdempotencyNamespace`], [`IdempotencyRecordTableKind`], and [`StageIdempotencyKey`].
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, BRANCH-TABLE-FOR-SCOPE-KIND, BRANCH-NAMESPACED-KEY-FROM-PARTS-AND-CLASSIFY
/// // Contract: NamespacedRecordKey::from_parts binds IdempotencyRecordTableKind::for_scope_kind and classify_table narrows StageExecution keys into ClassifiedNamespacedKey::Stage.
/// // Arrange: canonical IdempotencyNamespace and StageExecution StageIdempotencyKey.
/// // Act: construct NamespacedRecordKey via from_parts and classify into ClassifiedNamespacedKey.
/// // Assert: table_kind equals StageLeasesAndOutcomes and classify_table yields ClassifiedNamespacedKey::Stage with matching key.
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use idempotency_store_port::declaration::{
///     ClassifiedNamespacedKey, IdempotencyNamespace, IdempotencyNamespaceConstructorParams,
///     IdempotencyRecordTableKind, NamespacedRecordKey, NamespacedRecordKeyPartsParams,
/// };
///
/// // Arrange
/// let namespace = IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///     namespace: "holder.stage.lease".to_owned(),
/// })?;
/// let key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x21_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x42_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
///
/// // Act
/// let record_key = NamespacedRecordKey::from_parts(NamespacedRecordKeyPartsParams {
///     namespace,
///     key,
/// });
/// let table = record_key.table_kind();
/// let classified = record_key.classify_table();
///
/// // Assert
/// assert_eq!(table, IdempotencyRecordTableKind::StageLeasesAndOutcomes);
/// assert!(matches!(
///     classified,
///     ClassifiedNamespacedKey::Stage(stage_key) if stage_key.stage_key() == key
/// ));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NamespacedRecordKey {
    pub(super) namespace: IdempotencyNamespace,
    pub(super) table_kind: IdempotencyRecordTableKind,
    pub(super) key: StageIdempotencyKey,
}

/// Closed two-arm table partition narrowing a validated [`NamespacedRecordKey`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClassifiedNamespacedKey {
    /// Narrowed stage-table key targeting [`IdempotencyRecordTableKind::StageLeasesAndOutcomes`].
    Stage(NamespacedStageKey),
    /// Narrowed run-table key targeting [`IdempotencyRecordTableKind::SagaRuns`].
    SagaRun(NamespacedSagaRunKey),
}

/// Fallible constructor parameters for [`NamespacedStageKey::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NamespacedStageKeyConstructorParams {
    /// Holder-scoped [`IdempotencyNamespace`] confining the stage key.
    pub namespace: IdempotencyNamespace,
    /// Candidate [`StageIdempotencyKey`] checked against [`IdempotencyRecordTableKind::StageLeasesAndOutcomes`].
    pub stage_key: StageIdempotencyKey,
}

/// Infallible constructor parameters for [`NamespacedStageKey::from_execution_key`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NamespacedExecutionStageKeyParams {
    /// Holder-scoped [`IdempotencyNamespace`] confining the execution stage key.
    pub namespace: IdempotencyNamespace,
    /// Narrowed non-`SagaRun` [`ExecutionStageIdempotencyKey`].
    pub execution_key: ExecutionStageIdempotencyKey,
}

/// Narrowed namespaced key guaranteed to inhabit [`IdempotencyRecordTableKind::StageLeasesAndOutcomes`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NamespacedStageKey {
    pub(super) namespace: IdempotencyNamespace,
    pub(super) stage_key: StageIdempotencyKey,
}

/// Fallible constructor parameters for [`NamespacedSagaRunKey::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NamespacedSagaRunKeyConstructorParams {
    /// Holder-scoped [`IdempotencyNamespace`] confining the saga run key.
    pub namespace: IdempotencyNamespace,
    /// Candidate [`StageIdempotencyKey`] checked against [`IdempotencyRecordTableKind::SagaRuns`].
    pub run_key: StageIdempotencyKey,
}

/// Narrowed namespaced key guaranteed to inhabit [`IdempotencyRecordTableKind::SagaRuns`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NamespacedSagaRunKey {
    pub(super) namespace: IdempotencyNamespace,
    pub(super) run_key: StageIdempotencyKey,
}

/// Parameters for [`super::RetentionAndLeasePolicy::grant_stage_lease`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StageLeaseGrantParams {
    /// Validated [`NamespacedStageKey`] receiving the in-flight lease grant.
    pub stage_key: NamespacedStageKey,
    /// Monotonic [`FencingToken`] issued for this grant.
    pub active_fencing_token: FencingToken,
    /// Unix timestamp in milliseconds when the lease was granted (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub granted_at_unix_millis: u64,
}

/// Parameters for [`super::RetentionAndLeasePolicy::grant_saga_lease`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SagaLeaseGrantParams {
    /// Validated [`SagaRunProgressRecord`] receiving the in-flight lease grant.
    pub progress_record: SagaRunProgressRecord,
    /// Monotonic [`FencingToken`] issued for this grant.
    pub active_fencing_token: FencingToken,
    /// Unix timestamp in milliseconds when the lease was granted (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub granted_at_unix_millis: u64,
}

/// Constructor parameters for [`InFlightStageLease::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InFlightStageLeaseConstructorParams {
    /// Validated [`NamespacedStageKey`] owning the unsettled stage record.
    pub stage_key: NamespacedStageKey,
    /// Active monotonic [`FencingToken`] guarding renewals and outcome writes.
    pub active_fencing_token: FencingToken,
    /// Unix expiry deadline in milliseconds (`> stage_key.stage_key().issued_at_unix_millis()`).
    pub lease_expires_at_unix_millis: u64,
}

/// Validated unsettled in-flight stage lease protocol witness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InFlightStageLease {
    pub(super) stage_key: NamespacedStageKey,
    pub(super) active_fencing_token: FencingToken,
    pub(super) lease_expires_at_unix_millis: u64,
}

/// Constructor parameters for [`InFlightSagaLease::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InFlightSagaLeaseConstructorParams {
    /// Validated [`SagaRunProgressRecord`] owning the unsettled saga run checkpoint.
    pub progress_record: SagaRunProgressRecord,
    /// Active monotonic [`FencingToken`] guarding checkpoint updates.
    pub active_fencing_token: FencingToken,
    /// Unix expiry deadline in milliseconds (`> progress_record.run_key().issued_at_unix_millis()`).
    pub lease_expires_at_unix_millis: u64,
}

/// Validated unsettled in-flight saga run lease protocol witness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InFlightSagaLease {
    pub(super) progress_record: SagaRunProgressRecord,
    pub(super) active_fencing_token: FencingToken,
    pub(super) lease_expires_at_unix_millis: u64,
}

/// Constructor parameters for [`InFlightRecordLease::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InFlightRecordLeaseConstructorParams {
    /// Validated [`NamespacedRecordKey`] partitioned via [`NamespacedRecordKey::classify_table`].
    pub record_key: NamespacedRecordKey,
    /// Active monotonic [`FencingToken`] guarding the unsettled record.
    pub active_fencing_token: FencingToken,
    /// Unix expiry deadline in milliseconds (`> record_key.key().issued_at_unix_millis()`).
    pub lease_expires_at_unix_millis: u64,
    /// Additive schema version applied when `record_key` classifies into [`IdempotencyRecordTableKind::SagaRuns`].
    pub saga_record_version: SettlementOutcomeRecordVersion,
    /// Validated lifecycle and escalation pair applied when `record_key` classifies into [`IdempotencyRecordTableKind::SagaRuns`].
    pub saga_lifecycle_and_escalation: ValidSagaLifecycleAndEscalation,
}

/// Table-summed unsettled in-flight record lease witness consumed by `LiveLeaseConflictContext`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InFlightRecordLease {
    /// In-flight stage lease in [`IdempotencyRecordTableKind::StageLeasesAndOutcomes`].
    Stage(InFlightStageLease),
    /// In-flight saga run lease in [`IdempotencyRecordTableKind::SagaRuns`].
    Saga(Box<InFlightSagaLease>),
}

/// Infallible constructor parameters for [`ObservedStageLease::from_lease`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObserveStageLeaseParams {
    /// Validated [`InFlightStageLease`] observed against a clock timestamp.
    pub lease: InFlightStageLease,
    /// Clock observation Unix timestamp in milliseconds.
    pub observed_at_unix_millis: u64,
}

/// Fallible constructor parameters for [`ObservedStageLease::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedStageLeaseConstructorParams {
    /// Validated [`NamespacedStageKey`] owning the unsettled stage record.
    pub stage_key: NamespacedStageKey,
    /// Active monotonic [`FencingToken`].
    pub active_fencing_token: FencingToken,
    /// Unix expiry deadline in milliseconds (`> stage_key.stage_key().issued_at_unix_millis()`).
    pub lease_expires_at_unix_millis: u64,
    /// Clock observation Unix timestamp in milliseconds.
    pub observed_at_unix_millis: u64,
}

/// Validated stage lease paired with an observation timestamp for [`LapsedStageLease::classify`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedStageLease {
    pub(super) lease: InFlightStageLease,
    pub(super) observed_at_unix_millis: u64,
}

/// Closed two-arm classification partitioning an [`ObservedStageLease`] into live vs lapsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClassifiedStageLease {
    /// Lease remains active (`observed_at_unix_millis < lease_expires_at_unix_millis`).
    Live(InFlightStageLease),
    /// Lease has lapsed (`observed_at_unix_millis >= lease_expires_at_unix_millis`).
    Lapsed(LapsedStageLease),
}

/// Infallible constructor parameters for [`ObservedSagaLease::from_lease`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObserveSagaLeaseParams {
    /// Validated [`InFlightSagaLease`] observed against a clock timestamp.
    pub lease: InFlightSagaLease,
    /// Clock observation Unix timestamp in milliseconds.
    pub observed_at_unix_millis: u64,
}

/// Fallible constructor parameters for [`ObservedSagaLease::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedSagaLeaseConstructorParams {
    /// Validated [`SagaRunProgressRecord`] owning the unsettled saga run checkpoint.
    pub progress_record: SagaRunProgressRecord,
    /// Active monotonic [`FencingToken`].
    pub active_fencing_token: FencingToken,
    /// Unix expiry deadline in milliseconds (`> progress_record.run_key().issued_at_unix_millis()`).
    pub lease_expires_at_unix_millis: u64,
    /// Clock observation Unix timestamp in milliseconds.
    pub observed_at_unix_millis: u64,
}

/// Validated saga run lease paired with an observation timestamp for [`LapsedSagaLease::classify`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedSagaLease {
    pub(super) lease: InFlightSagaLease,
    pub(super) observed_at_unix_millis: u64,
}

/// Closed two-arm classification partitioning an [`ObservedSagaLease`] into live vs lapsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClassifiedSagaLease {
    /// Lease remains active (`observed_at_unix_millis < lease_expires_at_unix_millis`).
    Live(InFlightSagaLease),
    /// Lease has lapsed (`observed_at_unix_millis >= lease_expires_at_unix_millis`).
    Lapsed(LapsedSagaLease),
}

/// Fallible constructor parameters for [`LapsedStageLease::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LapsedStageLeaseConstructorParams {
    /// Validated [`NamespacedStageKey`] owning the lapsed stage record.
    pub stage_key: NamespacedStageKey,
    /// Lapsed [`FencingToken`] held prior to reclamation.
    pub lapsed_fencing_token: FencingToken,
    /// Unix expiry deadline in milliseconds (`> stage_key.stage_key().issued_at_unix_millis()`).
    pub lease_expires_at_unix_millis: u64,
    /// Clock observation Unix timestamp in milliseconds (`>= lease_expires_at_unix_millis`).
    pub observed_at_unix_millis: u64,
}

/// Validated lapsed stage lease protocol witness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LapsedStageLease {
    pub(super) stage_key: NamespacedStageKey,
    pub(super) lapsed_fencing_token: FencingToken,
    pub(super) lease_expires_at_unix_millis: u64,
    pub(super) observed_at_unix_millis: u64,
}

/// Fallible constructor parameters for [`LapsedSagaLease::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LapsedSagaLeaseConstructorParams {
    /// Validated [`SagaRunProgressRecord`] owning the lapsed saga run checkpoint.
    pub progress_record: SagaRunProgressRecord,
    /// Lapsed [`FencingToken`] held prior to reclamation.
    pub lapsed_fencing_token: FencingToken,
    /// Unix expiry deadline in milliseconds (`> progress_record.run_key().issued_at_unix_millis()`).
    pub lease_expires_at_unix_millis: u64,
    /// Clock observation Unix timestamp in milliseconds (`>= lease_expires_at_unix_millis`).
    pub observed_at_unix_millis: u64,
}

/// Validated lapsed saga run lease protocol witness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LapsedSagaLease {
    pub(super) progress_record: SagaRunProgressRecord,
    pub(super) lapsed_fencing_token: FencingToken,
    pub(super) lease_expires_at_unix_millis: u64,
    pub(super) observed_at_unix_millis: u64,
}

/// Constructor parameters for [`LapsedRecordLease::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LapsedRecordLeaseConstructorParams {
    /// Validated [`NamespacedRecordKey`] partitioned via [`NamespacedRecordKey::classify_table`].
    pub record_key: NamespacedRecordKey,
    /// Lapsed [`FencingToken`] held prior to reclamation.
    pub lapsed_fencing_token: FencingToken,
    /// Unix expiry deadline in milliseconds (`> record_key.key().issued_at_unix_millis()`).
    pub lease_expires_at_unix_millis: u64,
    /// Clock observation Unix timestamp in milliseconds (`>= lease_expires_at_unix_millis`).
    pub observed_at_unix_millis: u64,
    /// Additive schema version applied when `record_key` classifies into [`IdempotencyRecordTableKind::SagaRuns`].
    pub saga_record_version: SettlementOutcomeRecordVersion,
    /// Validated lifecycle and escalation pair applied when `record_key` classifies into [`IdempotencyRecordTableKind::SagaRuns`].
    pub saga_lifecycle_and_escalation: ValidSagaLifecycleAndEscalation,
}

/// Table-summed lapsed record lease witness consumed by `LeaseLapsedContext`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LapsedRecordLease {
    /// Lapsed stage lease in [`IdempotencyRecordTableKind::StageLeasesAndOutcomes`].
    Stage(LapsedStageLease),
    /// Lapsed saga run lease in [`IdempotencyRecordTableKind::SagaRuns`].
    Saga(Box<LapsedSagaLease>),
}

/// Infallible constructor parameters for [`NamespacedFencingCheck::from_record_key`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FencingCheckFromRecordKeyParams {
    /// Validated [`NamespacedRecordKey`] whose active grant is checked.
    pub record_key: NamespacedRecordKey,
    /// [`FencingToken`] presented by the caller.
    pub presented_token: FencingToken,
    /// Store's current authoritative [`FencingToken`] grant.
    pub current_grant: FencingToken,
}

/// Fallible constructor parameters for [`NamespacedFencingCheck::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NamespacedFencingCheckConstructorParams {
    /// Holder-scoped [`IdempotencyNamespace`] owning the record.
    pub namespace: IdempotencyNamespace,
    /// Target durable table checked against `key.scope_kind()`.
    pub table_kind: IdempotencyRecordTableKind,
    /// Candidate [`StageIdempotencyKey`].
    pub key: StageIdempotencyKey,
    /// [`FencingToken`] presented by the caller.
    pub presented_token: FencingToken,
    /// Store's current authoritative [`FencingToken`] grant.
    pub current_grant: FencingToken,
}

/// Validated fencing comparison candidate partitioned via [`NonCurrentFencingWitness::classify`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NamespacedFencingCheck {
    pub(super) record_key: NamespacedRecordKey,
    pub(super) presented_token: FencingToken,
    pub(super) current_grant: FencingToken,
}

/// Closed two-arm fencing-token classification returned by [`NonCurrentFencingWitness::classify`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClassifiedFencingCheck {
    /// Presented token matched the store's current authoritative grant.
    AuthoritativeCurrent {
        /// Validated [`NamespacedRecordKey`].
        record_key: NamespacedRecordKey,
        /// Authoritative active [`FencingToken`] grant.
        active_grant: FencingToken,
    },
    /// Presented token was superseded (`<`) or ahead of grant (`>`).
    RejectedNonCurrent(NonCurrentFencingWitness),
}

/// Fallible constructor parameters for [`NonCurrentFencingWitness::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NonCurrentFencingWitnessConstructorParams {
    /// Validated [`NamespacedRecordKey`] rejecting the non-current token.
    pub record_key: NamespacedRecordKey,
    /// Non-current [`FencingToken`] presented by the caller.
    pub presented_token: FencingToken,
    /// Store's current authoritative [`FencingToken`] grant.
    pub current_grant: FencingToken,
}

/// Validated protocol witness proving `presented_token` is `Superseded` or `AheadOfGrant` relative to `current_grant`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NonCurrentFencingWitness {
    pub(super) record_key: NamespacedRecordKey,
    pub(super) presented_token: FencingToken,
    pub(super) current_grant: FencingToken,
    pub(super) comparison: FencingTokenComparison,
}
