//! Closed error identifiers, confined storage-failure details, validated operation contexts, named aliases, and member-error re-exports for [`super`].

use boundary_wrappers::idempotency_primitives::{FencingToken, StageIdempotencyKey};
use idempotency_store_port::declaration::{
    IdempotencyNamespace, IdempotencyRecordTableKind, IdempotencyStoreOperationKind,
    NamespacedSagaRunKey, NamespacedStageKey,
};
use idempotency_store_port::error::IdempotencyStoreStageOperationKind;

pub use super::interface_error::{
    PostCustodyRedbErrorParams, PreCustodyRedbErrorParams, RedbErrorBuildReason,
    RedbErrorInstrumentationView, RedbIdempotencyStoreCause, RedbIdempotencyStoreError,
    RedbIdempotencyStoreErrorConstructorParams, RedbIdempotencyStoreErrorRejectedError,
    RedbIdempotencyStoreErrorRejectedParams, RedbIdempotencyStoreErrorSplit, RedbTypedFailureCause,
};

/// Shared optional reference to a `'static` underlying error source for [`std::error::Error::source`].
pub type OptionalErrorSourceRef<'a> = Option<&'a (dyn std::error::Error + 'static)>;

/// Named two-arm boundary admission return alias for [`RedbErrorDomain::try_from_name`].
pub type RedbErrorDomainAdmissionReturn = Result<RedbErrorDomain, RedbErrorBuildReason>;

/// Named two-arm boundary admission return alias for [`RedbStorageFailureKind::try_from_name`].
pub type RedbStorageFailureKindAdmissionReturn =
    Result<RedbStorageFailureKind, RedbErrorBuildReason>;

/// Named two-arm boundary admission return alias for [`RedbErrorCauseKind::try_from_name`].
pub type RedbErrorCauseKindAdmissionReturn = Result<RedbErrorCauseKind, RedbErrorBuildReason>;

/// Named two-arm constructor return alias for [`RedbOperationErrorContext::try_new`].
pub type RedbOperationErrorContextReturn = Result<RedbOperationErrorContext, RedbErrorBuildReason>;

/// Named two-arm move-preserving constructor return alias for [`RedbIdempotencyStoreError::try_new`].
pub type RedbIdempotencyStoreErrorTryNewReturn =
    Result<RedbIdempotencyStoreError, RedbIdempotencyStoreErrorRejectedError>;

/// Closed identifier naming every text-admitted error-identifier domain in [`super`] for typed boundary refusals.
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, BRANCH-ERROR-IDENTIFIER-SPELLING, BRANCH-ERROR-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-ERROR-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-CLOSED-SET-ORDER
/// // Contract: RedbErrorDomain maps all three variants to canonical snake-case names, round-trips known names via try_from_name and TryFrom<&str>, refuses unknown names, and orders ALL strictly ascending.
/// // Arrange: RedbErrorDomain::ALL and an unrecognized spelling "vendor_domain".
/// // Act: project name(), call try_from_name and TryFrom::try_from on known and unknown spellings, and collect reversed ALL into a BTreeSet.
/// // Assert: every variant round-trips cleanly, unknown spelling fails with UnknownIdentifierName, and BTreeSet reproduces ALL.
/// use std::collections::BTreeSet;
/// use adapter_idempotency_store_redb::error::{RedbErrorBuildReason, RedbErrorDomain};
///
/// // Arrange
/// let all = RedbErrorDomain::ALL;
/// let unknown = "vendor_domain";
///
/// // Act
/// let round_tripped: Result<Vec<RedbErrorDomain>, RedbErrorBuildReason> = all
///     .into_iter()
///     .map(|variant| RedbErrorDomain::try_from(variant.name()))
///     .collect();
/// let rejected = RedbErrorDomain::try_from_name(unknown);
/// let ordered: Vec<RedbErrorDomain> = all
///     .iter()
///     .rev()
///     .copied()
///     .collect::<BTreeSet<_>>()
///     .into_iter()
///     .collect();
///
/// // Assert
/// assert_eq!(round_tripped?, all.to_vec());
/// assert_eq!(
///     rejected,
///     Err(RedbErrorBuildReason::UnknownIdentifierName {
///         domain: RedbErrorDomain::Domain,
///         unrecognized_name: unknown.to_owned(),
///     })
/// );
/// assert_eq!(ordered, all);
/// # Ok::<(), RedbErrorBuildReason>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedbErrorDomain {
    /// Error-domain identifier set itself (`"domain"`).
    Domain,
    /// Confined `redb` storage-failure kind set (`"storage_failure"`).
    StorageFailure,
    /// Member error cause-kind set (`"cause_kind"`).
    CauseKind,
}

/// Closed identifier confining vendor `redb` database, table, transaction, storage, commit, framing, call-deadline, and custody-invariant faults into owned thread-safe facts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedbStorageFailureKind {
    /// Opening or initializing the backing `redb` database handle failed (`"database_open"`).
    DatabaseOpen,
    /// Opening or verifying a `redb` table handle failed (`"table_access"`).
    TableAccess,
    /// Starting, rolling back, or closing a `redb` read or write transaction failed (`"transaction_lifecycle"`).
    TransactionLifecycle,
    /// Reading, inserting, iterating, or removing a key-value entry in `redb` failed (`"key_value_storage"`).
    KeyValueStorage,
    /// Committing a durable `redb` write transaction failed (`"transaction_commit"`).
    TransactionCommit,
    /// Encoding or decoding a stored `redb` record envelope failed (`"record_framing"`).
    RecordFraming,
    /// Blocking `redb` store execution exceeded the admitted operational call deadline (`"call_deadline_exceeded"`).
    CallDeadlineExceeded,
    /// Adapter-local single-use or encrypted custody invariant failed (`"custody_invariant"`).
    CustodyInvariant,
}

/// Closed identifier classifying every [`RedbIdempotencyStoreCause`] arm for structured instrumentation without `Debug` or `Display` text.
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, BRANCH-ERROR-IDENTIFIER-SPELLING, BRANCH-CAUSE-KIND-INNER-FAMILY-SOME, BRANCH-CAUSE-KIND-INNER-FAMILY-NONE
/// // Contract: RedbErrorCauseKind maps Clock, Filesystem, and AtRestCipher to their RedbInnerFamilyKind and maps adapter-local and validation cause kinds to None.
/// // Arrange: inner-family cause kinds (Clock, Filesystem, AtRestCipher) and local cause kind Storage.
/// // Act: inspect name() and inner_family_kind() on each variant.
/// // Assert: spellings match canonical snake-case names and inner_family_kind returns the exact Option<RedbInnerFamilyKind>.
/// use adapter_idempotency_store_redb::declaration::RedbInnerFamilyKind;
/// use adapter_idempotency_store_redb::error::RedbErrorCauseKind;
///
/// // Arrange
/// let clock = RedbErrorCauseKind::Clock;
/// let filesystem = RedbErrorCauseKind::Filesystem;
/// let cipher = RedbErrorCauseKind::AtRestCipher;
/// let storage = RedbErrorCauseKind::Storage;
///
/// // Act
/// let names = (clock.name(), filesystem.name(), cipher.name(), storage.name());
/// let inner = (
///     clock.inner_family_kind(),
///     filesystem.inner_family_kind(),
///     cipher.inner_family_kind(),
///     storage.inner_family_kind(),
/// );
///
/// // Assert
/// assert_eq!(names, ("clock", "filesystem", "at_rest_cipher", "storage"));
/// assert_eq!(
///     inner,
///     (
///         Some(RedbInnerFamilyKind::Clock),
///         Some(RedbInnerFamilyKind::Filesystem),
///         Some(RedbInnerFamilyKind::AtRestCipher),
///         None,
///     )
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedbErrorCauseKind {
    /// Confined vendor `redb` storage, framing, deadline, or custody-invariant fault (`"storage"`).
    Storage,
    /// Inner `clock-port` family error (`"clock"`).
    Clock,
    /// Inner `filesystem-port` family error (`"filesystem"`).
    Filesystem,
    /// Inner `at-rest-cipher-port` family error (`"at_rest_cipher"`).
    AtRestCipher,
    /// Adapter declaration or custody-slot eligibility error (`"declaration"`).
    Declaration,
    /// Upstream `idempotency-store-port` declaration or record-validation error (`"port_declaration"`).
    PortDeclaration,
    /// Upstream idempotency-primitive validation error (`"primitive"`).
    Primitive,
    /// Upstream single-use boundary wrapper error (`"single_use_wrapper"`).
    SingleUseWrapper,
    /// Upstream secret boundary wrapper error (`"secret_wrapper"`).
    SecretWrapper,
}

/// Narrowed table-scan operation subset complementing [`IdempotencyStoreStageOperationKind`] and [`IdempotencyStoreOperationKind::CheckpointSagaRun`].
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, BRANCH-ERROR-IDENTIFIER-SPELLING, BRANCH-SCAN-OPERATION-WIDENING
/// // Contract: RedbScanOperationKind widens ListLapsed and PurgeExpired to IdempotencyStoreOperationKind with matching canonical spellings.
/// // Arrange: both RedbScanOperationKind variants.
/// // Act: invoke name() and into_operation_kind().
/// // Assert: widened operations are ListLapsedRecords and PurgeExpiredRecords with identical canonical names.
/// use adapter_idempotency_store_redb::error::RedbScanOperationKind;
/// use idempotency_store_port::declaration::IdempotencyStoreOperationKind;
///
/// // Arrange
/// let list = RedbScanOperationKind::ListLapsed;
/// let purge = RedbScanOperationKind::PurgeExpired;
///
/// // Act
/// let list_op = list.into_operation_kind();
/// let purge_op = purge.into_operation_kind();
///
/// // Assert
/// assert_eq!(list_op, IdempotencyStoreOperationKind::ListLapsedRecords);
/// assert_eq!(purge_op, IdempotencyStoreOperationKind::PurgeExpiredRecords);
/// assert_eq!(list.name(), list_op.name());
/// assert_eq!(purge.name(), purge_op.name());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedbScanOperationKind {
    /// Table scan listing lapsed in-flight leases (`"list_lapsed_records"`).
    ListLapsed,
    /// Table scan purging expired records (`"purge_expired_records"`).
    PurgeExpired,
}

/// Infallible constructor parameters for [`RedbStorageFailureDetail::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedbStorageFailureDetailParams {
    /// Closed confined storage-failure category.
    pub failure_kind: RedbStorageFailureKind,
    /// Optional durable `redb` table on which the storage failure occurred.
    pub table_kind: Option<IdempotencyRecordTableKind>,
}

/// Confined vendor-free storage-failure fact pairing a [`RedbStorageFailureKind`] with an optional [`IdempotencyRecordTableKind`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedbStorageFailureDetail {
    pub(super) failure_kind: RedbStorageFailureKind,
    pub(super) table_kind: Option<IdempotencyRecordTableKind>,
}

/// Closed typed target context for `StageLeasesAndOutcomes` operations in [`RedbTypedOperationContext::StageScope`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RedbStageTargetContext {
    /// Operation failed before scoping to a holder namespace or stage key.
    Unscoped,
    /// Operation failed within a holder namespace before scoping to a stage key.
    NamespaceOnly {
        /// Confining holder [`IdempotencyNamespace`].
        namespace: IdempotencyNamespace,
    },
    /// Operation failed on a validated [`NamespacedStageKey`] with an optional [`FencingToken`].
    Keyed {
        /// Validated namespaced stage key targeting `StageLeasesAndOutcomes`.
        stage_key: NamespacedStageKey,
        /// Optional fencing token presented on the stage operation.
        optional_fencing_token: Option<FencingToken>,
    },
}

/// Closed typed target context for `SagaRuns` checkpoint operations in [`RedbTypedOperationContext::SagaRunScope`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RedbSagaRunTargetContext {
    /// Operation failed before scoping to a holder namespace or saga-run key.
    Unscoped,
    /// Operation failed within a holder namespace before scoping to a saga-run key.
    NamespaceOnly {
        /// Confining holder [`IdempotencyNamespace`].
        namespace: IdempotencyNamespace,
    },
    /// Operation failed on a validated [`NamespacedSagaRunKey`] with an optional [`FencingToken`].
    Keyed {
        /// Validated namespaced saga-run key targeting `SagaRuns`.
        run_key: NamespacedSagaRunKey,
        /// Optional fencing token presented on the saga checkpoint operation.
        optional_fencing_token: Option<FencingToken>,
    },
}

/// Exhaustive typed operation-context partition covering all eight [`IdempotencyStoreOperationKind`] operations with zero runtime checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RedbTypedOperationContext {
    /// Fixed-table `StageLeasesAndOutcomes` operation (`AcquireStageLease`..=`ClaimSingleUseOutputs`).
    StageScope {
        /// Narrowed stage-table operation kind.
        operation: IdempotencyStoreStageOperationKind,
        /// Validated target scoping for the stage operation.
        target: RedbStageTargetContext,
    },
    /// Fixed-table `SagaRuns` operation (`CheckpointSagaRun`).
    SagaRunScope {
        /// Validated target scoping for the saga-run checkpoint operation.
        target: RedbSagaRunTargetContext,
    },
    /// Multi-table or single-table scan operation (`ListLapsedRecords` or `PurgeExpiredRecords`) forbidding stage keys and fencing tokens.
    TableScan {
        /// Narrowed table-scan operation kind.
        operation: RedbScanOperationKind,
        /// Optional durable table targeted by the scan.
        table_kind: Option<IdempotencyRecordTableKind>,
        /// Optional holder namespace targeted by the scan.
        namespace: Option<IdempotencyNamespace>,
    },
}

/// Infallible typed constructor parameters for [`RedbOperationErrorContext::new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedbOperationErrorContextNewParams {
    /// Closed typed operation-context selector.
    pub target: RedbTypedOperationContext,
}

/// Fallible unvalidated-boundary constructor parameters for [`RedbOperationErrorContext::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedbOperationErrorContextConstructorParams {
    /// Store operation kind on which the error occurred.
    pub operation_kind: IdempotencyStoreOperationKind,
    /// Optional durable record table kind.
    pub table_kind: Option<IdempotencyRecordTableKind>,
    /// Optional confining holder [`IdempotencyNamespace`].
    pub namespace: Option<IdempotencyNamespace>,
    /// Optional [`StageIdempotencyKey`] (must align with `table_kind` and requires `namespace`).
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional [`FencingToken`] (requires `stage_key` and forbidden on table-scan operations).
    pub fencing_token: Option<FencingToken>,
}

/// Validated non-secret operation context attached to every [`RedbIdempotencyStoreError`].
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, BRANCH-OPERATION-CONTEXT-NEW-VALID, BRANCH-OPERATION-CONTEXT-TRY-NEW-VALID, BRANCH-OPERATION-CONTEXT-DISPLAY-SECRET-FREE
/// // Contract: RedbOperationErrorContext::new binds fixed tables and key metadata infallibly in bijection with try_new and formats secret-free diagnostics.
/// // Arrange: a StageScope AcquireStageLease target with a validated NamespacedStageKey and FencingToken.
/// // Act: construct via RedbOperationErrorContext::new, rebuild via try_new, and format via Display.
/// // Assert: both contexts compare equal, expose StageLeasesAndOutcomes, and Display names "acquire_stage_lease" and "stage_leases_and_outcomes".
/// use adapter_idempotency_store_redb::error::{
///     RedbOperationErrorContext, RedbOperationErrorContextConstructorParams,
///     RedbOperationErrorContextNewParams, RedbStageTargetContext, RedbTypedOperationContext,
/// };
/// use boundary_wrappers::idempotency_primitives::{
///     FencingToken, FencingTokenConstructorParams, IdempotencyScopeKind, StageIdempotencyKey,
///     StageIdempotencyKeyConstructorParams,
/// };
/// use idempotency_store_port::declaration::{
///     IdempotencyNamespace, IdempotencyNamespaceConstructorParams, IdempotencyRecordTableKind,
///     IdempotencyStoreOperationKind, NamespacedStageKey, NamespacedStageKeyConstructorParams,
/// };
/// use idempotency_store_port::error::IdempotencyStoreStageOperationKind;
///
/// // Arrange
/// let namespace = IdempotencyNamespace::try_new(IdempotencyNamespaceConstructorParams {
///     namespace: "holder.stage".to_owned(),
/// })?;
/// let key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; 32],
///     stage_identity_digest: [0x22_u8; 64],
///     issued_at_unix_millis: 1_700_000_000_000_u64,
/// })?;
/// let namespaced_key = NamespacedStageKey::try_new(NamespacedStageKeyConstructorParams {
///     namespace: namespace.clone(),
///     stage_key: key,
/// })?;
/// let token = FencingToken::try_new(FencingTokenConstructorParams { sequence: 7_u64 })?;
///
/// // Act
/// let typed = RedbOperationErrorContext::new(RedbOperationErrorContextNewParams {
///     target: RedbTypedOperationContext::StageScope {
///         operation: IdempotencyStoreStageOperationKind::AcquireStageLease,
///         target: RedbStageTargetContext::Keyed {
///             stage_key: namespaced_key,
///             optional_fencing_token: Some(token),
///         },
///     },
/// });
/// let validated = RedbOperationErrorContext::try_new(RedbOperationErrorContextConstructorParams {
///     operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
///     table_kind: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
///     namespace: Some(namespace),
///     stage_key: Some(key),
///     fencing_token: Some(token),
/// })?;
/// let rendered = typed.to_string();
///
/// // Assert
/// assert_eq!(typed, validated);
/// assert_eq!(typed.table_kind(), Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes));
/// assert!(rendered.contains("acquire_stage_lease"));
/// assert!(rendered.contains("stage_leases_and_outcomes"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedbOperationErrorContext {
    pub(super) operation_kind: IdempotencyStoreOperationKind,
    pub(super) table_kind: Option<IdempotencyRecordTableKind>,
    pub(super) namespace: Option<IdempotencyNamespace>,
    pub(super) stage_key: Option<StageIdempotencyKey>,
    pub(super) fencing_token: Option<FencingToken>,
}
