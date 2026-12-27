//! Public closed failure-classification identifiers, uniquely owned thread-safe [`RedbStorageError`],
//! move-only single-use recovery envelope [`RedbStorageFailure`], construction error
//! [`RedbStorageFailureConstructionError`], and four-slot lifting signature types for [`super`].

use filesystem_port::declaration::FilesystemDeclarationError;
use filesystem_port::error::FilesystemError;
use storage_port::declaration::{
    StorageCheckpointOperationKind, StorageDeclarationError, StorageRootIdentifier, StorageTableId,
};
use storage_port::error::{
    StorageDisposition, StorageError, StorageFailureContext, StorageUnconsumedInputs,
};

use crate::declaration::RedbStorageDeclarationError;

/// Closed `redb` engine failure stage classifying vendor-confined database lifecycle errors without exposing `redb` handles (`XA-03@v2`, `XA-04@v4`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, XA-04@v4, BRANCH-CLOSED-SET-ORDER, BRANCH-CLASSIFICATION-SPELLING-AND-DISPLAY
/// // Contract: RedbEngineFailureStage::ALL enumerates all six closed variants in strictly ascending Ord order with distinct canonical snake-case spellings and matching Display output.
/// // Arrange: RedbEngineFailureStage::ALL and a BTreeSet collected in reverse order.
/// // Act: project canonical spellings via name() and Display, and collect reversed ALL into a BTreeSet.
/// // Assert: spellings match canonical snake-case literals, Display matches name(), ALL is strictly ascending, and BTreeSet iteration reproduces ALL.
/// use std::collections::BTreeSet;
///
/// use adapter_storage_redb::error::RedbEngineFailureStage;
///
/// // Arrange
/// let all = RedbEngineFailureStage::ALL;
///
/// // Act
/// let spellings = all.map(RedbEngineFailureStage::name);
/// let displayed: Vec<String> = all.iter().map(ToString::to_string).collect();
/// let ordered: Vec<RedbEngineFailureStage> = all
///     .into_iter()
///     .rev()
///     .collect::<BTreeSet<RedbEngineFailureStage>>()
///     .into_iter()
///     .collect();
///
/// // Assert
/// assert_eq!(
///     spellings,
///     [
///         "database_open",
///         "transaction_begin",
///         "table_access",
///         "commit_sync",
///         "savepoint_restore",
///         "compaction",
///     ]
/// );
/// assert_eq!(displayed, spellings);
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(ordered, all);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedbEngineFailureStage {
    /// Opening or creating the embedded `redb` database file (`"database_open"`).
    DatabaseOpen,
    /// Starting a read-only or read-write `redb` transaction (`"transaction_begin"`).
    TransactionBegin,
    /// Opening, reading, inserting, or removing entries in a private `redb` table (`"table_access"`).
    TableAccess,
    /// Flushing and committing a durable `redb` write transaction (`"commit_sync"`).
    CommitSync,
    /// Restoring a `redb` savepoint or checkpoint snapshot (`"savepoint_restore"`).
    SavepointRestore,
    /// Compacting database storage pages (`"compaction"`).
    Compaction,
}

/// Closed `redb` engine failure kind classifying vendor-confined error causes without exposing `redb` vendor types or prose (`XA-03@v2`, `XA-04@v4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedbEngineFailureKind {
    /// Underlying operating-system I/O failure (`"io_failure"`).
    IoFailure,
    /// Persisted database pages or B-tree metadata failed integrity checks (`"corrupted_store"`).
    CorruptedStore,
    /// Concurrent database lock or write-transaction contention (`"lock_contention"`).
    LockContention,
    /// Persisted table definition or key/value type disagreed with declared schema (`"schema_mismatch"`).
    SchemaMismatch,
    /// Previous write transaction did not finish cleanly before a new operation (`"previous_transaction_uncommitted"`).
    PreviousTransactionUncommitted,
    /// Underlying storage volume lacked space for transaction pages (`"out_of_space"`).
    OutOfSpace,
    /// Embedded `redb` database file format requires an explicit migration/upgrade (`"upgrade_required"`).
    UpgradeRequired,
}

/// Closed commit-lifecycle phase mapping operational deadlines and `redb` engine failures onto exact pre-custody vs. post-custody [`StorageDisposition`] values (`XA-03@v2`, `XA-04@v4`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, XA-04@v4, BRANCH-DISPOSITION-COMMIT-PHASE-MAPPING
/// // Contract: RedbCommitPhase::into_disposition maps PreDurableWrite to PreEffectFailure, InFlightCommit to AmbiguousInFlightFailure, and PostSettlement to SettledPostEffectFailure.
/// // Arrange: all three RedbCommitPhase variants.
/// // Act: project each variant through into_disposition().
/// // Assert: the three dispositions match PreEffectFailure, AmbiguousInFlightFailure, and SettledPostEffectFailure.
/// use adapter_storage_redb::error::RedbCommitPhase;
/// use storage_port::error::StorageDisposition;
///
/// // Arrange
/// let phases = RedbCommitPhase::ALL;
///
/// // Act
/// let dispositions = phases.map(RedbCommitPhase::into_disposition);
///
/// // Assert
/// assert_eq!(
///     dispositions,
///     [
///         StorageDisposition::PreEffectFailure,
///         StorageDisposition::AmbiguousInFlightFailure,
///         StorageDisposition::SettledPostEffectFailure,
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedbCommitPhase {
    /// Failure occurred before any durable write entered in-flight custody (`"pre_durable_write"`).
    PreDurableWrite,
    /// Failure occurred while a durable commit was in flight and unsettled (`"in_flight_commit"`).
    InFlightCommit,
    /// Failure was observed after durable settlement already completed (`"post_settlement"`).
    PostSettlement,
}

/// Closed table-invariant violation classifying adapter-enforced schema, budget, retention, and `XA-03@v2` error-persistence refusals (`XA-03@v2`, `XA-04@v4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedbTableInvariantViolation {
    /// Canonical table key framing failed structural validation (`"key_encoding_malformed"`).
    KeyEncodingMalformed,
    /// Canonical table record value framing failed structural validation (`"value_encoding_malformed"`).
    ValueEncodingMalformed,
    /// Conditional compare-and-swap precondition disagreed with current table state (`"compare_and_swap_conflict"`).
    CompareAndSwapConflict,
    /// Write attempted to violate isolated `PlaintextCas` vs. `CiphertextStore` capacity budgets (`"budget_domain_violation"`).
    BudgetDomainViolation,
    /// Eviction targeted a non-evictable `Obligated` ciphertext holding (`"obligated_holding_eviction_refused"`).
    ObligatedHoldingEvictionRefused,
    /// Operation attempted to persist an error value or error code in durable storage (`"persisted_error_forbidden"`).
    PersistedErrorForbidden,
}

/// Uniquely owned secret-free thread-safe adapter member error for `StorageIdentifier::Redb` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secret bytes, zero `redb` vendor types; `XA-03@v2`, `XA-04@v4`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, XA-04@v4, BRANCH-DISPOSITION-VALUE-REFUSAL-DECLARATION-AND-INVARIANT, BRANCH-INNER-ERROR-ACCESSORS-AND-SOURCE-ADAPTER-ORIGINATED, BRANCH-MEMBER-ERROR-DISPLAY-SECRET-FREE
/// // Contract: adapter-originated TableInvariant errors classify as ValueRefusal, report no lower Error::source(), and render secret-free Display text prefixed by "redb".
/// // Arrange: a TableInvariant error on StorageTableId::CiphertextIndex with ObligatedHoldingEvictionRefused.
/// // Act: inspect disposition(), std::error::Error::source(), and Display formatting.
/// // Assert: disposition is ValueRefusal, source() is None, and Display names "redb", "ciphertext_index", and "obligated_holding_eviction_refused".
/// use std::error::Error;
///
/// use adapter_storage_redb::error::{RedbStorageError, RedbTableInvariantViolation};
/// use storage_port::declaration::{StorageIdentifier, StorageTableId};
/// use storage_port::error::StorageDisposition;
///
/// // Arrange
/// let err = RedbStorageError::TableInvariant {
///     table_id: StorageTableId::CiphertextIndex,
///     violation: RedbTableInvariantViolation::ObligatedHoldingEvictionRefused,
/// };
///
/// // Act
/// let disposition = err.disposition();
/// let has_source = err.source().is_some();
/// let rendered = err.to_string();
///
/// // Assert
/// assert_eq!(disposition, StorageDisposition::ValueRefusal);
/// assert!(!has_source);
/// assert!(rendered.contains(StorageIdentifier::Redb.name()));
/// assert!(rendered.contains(StorageTableId::CiphertextIndex.name()));
/// assert!(rendered.contains(RedbTableInvariantViolation::ObligatedHoldingEvictionRefused.name()));
/// ```
#[derive(Debug, PartialEq, Eq)]
pub enum RedbStorageError {
    /// Upstream [`crate::declaration`] error preserved unchanged inside a uniquely owned `Box`.
    Declaration(Box<RedbStorageDeclarationError>),
    /// Upstream [`storage_port::declaration`] error preserved unchanged inside a uniquely owned `Box`.
    StorageDeclaration(Box<StorageDeclarationError>),
    /// Upstream [`filesystem_port::declaration`] error preserved unchanged inside a uniquely owned `Box`.
    FilesystemDeclaration(Box<FilesystemDeclarationError>),
    /// Inner [`filesystem_port::error`] (`ScopedFilesystem`) error preserved unchanged inside a uniquely owned `Box`.
    Filesystem(Box<FilesystemError>),
    /// Holder-scoped least-authority refusal when an operation targets a store root outside the admitted declaration scope.
    StoreRootOutOfScope {
        /// Out-of-scope `ST-02` store root targeted by the refused operation.
        store_root: StorageRootIdentifier,
    },
    /// Adapter-enforced table framing, compare-and-swap, budget-domain, retention, or `XA-03@v2` error-persistence refusal.
    TableInvariant {
        /// Target transactional storage table identifier.
        table_id: StorageTableId,
        /// Closed table-invariant violation classification.
        violation: RedbTableInvariantViolation,
    },
    /// Checkpoint verification mismatch, absent checkpoint target, or schema migration precondition refusal prior to mutation.
    CheckpointPrecondition {
        /// Store root targeted by the refused checkpoint or migration operation.
        store_root: StorageRootIdentifier,
        /// Closed checkpoint or additive schema-migration operation kind.
        operation_kind: StorageCheckpointOperationKind,
    },
    /// Operational call deadline exceeded during pre-write setup, in-flight commit sync, or post-settlement completion.
    CallDeadlineExceeded {
        /// Store root targeted by the timed-out operation.
        store_root: StorageRootIdentifier,
        /// Commit-lifecycle phase at which the operational deadline elapsed.
        phase: RedbCommitPhase,
        /// Declared operational call deadline ceiling in milliseconds.
        deadline_millis: u64,
    },
    /// Vendor-confined `redb` engine failure translated into closed stage, kind, and commit-phase identifiers.
    Engine {
        /// Store root targeted by the failed `redb` operation.
        store_root: StorageRootIdentifier,
        /// Closed `redb` engine lifecycle stage where failure occurred.
        stage: RedbEngineFailureStage,
        /// Closed vendor-confined `redb` failure classification.
        kind: RedbEngineFailureKind,
        /// Commit-lifecycle phase governing pre-custody vs. post-custody disposition.
        phase: RedbCommitPhase,
    },
}

/// Move-only constructor parameters for [`RedbStorageFailure::try_new`] (`!Clone`, `!Copy`, `Send + Sync + 'static`, `XA-03@v2`, `XA-04@v4`).
#[derive(Debug, PartialEq, Eq)]
pub struct RedbStorageFailureParams {
    /// Uniquely owned adapter member error.
    pub error: RedbStorageError,
    /// Move-only bounded unconsumed single-use inputs preserved for pre-custody recovery.
    pub unconsumed_inputs: StorageUnconsumedInputs,
}

/// Move-only dismantled parts returned by [`RedbStorageFailure::into_parts`] and [`RedbStorageFailureConstructionError::into_parts`] (`!Clone`, `!Copy`, `Send + Sync + 'static`, `XA-03@v2`, `XA-04@v4`).
#[derive(Debug, PartialEq, Eq)]
pub struct RedbStorageFailureParts {
    /// Uniquely owned adapter member error.
    pub error: RedbStorageError,
    /// Move-only bounded unconsumed single-use inputs preserved by move.
    pub unconsumed_inputs: StorageUnconsumedInputs,
}

/// Move-only recovery-preserving construction error raised when [`RedbStorageFailure::try_new`] receives non-empty [`StorageUnconsumedInputs`] paired with a post-custody [`RedbStorageError`] (`!Clone`, `!Copy`, `Send + Sync + 'static`, `XA-04@v4`).
#[derive(Debug, PartialEq, Eq)]
pub struct RedbStorageFailureConstructionError {
    pub(super) disposition: StorageDisposition,
    pub(super) error: RedbStorageError,
    pub(super) unconsumed_inputs: StorageUnconsumedInputs,
}

/// Two-arm construction outcome returned by [`RedbStorageFailure::try_new`].
pub type RedbStorageFailureTryNewReturn =
    Result<RedbStorageFailure, RedbStorageFailureConstructionError>;

/// Move-only single-use recovery envelope pairing [`RedbStorageError`] with [`StorageUnconsumedInputs`] while enforcing pre-custody recovery eligibility by construction (`!Clone`, `!Copy`, `Send + Sync + 'static`, `XA-03@v2`, `XA-04@v4`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, XA-04@v4, BRANCH-FAILURE-WITHOUT-UNCONSUMED-INPUTS, BRANCH-LIFT-PRE-CUSTODY-MEMBER-WITH-RECOVERY
/// // Contract: RedbStorageFailure::without_unconsumed_inputs binds empty unconsumed inputs and lift_redb_storage_error lifts it into StorageError with member_id Redb and intact downcast recovery.
/// // Arrange: a StoreRootOutOfScope failure constructed via without_unconsumed_inputs and LiftRedbStorageErrorParams with None context.
/// // Act: inspect has_unconsumed_inputs(), lift via lift_redb_storage_error(), and downcast the member source on the resulting StorageError.
/// // Assert: has_unconsumed_inputs() is false, lifted disposition is ValueRefusal, member_id is Some(StorageIdentifier::Redb), and downcast recovers the exact StoreRootOutOfScope error.
/// use adapter_storage_redb::error::{
///     LiftRedbStorageErrorDeps, LiftRedbStorageErrorParams, LiftRedbStorageErrorPayload,
///     RedbStorageError, RedbStorageFailure, lift_redb_storage_error,
/// };
/// use storage_port::declaration::{StorageIdentifier, StorageRootIdentifier};
/// use storage_port::error::StorageDisposition;
///
/// // Arrange
/// let failure = RedbStorageFailure::without_unconsumed_inputs(
///     RedbStorageError::StoreRootOutOfScope {
///         store_root: StorageRootIdentifier::Temporary,
///     },
/// );
///
/// // Act
/// let had_inputs = failure.has_unconsumed_inputs();
/// let lifted = lift_redb_storage_error(
///     &LiftRedbStorageErrorDeps {},
///     LiftRedbStorageErrorParams { context: None },
///     LiftRedbStorageErrorPayload { failure },
/// );
/// let recovered = lifted.downcast_member_source::<RedbStorageError>();
///
/// // Assert
/// assert!(!had_inputs);
/// assert_eq!(lifted.disposition(), StorageDisposition::ValueRefusal);
/// assert_eq!(lifted.member_id(), Some(StorageIdentifier::Redb));
/// assert_eq!(
///     recovered,
///     Some(&RedbStorageError::StoreRootOutOfScope {
///         store_root: StorageRootIdentifier::Temporary,
///     })
/// );
/// assert!(!lifted.has_unconsumed_single_use_inputs());
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct RedbStorageFailure {
    pub(super) error: RedbStorageError,
    pub(super) unconsumed_inputs: StorageUnconsumedInputs,
}

/// Fieldless dependency struct for [`super::lift_redb_storage_error`], preserving the four-slot standalone signature with zero collaborator handles (`XA-03@v2`, `XA-04@v4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LiftRedbStorageErrorDeps {}

/// Parameter struct for [`super::lift_redb_storage_error`] carrying optional [`StorageFailureContext`] (`XA-03@v2`, `XA-04@v4`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiftRedbStorageErrorParams {
    /// Optional concrete-independent failure attribution context (omitting `member_id` so member attribution resides solely on `StorageErrorCause::MemberSource`).
    pub context: Option<StorageFailureContext>,
}

/// Move-only payload struct for [`super::lift_redb_storage_error`] carrying [`RedbStorageFailure`] (`!Clone`, `!Copy`, `Send + Sync + 'static`, `XA-03@v2`, `XA-04@v4`).
#[derive(Debug, PartialEq, Eq)]
pub struct LiftRedbStorageErrorPayload {
    /// Move-only adapter failure and unconsumed single-use input recovery envelope.
    pub failure: RedbStorageFailure,
}

/// Total return type for [`super::lift_redb_storage_error`].
pub type LiftRedbStorageErrorReturn = StorageError;

/// Four-slot standalone function signature for [`super::lift_redb_storage_error`].
pub type LiftRedbStorageErrorFn = fn(
    &LiftRedbStorageErrorDeps,
    LiftRedbStorageErrorParams,
    LiftRedbStorageErrorPayload,
) -> LiftRedbStorageErrorReturn;
