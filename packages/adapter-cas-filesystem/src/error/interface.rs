//! Public closed-set identifiers, member error cause, constructor parameter structs, invariant-violation error, uniquely owned [`FilesystemCasError`], and recovery split types for [`super`].

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use cas_port::declaration::{CasOperationKind, CasReadOnlyOperationKind};
use cas_port::error::{
    CasDisposition, CasIrreversibleOperationTarget, CasPostCustodyDisposition,
    CasPreEffectDisposition,
};
use cas_port::port::CasPortValidationError;
use filesystem_port::error::FilesystemError;
use hashing_port::error::HashingError;
use idempotency_store_port::error::IdempotencyStoreError;
use storage_port::error::StorageError;

/// Two-arm boundary construction return alias for [`FilesystemCasError::try_new`].
pub type FilesystemCasErrorTryNewReturn =
    Result<FilesystemCasError, FilesystemCasErrorConstructorError>;

/// Closed unit classification identifier naming every arm of [`FilesystemCasErrorCause`].
///
/// # Examples
///
/// ```
/// // Covers: PR-04, XA-04, BRANCH-CLOSED-SET-ORDER, BRANCH-CLOSED-IDENTIFIER-SPELLING-AND-DISPLAY
/// // Contract: FilesystemCasErrorCauseKind::ALL is strictly ascending in Ord and maps every variant to its canonical lowercase snake-case name and Display text.
/// // Arrange: FilesystemCasErrorCauseKind::ALL.
/// // Act: project name() and Display output for each variant.
/// // Assert: all 7 variants appear in strictly ascending Ord order with matching canonical spellings.
/// use adapter_cas_filesystem::error::FilesystemCasErrorCauseKind;
///
/// // Arrange
/// let all = FilesystemCasErrorCauseKind::ALL;
///
/// // Act
/// let names: Vec<&'static str> = all.iter().map(|kind| kind.name()).collect();
/// let displayed: Vec<String> = all.iter().map(ToString::to_string).collect();
///
/// // Assert
/// assert_eq!(
///     names,
///     vec![
///         "filesystem",
///         "idempotency_store",
///         "hashing",
///         "storage",
///         "port_validation",
///         "secret_material_forbidden",
///         "boundary_failure",
///     ]
/// );
/// assert_eq!(displayed, names);
/// for pair in all.windows(2) {
///     assert!(pair[0] < pair[1]);
/// }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemCasErrorCauseKind {
    /// Inner `filesystem-port` family error (`"filesystem"`).
    Filesystem,
    /// Inner `idempotency-store-port` family error (`"idempotency_store"`).
    IdempotencyStore,
    /// Inner `hashing-port` family error (`"hashing"`).
    Hashing,
    /// Inner `storage-port` family error (`"storage"`).
    Storage,
    /// Inner `cas-port::port` receipt or policy validation error (`"port_validation"`).
    PortValidation,
    /// Refused secret material carrying a closed [`SecretFormDescriptor`] (`"secret_material_forbidden"`).
    SecretMaterialForbidden,
    /// Secret-free adapter-local `PR-04`, `PR-05`, `PR-06`, or deadline boundary classification (`"boundary_failure"`).
    BoundaryFailure,
}

/// Closed unit classification identifier naming every adapter-local `PR-04`, `PR-05`, `PR-06`, or deadline boundary failure in [`super`].
///
/// # Examples
///
/// ```
/// // Covers: PR-04, PR-05, PR-06, XA-04, BRANCH-CLOSED-SET-ORDER, BRANCH-CLOSED-IDENTIFIER-SPELLING-AND-DISPLAY
/// // Contract: FilesystemCasBoundaryFailureKind::ALL is strictly ascending in Ord and maps every variant to its canonical lowercase snake-case name and Display text.
/// // Arrange: FilesystemCasBoundaryFailureKind::ALL.
/// // Act: project name() and Display output for each variant.
/// // Assert: all 10 variants appear in strictly ascending Ord order with matching canonical spellings.
/// use adapter_cas_filesystem::error::FilesystemCasBoundaryFailureKind;
///
/// // Arrange
/// let all = FilesystemCasBoundaryFailureKind::ALL;
///
/// // Act
/// let names: Vec<&'static str> = all.iter().map(|kind| kind.name()).collect();
/// let displayed: Vec<String> = all.iter().map(ToString::to_string).collect();
///
/// // Assert
/// assert_eq!(
///     names,
///     vec![
///         "symlink_detected",
///         "incomplete_staged_stream",
///         "tarball_ceiling_exceeded",
///         "merkle_root_mismatch",
///         "plaintext_quota_exhausted",
///         "non_reauthorizable_eviction_blocked",
///         "live_project_pin_violation",
///         "local_artifact_absent",
///         "call_deadline_expired",
///         "provisional_commit_not_finalized",
///     ]
/// );
/// assert_eq!(displayed, names);
/// for pair in all.windows(2) {
///     assert!(pair[0] < pair[1]);
/// }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemCasBoundaryFailureKind {
    /// Symlink encountered inside plaintext CAS root or staged artifact (`"symlink_detected"`, `PR-04`).
    SymlinkDetected,
    /// Staged tarball stream ended without covering the declared total byte length (`"incomplete_staged_stream"`, `PR-04`).
    IncompleteStagedStream,
    /// Staged tarball exceeded the admitted per-tarball byte ceiling (`"tarball_ceiling_exceeded"`, `PR-04`).
    TarballCeilingExceeded,
    /// Computed `CT-MERKLE-512-4K-V1` root disagreed with the expected target root (`"merkle_root_mismatch"`, `PR-04`).
    MerkleRootMismatch,
    /// Bounded plaintext CAS quota could not admit the artifact without violating pinning or eviction rules (`"plaintext_quota_exhausted"`, `PR-05`).
    PlaintextQuotaExhausted,
    /// Eviction of a non-re-authorizable unpinned artifact was refused by policy (`"non_reauthorizable_eviction_blocked"`, `PR-05`).
    NonReauthorizableEvictionBlocked,
    /// Operation conflicted with an active live-project retention pin (`"live_project_pin_violation"`, `PR-05`).
    LiveProjectPinViolation,
    /// Target plaintext artifact was absent from local CAS with zero remote or auth fallback (`"local_artifact_absent"`, `PR-06`).
    LocalArtifactAbsent,
    /// Bounded process-boundary call deadline elapsed before completion (`"call_deadline_expired"`).
    CallDeadlineExpired,
    /// Provisional `Compensable` commit was not finalized before serve or retention visibility (`"provisional_commit_not_finalized"`, `PR-04`).
    ProvisionalCommitNotFinalized,
}

/// Closed seven-arm member error cause preserving every inner family error unchanged inside uniquely owned `Box<...>` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`).
#[derive(Debug, PartialEq, Eq)]
pub enum FilesystemCasErrorCause {
    /// Inner [`FilesystemError`] preserved unchanged for downcasting and inspection.
    Filesystem(Box<FilesystemError>),
    /// Inner [`IdempotencyStoreError`] preserved unchanged for downcasting and inspection.
    IdempotencyStore(Box<IdempotencyStoreError>),
    /// Inner [`HashingError`] preserved unchanged for downcasting and inspection.
    Hashing(Box<HashingError>),
    /// Inner [`StorageError`] preserved unchanged for downcasting and inspection.
    Storage(Box<StorageError>),
    /// Inner [`CasPortValidationError`] preserved unchanged for downcasting and inspection.
    PortValidation(Box<CasPortValidationError>),
    /// Secret material refused at the plaintext CAS boundary carrying only its closed [`SecretFormDescriptor`] (`PR-04`, `XA-04`).
    SecretMaterialForbidden {
        /// Closed descriptor of the refused secret form with zero raw secret bytes.
        secret_form: SecretFormDescriptor,
    },
    /// Secret-free adapter-local `PR-04`, `PR-05`, `PR-06`, or deadline boundary classification.
    BoundaryFailure {
        /// Closed adapter-local boundary failure classification.
        kind: FilesystemCasBoundaryFailureKind,
    },
}

/// Valid-by-construction parameters for [`FilesystemCasError::from_pre_effect`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub struct FilesystemCasPreEffectErrorParams {
    /// Narrowed pre-effect failure disposition (`ValueRefusal` or `PreEffectFailure`).
    pub disposition: CasPreEffectDisposition,
    /// CAS operation on which the pre-effect failure occurred.
    pub operation: CasOperationKind,
    /// Closed member error cause preserving any inner family error unchanged.
    pub cause: FilesystemCasErrorCause,
    /// Optional unconsumed [`SingleUseWrapper`] ticket returned intact by move.
    pub unconsumed_single_use_ticket: Option<SingleUseWrapper>,
}

/// Valid-by-construction parameters for [`FilesystemCasError::from_post_custody`] making post-custody errors on read-only operations and residual single-use tickets unrepresentable (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub struct FilesystemCasPostCustodyErrorParams {
    /// Narrowed post-custody failure disposition (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`).
    pub disposition: CasPostCustodyDisposition,
    /// Mutating CAS operation target.
    pub operation: CasIrreversibleOperationTarget,
    /// Closed member error cause preserving any inner family error unchanged.
    pub cause: FilesystemCasErrorCause,
}

/// Boundary constructor parameters validated by [`FilesystemCasError::try_new`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub struct FilesystemCasErrorConstructorParams {
    /// Concrete-independent CAS failure disposition.
    pub disposition: CasDisposition,
    /// CAS operation on which the failure occurred.
    pub operation: CasOperationKind,
    /// Closed member error cause preserving any inner family error unchanged.
    pub cause: FilesystemCasErrorCause,
    /// Optional unconsumed [`SingleUseWrapper`] ticket (admitted only on pre-effect dispositions).
    pub unconsumed_single_use_ticket: Option<SingleUseWrapper>,
}

/// Secret-free invariant-violation reason explaining why [`FilesystemCasError::try_new`] refused construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilesystemCasErrorInvariantViolation {
    /// Post-custody disposition was paired with a side-effect-free read-only CAS operation (`ServeHit` or `InspectCachePolicy`).
    PostCustodyOnReadOnlyOperation {
        /// Rejected post-custody disposition.
        disposition: CasPostCustodyDisposition,
        /// Read-only CAS operation that forbids post-custody dispositions.
        operation: CasReadOnlyOperationKind,
    },
    /// Unconsumed [`SingleUseWrapper`] ticket was attached to a post-custody failure.
    SingleUseTicketOnPostCustody {
        /// Rejected post-custody disposition.
        disposition: CasPostCustodyDisposition,
    },
}

/// Move-only boundary construction refusal returned by [`FilesystemCasError::try_new`] preserving any supplied [`SingleUseWrapper`] intact for move recovery (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`).
pub struct FilesystemCasErrorConstructorError {
    pub(super) reason: FilesystemCasErrorInvariantViolation,
    pub(super) unconsumed_single_use_ticket: Option<SingleUseWrapper>,
}

/// Private narrowed execution state ensuring post-custody errors never hold read-only operations or residual single-use tickets.
pub(super) enum FilesystemCasErrorState {
    PreEffect {
        disposition: CasPreEffectDisposition,
        operation: CasOperationKind,
        unconsumed_single_use_ticket: Option<SingleUseWrapper>,
    },
    PostCustody {
        disposition: CasPostCustodyDisposition,
        operation: CasIrreversibleOperationTarget,
    },
}

/// Uniquely owned thread-safe member error for `CasIdentifier::Filesystem` preserving inner `FilesystemError`, `IdempotencyStoreError`, `HashingError`, `StorageError`, and `CasPortValidationError` unchanged alongside pre-effect single-use ticket recovery (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`; `PR-04`, `PR-05`, `PR-06`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: PR-04, XA-04, BRANCH-ERROR-FROM-PRE-EFFECT, BRANCH-LIFT-INTO-CAS-ERROR-PRE-EFFECT, BRANCH-DIAGNOSTICS-SECRET-FREE
/// // Contract: FilesystemCasError::from_pre_effect builds a secret-free member error with deterministic recovery_action and into_cas_error lifts it into CasError while preserving both SingleUseWrapper move recovery and typed downcasting to &FilesystemCasError.
/// // Arrange: a pre-effect SymlinkDetected error carrying a non-secret PublicUnscoped SingleUseWrapper with marker bytes.
/// // Act: render Display, inspect recovery_action, and lift into CasError via into_cas_error().
/// // Assert: Display omits raw ticket bytes, recovery_action is DiscardStagedBytesAndRefetchVerifiedSource, CasError downcasts to &FilesystemCasError, and CasError moves out Some(SingleUseWrapper).
/// use adapter_cas_filesystem::error::{
///     FilesystemCasBoundaryFailureKind, FilesystemCasError, FilesystemCasErrorCause,
///     FilesystemCasPreEffectErrorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use cas_port::declaration::CasOperationKind;
/// use cas_port::error::{CasPreEffectDisposition, CasRecoveryAction};
///
/// // Arrange
/// let ticket = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
///         material_kind: PublicSingleUseMaterialKind::SignedIntent,
///         declared_byte_length: 16,
///     },
///     material: SingleUseMaterial::Public(b"SECRET_MARKER_01".to_vec()),
/// })?;
/// let err = FilesystemCasError::from_pre_effect(FilesystemCasPreEffectErrorParams {
///     disposition: CasPreEffectDisposition::ValueRefusal,
///     operation: CasOperationKind::CommitArtifact,
///     cause: FilesystemCasErrorCause::BoundaryFailure {
///         kind: FilesystemCasBoundaryFailureKind::SymlinkDetected,
///     },
///     unconsumed_single_use_ticket: Some(ticket),
/// });
///
/// // Act
/// let rendered = err.to_string();
/// let action = err.recovery_action();
/// let cas_err = err.into_cas_error();
/// let downcast_kind = cas_err
///     .downcast_member_source::<FilesystemCasError>()
///     .and_then(FilesystemCasError::boundary_failure_kind);
/// let recovered_ticket = cas_err.into_unconsumed_single_use_ticket();
///
/// // Assert
/// assert!(!rendered.contains("SECRET_MARKER_01"));
/// assert!(rendered.contains("symlink_detected"));
/// assert_eq!(
///     action,
///     CasRecoveryAction::DiscardStagedBytesAndRefetchVerifiedSource
/// );
/// assert_eq!(
///     downcast_kind,
///     Some(FilesystemCasBoundaryFailureKind::SymlinkDetected)
/// );
/// assert!(recovered_ticket.is_some());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct FilesystemCasError {
    pub(super) state: FilesystemCasErrorState,
    pub(super) cause: FilesystemCasErrorCause,
}

/// Consuming split returned by [`FilesystemCasError::into_recovery_split`] lifting `Option<SingleUseWrapper>` out by move while retaining `error` and its intact inner family error (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub struct FilesystemCasErrorRecoverySplit {
    /// Original [`FilesystemCasError`] with its single-use ticket moved out (`None`) and all metadata and inner errors preserved intact.
    pub error: FilesystemCasError,
    /// Moved optional unconsumed [`SingleUseWrapper`] extracted from the original error.
    pub unconsumed_single_use_ticket: Option<SingleUseWrapper>,
}
