//! Public member identity constant, closed OS error identifiers, confined failure detail, disposition-narrowed recovery sum, and uniquely owned [`OsFilesystemError`] types for [`super`].

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use filesystem_port::declaration::{
    FilesystemDeclarationError, FilesystemHolderScope, FilesystemIdentifier,
    FilesystemOperationKind, FilesystemPathFormKind, PrincipalPermissionFormDescriptor,
};
use filesystem_port::error::{
    FilesystemPostCustodyDisposition, FilesystemPreCustodyDisposition, FilesystemRecoveredInputs,
    FilesystemStageErrorContext,
};
use filesystem_port::port::{
    CompensableRollbackMode, FilesystemEntryKind, FilesystemPortError, StagingArtifactRole,
};

use crate::declaration::{
    OS_FILESYSTEM_INNER_FAMILY_SELECTION_COUNT, OS_FILESYSTEM_MEMBER_IDENTIFIER,
};

/// Fixed adapter member identity bound to every [`OsFilesystemError`] instance ([`FilesystemIdentifier::Os`]).
pub const OS_FILESYSTEM_ERROR_MEMBER_IDENTIFIER: FilesystemIdentifier =
    OS_FILESYSTEM_MEMBER_IDENTIFIER;

const _: () = assert!(OS_FILESYSTEM_INNER_FAMILY_SELECTION_COUNT == 0);

pub(super) use super::interface_identifiers::InternalOsErrorIdentifierAdmissionReturn;
pub use super::interface_identifiers::{
    OsFilesystemErrorAdmissionError, OsFilesystemErrorDomain,
    OsFilesystemErrorDomainAdmissionReturn, OsFilesystemFailureKind,
    OsFilesystemFailureKindAdmissionReturn, OsFilesystemPhase, OsFilesystemPhaseAdmissionReturn,
    OsIoFailureKind, OsIoFailureKindAdmissionReturn, OsPermissionViolationKind,
    OsPermissionViolationKindAdmissionReturn,
};

/// Borrowed confinement boundary parameters consumed by [`OsFilesystemFailureDetail::from_io_error`] so [`std::io::Error`] never enters owned error fields.
#[derive(Debug)]
pub struct OsIoFailureParams<'a> {
    /// Adapter lifecycle phase in which the OS I/O error occurred.
    pub phase: OsFilesystemPhase,
    /// Borrowed operating-system I/O error confined immediately to [`OsIoFailureKind`] and optional `i32` code.
    pub io_error: &'a std::io::Error,
}

/// Secret-free, uniquely owned adapter failure detail in exact 1-to-1 bijection with [`OsFilesystemFailureKind`], preserving upstream typed errors via [`OsFilesystemFailureDetail::source_error`].
///
/// # Examples
///
/// ```
/// // Covers: SI-05@v2, PR-04@v2, BRANCH-DETAIL-FROM-IO-ERROR, BRANCH-DETAIL-KIND-PROJECTION, BRANCH-DETAIL-SOURCE-ERROR-LOCAL, BRANCH-DETAIL-SOURCE-ERROR-UPSTREAM, BRANCH-DETAIL-AND-ADMISSION-ERROR-DISPLAY-SECRET-FREE
/// // Contract: OsFilesystemFailureDetail confines std::io::Error into IoOperation with source_error() == None, preserves upstream errors intact via source_error(), and renders secret-free Display text.
/// // Arrange: a std::io::Error carrying raw path text "/secret/path" and an upstream SecretWrapperError::EmptyDigestKey.
/// // Act: construct IoOperation via from_io_error and SecretWrapper detail, then inspect kind(), source_error(), and Display.
/// // Assert: io_detail equals IoOperation { phase: EntryRead, io_kind: NotFound, optional_raw_os_error: None }, projects OsFilesystemFailureKind::IoOperation, returns None from source_error(), and renders "entry_read" and "not_found" while omitting "/secret/path"; upstream_detail projects OsFilesystemFailureKind::SecretWrapper and downcasts source_error() to &SecretWrapperError::EmptyDigestKey.
/// use adapter_filesystem_os::error::{
///     OsFilesystemFailureDetail, OsFilesystemFailureKind, OsFilesystemPhase, OsIoFailureKind,
///     OsIoFailureParams,
/// };
/// use boundary_wrappers::secret_wrapper::SecretWrapperError;
///
/// // Arrange
/// let raw_io = std::io::Error::new(std::io::ErrorKind::NotFound, "/secret/path/file.bin");
/// let io_detail = OsFilesystemFailureDetail::from_io_error(OsIoFailureParams {
///     phase: OsFilesystemPhase::EntryRead,
///     io_error: &raw_io,
/// });
/// let upstream_detail =
///     OsFilesystemFailureDetail::SecretWrapper(SecretWrapperError::EmptyDigestKey);
///
/// // Act
/// let io_text = io_detail.to_string();
/// let upstream_source = upstream_detail
///     .source_error()
///     .and_then(|err| err.downcast_ref::<SecretWrapperError>());
///
/// // Assert
/// assert_eq!(
///     io_detail,
///     OsFilesystemFailureDetail::IoOperation {
///         phase: OsFilesystemPhase::EntryRead,
///         io_kind: OsIoFailureKind::NotFound,
///         optional_raw_os_error: None,
///     }
/// );
/// assert_eq!(io_detail.kind(), OsFilesystemFailureKind::IoOperation);
/// assert!(io_detail.source_error().is_none());
/// assert!(!io_text.contains("/secret/path"));
/// assert!(io_text.contains("entry_read"));
/// assert!(io_text.contains("not_found"));
/// assert_eq!(upstream_detail.kind(), OsFilesystemFailureKind::SecretWrapper);
/// assert_eq!(upstream_source, Some(&SecretWrapperError::EmptyDigestKey));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OsFilesystemFailureDetail {
    /// Confined OS I/O operation failure with zero raw [`std::io::Error`] or path text retained.
    IoOperation {
        /// Adapter lifecycle phase where the OS I/O failure occurred.
        phase: OsFilesystemPhase,
        /// Closed OS I/O failure kind classification.
        io_kind: OsIoFailureKind,
        /// Optional raw operating-system numeric error code (`errno` / Win32 error code).
        optional_raw_os_error: Option<i32>,
    },
    /// `SI-05` principal-permission or `PR-04` immutable write-seal refusal.
    PermissionPosture {
        /// Declared principal-permission form descriptor that failed verification or application.
        permission_form: PrincipalPermissionFormDescriptor,
        /// Closed permission-violation classification.
        violation: OsPermissionViolationKind,
    },
    /// Symlink or Windows reparse point encountered inside a holder-scoped path (`SI-05`).
    SymlinkOrReparsePoint {
        /// Closed path form kind under traversal.
        path_form_kind: FilesystemPathFormKind,
        /// Adapter lifecycle phase detecting the symlink or reparse point.
        phase: OsFilesystemPhase,
    },
    /// Observed filesystem entry kind disagreed with expected directory or regular-file kind.
    UnexpectedEntryKind {
        /// Expected verified filesystem entry kind.
        expected_kind: FilesystemEntryKind,
        /// Adapter lifecycle phase observing the entry-kind mismatch.
        phase: OsFilesystemPhase,
    },
    /// Resolved path escaped the holder-scoped root directory (`SI-05`).
    RootConfinementEscape {
        /// Closed path form kind whose resolution attempted escape.
        path_form_kind: FilesystemPathFormKind,
        /// Adapter lifecycle phase detecting the confinement escape.
        phase: OsFilesystemPhase,
    },
    /// Same-volume `{holder_root}/tmp/` staging rename crossed volumes (`PR-04`).
    CrossVolumeStagingMove {
        /// Adapter lifecycle phase observing the cross-volume rename refusal.
        phase: OsFilesystemPhase,
    },
    /// Invocation holder scope disagreed with this adapter instance's fixed holder scope (`SI-05`).
    HolderScopeMismatch {
        /// Fixed holder scope owned by this adapter instance.
        adapter_scope: FilesystemHolderScope,
        /// Conflicting holder scope requested by the invocation.
        requested_scope: FilesystemHolderScope,
    },
    /// Write payload exceeded this adapter's admitted `max_io_bytes` ceiling.
    WritePayloadExceedsMaxIo {
        /// Actual write payload length in bytes.
        actual_bytes: u64,
        /// Admitted maximum I/O ceiling in bytes.
        max_io_bytes: u64,
    },
    /// Read target entry exceeded this adapter's admitted `max_io_bytes` ceiling.
    ReadEntryExceedsMaxIo {
        /// Observed entry byte length.
        actual_bytes: u64,
        /// Admitted maximum I/O ceiling in bytes.
        max_io_bytes: u64,
    },
    /// Computed content Merkle commitment disagreed with the required verified root (`PR-04`).
    MerkleCommitmentMismatch {
        /// Closed path form kind whose content failed Merkle commitment verification.
        path_form_kind: FilesystemPathFormKind,
    },
    /// Required committed target entry was absent under `RefuseWhenMissing`.
    MissingTargetEntry {
        /// Closed path form kind of the missing committed entry.
        path_form_kind: FilesystemPathFormKind,
    },
    /// Already-committed target bytes disagreed with the `CreateOrIdempotentMatch` write payload.
    IdempotentTargetContentMismatch {
        /// Closed path form kind of the divergent existing entry.
        path_form_kind: FilesystemPathFormKind,
    },
    /// Required `{holder_root}/tmp/<key>.bak` backup snapshot was missing during rollback.
    MissingProvisionalBackup {
        /// Rollback mode requiring the provisional backup snapshot.
        rollback_mode: CompensableRollbackMode,
    },
    /// Required `{holder_root}/tmp/` staging artifact was missing during resume or cleanup.
    MissingStagingArtifact {
        /// Closed staging artifact role (`.tmp` or `.bak`) that was missing.
        artifact_role: StagingArtifactRole,
    },
    /// Staged `.tmp` resume byte length disagreed with the expected byte length.
    ResumeByteLengthMismatch {
        /// Declared expected byte length on `ResumeByKey`.
        expected_bytes: u64,
        /// Actual staged `.tmp` byte length observed on disk.
        actual_bytes: u64,
    },
    /// Process-boundary operational call deadline expired before completion.
    CallDeadlineExceeded {
        /// Configured operational call deadline in milliseconds.
        deadline_millis: u64,
        /// Adapter lifecycle phase active when the deadline elapsed.
        phase: OsFilesystemPhase,
    },
    /// Offloaded blocking filesystem task failed to join cleanly.
    BlockingTaskJoin {
        /// Adapter lifecycle phase executed inside the failed blocking task.
        phase: OsFilesystemPhase,
    },
    /// Upstream [`FilesystemDeclarationError`] preserved intact for `Error::source`.
    Declaration(FilesystemDeclarationError),
    /// Upstream [`FilesystemPortError`] preserved intact for `Error::source`.
    Port(FilesystemPortError),
    /// Upstream [`SecretWrapperError`] preserved intact for `Error::source`.
    SecretWrapper(SecretWrapperError),
    /// Upstream [`SingleUseWrapperError`] preserved intact for `Error::source`.
    SingleUseWrapper(SingleUseWrapperError),
    /// Upstream [`IdempotencyPrimitiveError`] preserved intact for `Error::source`.
    IdempotencyPrimitive(IdempotencyPrimitiveError),
}

/// Move-only disposition-narrowed recovery sum making recovered single-use or secret wrappers structurally unrepresentable on post-custody failures (`!Clone`, `!Copy`, `Send + Sync + 'static`).
#[derive(Debug, PartialEq, Eq)]
pub enum OsFilesystemTypedDisposition {
    /// Pre-custody `ValueRefusal` or `PreEffectFailure` optionally preserving unconsumed single-use and custody-secret wrappers.
    PreCustody {
        /// Narrowed pre-custody disposition (`ValueRefusal` or `PreEffectFailure`).
        disposition: FilesystemPreCustodyDisposition,
        /// Optional unconsumed pre-custody wrappers moved out intact to the caller.
        optional_recovered_inputs: Option<FilesystemRecoveredInputs>,
    },
    /// Post-custody `SettledPostEffectFailure` or `AmbiguousInFlightFailure` carrying zero recoverable inputs by construction.
    SettledOrInFlight {
        /// Narrowed post-custody disposition (`SettledPostEffect` or `AmbiguousInFlight`).
        disposition: FilesystemPostCustodyDisposition,
    },
}

/// Move-only infallible constructor parameters for [`OsFilesystemError::new`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
#[derive(Debug, PartialEq, Eq)]
pub struct OsFilesystemErrorNewParams {
    /// Least-authority holder scope confining the failed operation (`SI-05`).
    pub holder_scope: FilesystemHolderScope,
    /// Closed operation identifier classifying the failed stage operation.
    pub operation_kind: FilesystemOperationKind,
    /// Disposition-narrowed pre-custody recovery sum enforcing recovery invariants by construction.
    pub typed_disposition: OsFilesystemTypedDisposition,
    /// Secret-free confined OS, permission, commitment, or upstream-preserving failure detail.
    pub detail: OsFilesystemFailureDetail,
}

/// Parameters consumed by [`OsFilesystemError::into_filesystem_error`] to lift this member error into [`filesystem_port::error::FilesystemError`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OsFilesystemErrorWrapParams {
    /// Validated non-secret stage context attached to the outer [`filesystem_port::error::FilesystemError`].
    pub stage_context: FilesystemStageErrorContext,
}

/// Move-only consuming decomposition returned by [`OsFilesystemError::into_parts`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
#[derive(Debug, PartialEq, Eq)]
pub struct OsFilesystemErrorDecomposedParts {
    /// Member error preserving `member_identifier`, `holder_scope`, `operation_kind`, disposition, and `detail` with `optional_recovered_inputs` cleared to `None`.
    pub error_without_recovered_inputs: OsFilesystemError,
    /// Extracted optional pre-custody [`FilesystemRecoveredInputs`].
    pub optional_recovered_inputs: Option<FilesystemRecoveredInputs>,
}

/// Private heap-allocated state owned uniquely behind [`OsFilesystemError`]'s `Box` so `OsFilesystemError` stays pointer-sized.
pub(super) struct OsFilesystemErrorState {
    /// Fixed adapter member identity (`OS_FILESYSTEM_ERROR_MEMBER_IDENTIFIER`).
    pub(super) member_identifier: FilesystemIdentifier,
    /// Least-authority holder scope confining the failed operation.
    pub(super) holder_scope: FilesystemHolderScope,
    /// Closed operation identifier classifying the failed stage operation.
    pub(super) operation_kind: FilesystemOperationKind,
    /// Disposition-narrowed recovery sum enforcing pre-custody recovery invariants by construction.
    pub(super) typed_disposition: OsFilesystemTypedDisposition,
    /// Secret-free confined OS, permission, commitment, or upstream-preserving failure detail.
    pub(super) detail: OsFilesystemFailureDetail,
}

/// Uniquely owned, pointer-sized (`std::mem::size_of::<OsFilesystemError>() == std::mem::size_of::<usize>()`), thread-safe (`Send + Sync + 'static`, zero `Arc` or `Rc`), secret-free adapter member error preserving unconsumed single-use and custody-secret wrappers while confining OS I/O and permission failures (`SI-05`, `PR-04`).
///
/// # Examples
///
/// ```
/// // Covers: SI-05@v2, PR-04@v2, BRANCH-TYPED-DISPOSITION-PRE-CUSTODY, BRANCH-ERROR-NEW-AND-INSPECTORS@v2, BRANCH-ERROR-INTO-FILESYSTEM-ERROR-PRE-CUSTODY, BRANCH-ERROR-DEBUG-DISPLAY-AND-EQUALITY
/// // Contract: OsFilesystemError::new returns a pointer-sized error binding OS_FILESYSTEM_ERROR_MEMBER_IDENTIFIER, renders secret-free Debug/Display, and into_filesystem_error lifts recovered inputs onto FilesystemError while keeping OsFilesystemError downcastable by reference.
/// // Arrange: an OsFilesystemError with PreCustody ValueRefusal carrying a custody SecretWrapper containing "SECRET_CUSTODY_MARKER" and a PermissionPosture detail.
/// // Act: inspect size_of::<OsFilesystemError>() and accessors, format Debug and Display, and lift into FilesystemError via into_filesystem_error.
/// // Assert: size_of::<OsFilesystemError>() equals size_of::<usize>() (< 128), accessors match, Debug/Display omit "SECRET_CUSTODY_MARKER", downcast_member_source_ref::<OsFilesystemError>() recovers the expected member error without inputs, and into_recovered_inputs() returns the intact SecretWrapper.
/// use adapter_filesystem_os::error::{
///     OS_FILESYSTEM_ERROR_MEMBER_IDENTIFIER, OsFilesystemError, OsFilesystemErrorNewParams,
///     OsFilesystemErrorWrapParams, OsFilesystemFailureDetail, OsFilesystemFailureKind,
///     OsFilesystemTypedDisposition, OsPermissionViolationKind,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use filesystem_port::declaration::{
///     FilesystemHolderScope, FilesystemOperationKind, PrincipalPermissionFormDescriptor,
/// };
/// use filesystem_port::error::{
///     FilesystemDisposition, FilesystemIdentityHolderScope, FilesystemMutatingOperationKind,
///     FilesystemNonEmptyStageRecovery, FilesystemPreCustodyDisposition, FilesystemRecoveredInputs,
///     FilesystemStageErrorContext, FilesystemStageErrorContextNewParams,
///     FilesystemStageOperationContext, FilesystemStageRecoveredInputsParams,
///     FilesystemStageScopeContext,
/// };
///
/// // Arrange
/// let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::WrappingKey {
///         declared_byte_length: 21,
///     },
///     secret_bytes: b"SECRET_CUSTODY_MARKER".to_vec(),
/// }).expect("21-byte wrapping key is valid");
/// let recovered = FilesystemRecoveredInputs::from_stage_inputs(
///     FilesystemStageRecoveredInputsParams {
///         recovery: FilesystemNonEmptyStageRecovery::CustodySecret {
///             custody_secret_payload: secret,
///         },
///     },
/// );
/// let detail = OsFilesystemFailureDetail::PermissionPosture {
///     permission_form: PrincipalPermissionFormDescriptor::FileReadWrite,
///     violation: OsPermissionViolationKind::OverPermissiveAccessMode,
/// };
/// let member_error = OsFilesystemError::new(OsFilesystemErrorNewParams {
///     holder_scope: FilesystemHolderScope::CustodyKeyringStore,
///     operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
///     typed_disposition: OsFilesystemTypedDisposition::PreCustody {
///         disposition: FilesystemPreCustodyDisposition::ValueRefusal,
///         optional_recovered_inputs: Some(recovered),
///     },
///     detail: detail.clone(),
/// });
/// let expected_downcast = OsFilesystemError::new(OsFilesystemErrorNewParams {
///     holder_scope: FilesystemHolderScope::CustodyKeyringStore,
///     operation_kind: FilesystemOperationKind::AtomicTempThenRenameWrite,
///     typed_disposition: OsFilesystemTypedDisposition::PreCustody {
///         disposition: FilesystemPreCustodyDisposition::ValueRefusal,
///         optional_recovered_inputs: None,
///     },
///     detail,
/// });
/// let stage_context = FilesystemStageErrorContext::new(FilesystemStageErrorContextNewParams {
///     scope: FilesystemStageScopeContext::IdentityPartitioned {
///         holder_scope: FilesystemIdentityHolderScope::CustodyKeyring,
///         optional_principal_id: None,
///     },
///     operation: FilesystemStageOperationContext::UnkeyedMutation {
///         operation_kind: FilesystemMutatingOperationKind::AtomicTempThenRenameWrite,
///     },
///     optional_member_identifier: Some(OS_FILESYSTEM_ERROR_MEMBER_IDENTIFIER),
/// });
///
/// // Act
/// let error_size = std::mem::size_of::<OsFilesystemError>();
/// let debug_text = format!("{member_error:?}");
/// let display_text = format!("{member_error}");
/// let member_id = member_error.member_identifier();
/// let failure_kind = member_error.failure_kind();
/// let family_error = member_error.into_filesystem_error(OsFilesystemErrorWrapParams {
///     stage_context,
/// });
/// let downcast = family_error.downcast_member_source_ref::<OsFilesystemError>();
///
/// // Assert
/// assert_eq!(error_size, std::mem::size_of::<usize>());
/// assert!(error_size < 128);
/// assert_eq!(member_id, OS_FILESYSTEM_ERROR_MEMBER_IDENTIFIER);
/// assert_eq!(failure_kind, OsFilesystemFailureKind::PermissionPosture);
/// assert!(!debug_text.contains("SECRET_CUSTODY_MARKER"));
/// assert!(!display_text.contains("SECRET_CUSTODY_MARKER"));
/// assert_eq!(family_error.disposition(), FilesystemDisposition::ValueRefusal);
/// assert_eq!(downcast, Some(&expected_downcast));
/// let extracted = family_error
///     .into_recovered_inputs()
///     .expect("lifted PreCustody error preserves custody secret");
/// assert!(extracted.has_custody_secret_payload());
/// ```
pub struct OsFilesystemError {
    pub(super) state: Box<OsFilesystemErrorState>,
}

const _: () = assert!(std::mem::size_of::<OsFilesystemError>() == std::mem::size_of::<usize>());
const _: () = assert!(std::mem::size_of::<OsFilesystemError>() < 128);
