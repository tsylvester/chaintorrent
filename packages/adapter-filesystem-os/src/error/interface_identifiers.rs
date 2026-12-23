//! Closed error-domain, lifecycle-phase, confined-I/O, permission-violation, and failure-kind identifiers plus [`OsFilesystemErrorAdmissionError`] for [`super`].

/// Internal generic two-arm return alias for closed-set boundary name and wire-code admissions.
pub(super) type InternalOsErrorIdentifierAdmissionReturn<T> =
    Result<T, OsFilesystemErrorAdmissionError>;

/// Closed identifier naming every closed-set error identifier domain in [`super`] for typed boundary refusals.
///
/// # Examples
///
/// ```
/// // Covers: SI-05@v2, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE, BRANCH-CLOSED-SET-ORDER
/// // Contract: OsFilesystemErrorDomain round-trips canonical names and nonzero wire codes in strictly ascending order and refuses unknown names or zero codes.
/// // Arrange: OsFilesystemErrorDomain::ALL slice, unknown name "unknown", and zero wire code 0_u8.
/// // Act: round-trip every variant in ALL via try_from_name(name()) and try_from_wire_code(wire_code()), and evaluate try_from_name("unknown") and try_from_wire_code(0_u8).
/// // Assert: ALL has 5 variants in strictly ascending Ord and wire_code order, every variant round-trips by name and wire code, unknown name yields UnrecognizedName, and 0_u8 yields InvalidWireCode.
/// use adapter_filesystem_os::error::{
///     OsFilesystemErrorAdmissionError, OsFilesystemErrorDomain,
/// };
///
/// // Arrange
/// let all = OsFilesystemErrorDomain::ALL;
///
/// // Act
/// let round_tripped: Result<Vec<(OsFilesystemErrorDomain, OsFilesystemErrorDomain)>, OsFilesystemErrorAdmissionError> = all
///     .iter()
///     .map(|&variant| {
///         Ok((
///             OsFilesystemErrorDomain::try_from_name(variant.name())?,
///             OsFilesystemErrorDomain::try_from_wire_code(variant.wire_code())?,
///         ))
///     })
///     .collect();
/// let round_tripped = round_tripped?;
/// let bad_name = OsFilesystemErrorDomain::try_from_name("unknown");
/// let bad_code = OsFilesystemErrorDomain::try_from_wire_code(0_u8);
///
/// // Assert
/// assert_eq!(all.len(), 5);
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1] && pair[0].wire_code() < pair[1].wire_code()));
/// assert!(all
///     .iter()
///     .zip(round_tripped.iter())
///     .all(|(&variant, &(by_name, by_code))| by_name == variant && by_code == variant));
/// assert_eq!(
///     bad_name,
///     Err(OsFilesystemErrorAdmissionError::UnrecognizedName {
///         domain: OsFilesystemErrorDomain::Domain,
///         unrecognized_name: String::from("unknown"),
///     })
/// );
/// assert_eq!(
///     bad_code,
///     Err(OsFilesystemErrorAdmissionError::InvalidWireCode {
///         domain: OsFilesystemErrorDomain::Domain,
///         wire_code: 0_u8,
///     })
/// );
/// Ok::<(), OsFilesystemErrorAdmissionError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OsFilesystemErrorDomain {
    /// Error domain identifier set itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Adapter lifecycle phase identifier set (`"phase"`, wire code `2_u8`).
    Phase,
    /// Confined OS I/O failure kind identifier set (`"io_failure_kind"`, wire code `3_u8`).
    IoFailureKind,
    /// Principal-permission violation kind identifier set (`"permission_violation_kind"`, wire code `4_u8`).
    PermissionViolationKind,
    /// Adapter failure-kind projection identifier set (`"failure_kind"`, wire code `5_u8`).
    FailureKind,
}

/// Two-arm boundary admission return type for [`OsFilesystemErrorDomain`].
pub type OsFilesystemErrorDomainAdmissionReturn =
    Result<OsFilesystemErrorDomain, OsFilesystemErrorAdmissionError>;

/// Closed identifier naming the exact adapter lifecycle phase where an OS I/O, confinement, or deadline failure occurred (`SI-05`, `PR-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OsFilesystemPhase {
    /// Holder-scoped target path resolution and traversal confinement (`"path_resolution"`, wire code `1_u8`).
    PathResolution,
    /// Holder-scoped directory creation (`"directory_creation"`, wire code `2_u8`).
    DirectoryCreation,
    /// Intended-principal ownership and access-mode verification (`"permission_verification"`, wire code `3_u8`).
    PermissionVerification,
    /// Committed entry read and size-bound enforcement (`"entry_read"`, wire code `4_u8`).
    EntryRead,
    /// Same-volume `{holder_root}/tmp/` `.tmp` staging write (`"staging_write"`, wire code `5_u8`).
    StagingWrite,
    /// Same-volume `.tmp` staging file sync before rename (`"staging_sync"`, wire code `6_u8`).
    StagingSync,
    /// Pre-swap `.bak` provisional backup capture (`"provisional_backup"`, wire code `7_u8`).
    ProvisionalBackup,
    /// Same-volume atomic temp-then-rename commit (`"atomic_rename"`, wire code `8_u8`).
    AtomicRename,
    /// Parent directory fsync committing rename durability (`"parent_directory_sync"`, wire code `9_u8`).
    ParentDirectorySync,
    /// Finalizer retirement of `{holder_root}/tmp/<key>.bak` (`"backup_retirement"`, wire code `10_u8`).
    BackupRetirement,
    /// Compensation rollback restoring `.bak` or removing newly created target (`"provisional_rollback"`, wire code `11_u8`).
    ProvisionalRollback,
    /// Holder-scoped entry removal (`"entry_removal"`, wire code `12_u8`).
    EntryRemoval,
    /// Process-boundary operational call-deadline enforcement (`"deadline_enforcement"`, wire code `13_u8`).
    DeadlineEnforcement,
}

/// Two-arm boundary admission return type for [`OsFilesystemPhase`].
pub type OsFilesystemPhaseAdmissionReturn =
    Result<OsFilesystemPhase, OsFilesystemErrorAdmissionError>;

/// Closed, totally ordered classification confining Rust's `#[non_exhaustive]` [`std::io::ErrorKind`] at the OS process boundary.
///
/// # Examples
///
/// ```
/// // Covers: SI-05@v2, PR-04@v2, BRANCH-IO-KIND-KNOWN-CLASSIFICATION, BRANCH-IO-KIND-OTHER-FALLBACK
/// // Contract: OsIoFailureKind::from_io_error_kind confines named std::io::ErrorKind categories to closed variants and maps Other or unclassified kinds to OsIoFailureKind::Other.
/// // Arrange: std::io::ErrorKind::PermissionDenied, std::io::ErrorKind::CrossesDevices, and std::io::ErrorKind::BrokenPipe.
/// // Act: classify each std::io::ErrorKind via OsIoFailureKind::from_io_error_kind.
/// // Assert: named kinds map to PermissionDenied and CrossesDevices, while unclassified BrokenPipe maps to Other.
/// use adapter_filesystem_os::error::OsIoFailureKind;
///
/// // Arrange
/// let denied = std::io::ErrorKind::PermissionDenied;
/// let cross_dev = std::io::ErrorKind::CrossesDevices;
/// let unclassified = std::io::ErrorKind::BrokenPipe;
///
/// // Act
/// let mapped_denied = OsIoFailureKind::from_io_error_kind(denied);
/// let mapped_cross = OsIoFailureKind::from_io_error_kind(cross_dev);
/// let mapped_other = OsIoFailureKind::from_io_error_kind(unclassified);
///
/// // Assert
/// assert_eq!(mapped_denied, OsIoFailureKind::PermissionDenied);
/// assert_eq!(mapped_cross, OsIoFailureKind::CrossesDevices);
/// assert_eq!(mapped_other, OsIoFailureKind::Other);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OsIoFailureKind {
    /// Entry not found (`"not_found"`, wire code `1_u8`).
    NotFound,
    /// Operating-system permission denied (`"permission_denied"`, wire code `2_u8`).
    PermissionDenied,
    /// Entry already exists (`"already_exists"`, wire code `3_u8`).
    AlreadyExists,
    /// Invalid operating-system parameter (`"invalid_input"`, wire code `4_u8`).
    InvalidInput,
    /// Malformed or invalid data observed during I/O (`"invalid_data"`, wire code `5_u8`).
    InvalidData,
    /// Operating-system call timed out (`"timed_out"`, wire code `6_u8`).
    TimedOut,
    /// Operating-system call interrupted (`"interrupted"`, wire code `7_u8`).
    Interrupted,
    /// Non-blocking operation would block (`"would_block"`, wire code `8_u8`).
    WouldBlock,
    /// Write returned zero bytes (`"write_zero"`, wire code `9_u8`).
    WriteZero,
    /// Unexpected end of file (`"unexpected_eof"`, wire code `10_u8`).
    UnexpectedEof,
    /// Underlying volume storage full (`"storage_full"`, wire code `11_u8`).
    StorageFull,
    /// Underlying filesystem mounted read-only (`"read_only_filesystem"`, wire code `12_u8`).
    ReadOnlyFilesystem,
    /// Expected directory component was not a directory (`"not_a_directory"`, wire code `13_u8`).
    NotADirectory,
    /// Expected non-directory entry was a directory (`"is_a_directory"`, wire code `14_u8`).
    IsADirectory,
    /// Directory was not empty (`"directory_not_empty"`, wire code `15_u8`).
    DirectoryNotEmpty,
    /// Rename or link crossed mount points or volumes (`"crosses_devices"`, wire code `16_u8`).
    CrossesDevices,
    /// Filename rejected by underlying OS filesystem (`"invalid_filename"`, wire code `17_u8`).
    InvalidFilename,
    /// Requested OS operation unsupported on host platform (`"unsupported"`, wire code `18_u8`).
    Unsupported,
    /// Other or unclassified `std::io::ErrorKind` (`"other"`, wire code `19_u8`).
    Other,
}

/// Two-arm boundary admission return type for [`OsIoFailureKind`].
pub type OsIoFailureKindAdmissionReturn = Result<OsIoFailureKind, OsFilesystemErrorAdmissionError>;

/// Closed identifier classifying `SI-05` principal-only permission and `PR-04` immutable write-seal refusals without exposing POSIX mode integers or Windows ACL handles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OsPermissionViolationKind {
    /// Entry owner differed from the intended holder principal (`"foreign_principal_owner"`, wire code `1_u8`).
    ForeignPrincipalOwner,
    /// Entry granted group, other, or broad ACL access beyond the declared posture (`"over_permissive_access_mode"`, wire code `2_u8`).
    OverPermissiveAccessMode,
    /// Immutable content-addressed file lacked its read-only write seal (`"immutable_write_seal_missing"`, wire code `3_u8`).
    ImmutableWriteSealMissing,
    /// Host platform or filesystem could not enforce the required principal ACL posture (`"acl_enforcement_unsupported"`, wire code `4_u8`).
    AclEnforcementUnsupported,
    /// Operating system refused applying the declared permission posture (`"permission_application_denied"`, wire code `5_u8`).
    PermissionApplicationDenied,
}

/// Two-arm boundary admission return type for [`OsPermissionViolationKind`].
pub type OsPermissionViolationKindAdmissionReturn =
    Result<OsPermissionViolationKind, OsFilesystemErrorAdmissionError>;

/// Closed unit discriminant projecting [`super::OsFilesystemFailureDetail`] onto secret-free diagnostic and instrumentation identifiers (`1_u8..=22_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OsFilesystemFailureKind {
    /// Confined operating-system I/O operation failure (`"io_operation"`, wire code `1_u8`).
    IoOperation,
    /// `SI-05` principal-permission or `PR-04` immutable write-seal posture violation (`"permission_posture"`, wire code `2_u8`).
    PermissionPosture,
    /// Refused symlink or Windows reparse point (`"symlink_or_reparse_point"`, wire code `3_u8`).
    SymlinkOrReparsePoint,
    /// Observed filesystem entry kind disagreed with expected directory or regular-file kind (`"unexpected_entry_kind"`, wire code `4_u8`).
    UnexpectedEntryKind,
    /// Resolved path escaped the holder-scoped root directory (`"root_confinement_escape"`, wire code `5_u8`).
    RootConfinementEscape,
    /// Atomic staging rename crossed volumes or mount boundaries (`"cross_volume_staging_move"`, wire code `6_u8`).
    CrossVolumeStagingMove,
    /// Request holder scope disagreed with this adapter's fixed holder scope (`"holder_scope_mismatch"`, wire code `7_u8`).
    HolderScopeMismatch,
    /// Write payload exceeded the adapter's admitted `max_io_bytes` ceiling (`"write_payload_exceeds_max_io"`, wire code `8_u8`).
    WritePayloadExceedsMaxIo,
    /// Committed entry byte length exceeded the adapter's admitted `max_io_bytes` ceiling (`"read_entry_exceeds_max_io"`, wire code `9_u8`).
    ReadEntryExceedsMaxIo,
    /// Computed content Merkle commitment disagreed with the required root (`"merkle_commitment_mismatch"`, wire code `10_u8`).
    MerkleCommitmentMismatch,
    /// Required committed target entry was absent (`"missing_target_entry"`, wire code `11_u8`).
    MissingTargetEntry,
    /// Existing target bytes disagreed with the idempotent write payload (`"idempotent_target_content_mismatch"`, wire code `12_u8`).
    IdempotentTargetContentMismatch,
    /// Required `{holder_root}/tmp/<key>.bak` provisional backup was missing during rollback (`"missing_provisional_backup"`, wire code `13_u8`).
    MissingProvisionalBackup,
    /// Required `{holder_root}/tmp/` `.tmp` or `.bak` staging artifact was missing (`"missing_staging_artifact"`, wire code `14_u8`).
    MissingStagingArtifact,
    /// Staged resume byte length disagreed with the declared expected byte length (`"resume_byte_length_mismatch"`, wire code `15_u8`).
    ResumeByteLengthMismatch,
    /// Process-boundary operational call deadline expired (`"call_deadline_exceeded"`, wire code `16_u8`).
    CallDeadlineExceeded,
    /// Offloaded blocking filesystem task failed to join cleanly (`"blocking_task_join"`, wire code `17_u8`).
    BlockingTaskJoin,
    /// Upstream [`filesystem_port::declaration::FilesystemDeclarationError`] preserved unchanged (`"declaration"`, wire code `18_u8`).
    Declaration,
    /// Upstream [`filesystem_port::port::FilesystemPortError`] preserved unchanged (`"port"`, wire code `19_u8`).
    Port,
    /// Upstream [`boundary_wrappers::secret_wrapper::SecretWrapperError`] preserved unchanged (`"secret_wrapper"`, wire code `20_u8`).
    SecretWrapper,
    /// Upstream [`boundary_wrappers::single_use_wrapper::SingleUseWrapperError`] preserved unchanged (`"single_use_wrapper"`, wire code `21_u8`).
    SingleUseWrapper,
    /// Upstream [`boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError`] preserved unchanged (`"idempotency_primitive"`, wire code `22_u8`).
    IdempotencyPrimitive,
}

/// Two-arm boundary admission return type for [`OsFilesystemFailureKind`].
pub type OsFilesystemFailureKindAdmissionReturn =
    Result<OsFilesystemFailureKind, OsFilesystemErrorAdmissionError>;

/// Secret-free boundary identifier admission error for closed-set enums in [`super`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OsFilesystemErrorAdmissionError {
    /// Boundary text matched no closed variant spelling in `domain`.
    UnrecognizedName {
        /// Target closed-set error identifier domain.
        domain: OsFilesystemErrorDomain,
        /// Unrecognized boundary text rejected fail-closed.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code was `0_u8` or exceeded the highest declared code in `domain`.
    InvalidWireCode {
        /// Target closed-set error identifier domain.
        domain: OsFilesystemErrorDomain,
        /// Rejected zero or out-of-range wire code.
        wire_code: u8,
    },
}
