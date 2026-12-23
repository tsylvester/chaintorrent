//! Closed error-identifier `ALL` slices, canonical lowercase snake-case spellings, nonzero `u8` wire codes, boundary admissions, [`OsIoFailureKind::from_io_error_kind`], and [`OsFilesystemErrorAdmissionError`] formatting for [`super`].

use super::interface::{
    InternalOsErrorIdentifierAdmissionReturn, OsFilesystemErrorAdmissionError,
    OsFilesystemErrorDomain, OsFilesystemErrorDomainAdmissionReturn, OsFilesystemFailureKind,
    OsFilesystemFailureKindAdmissionReturn, OsFilesystemPhase, OsFilesystemPhaseAdmissionReturn,
    OsIoFailureKind, OsIoFailureKindAdmissionReturn, OsPermissionViolationKind,
    OsPermissionViolationKindAdmissionReturn,
};

fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: OsFilesystemErrorDomain,
    name: &str,
) -> InternalOsErrorIdentifierAdmissionReturn<T> {
    for &candidate in all {
        if name_fn(candidate) == name {
            return Ok(candidate);
        }
    }
    Err(OsFilesystemErrorAdmissionError::UnrecognizedName {
        domain,
        unrecognized_name: name.to_owned(),
    })
}

fn admit_by_wire_code<T: Copy>(
    all: &[T],
    wire_fn: fn(T) -> u8,
    domain: OsFilesystemErrorDomain,
    wire_code: u8,
) -> InternalOsErrorIdentifierAdmissionReturn<T> {
    for &candidate in all {
        if wire_fn(candidate) == wire_code {
            return Ok(candidate);
        }
    }
    Err(OsFilesystemErrorAdmissionError::InvalidWireCode { domain, wire_code })
}

impl OsFilesystemErrorDomain {
    /// Complete ordered array of all five [`OsFilesystemErrorDomain`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 5] = [
        Self::Domain,
        Self::Phase,
        Self::IoFailureKind,
        Self::PermissionViolationKind,
        Self::FailureKind,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this error domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Phase => "phase",
            Self::IoFailureKind => "io_failure_kind",
            Self::PermissionViolationKind => "permission_violation_kind",
            Self::FailureKind => "failure_kind",
        }
    }

    /// Admits boundary text into [`OsFilesystemErrorDomain`].
    pub fn try_from_name(name: &str) -> OsFilesystemErrorDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, Self::Domain, name)
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=5_u8`) for this error domain.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::Phase => 2_u8,
            Self::IoFailureKind => 3_u8,
            Self::PermissionViolationKind => 4_u8,
            Self::FailureKind => 5_u8,
        }
    }

    /// Admits a boundary `u8` wire code into [`OsFilesystemErrorDomain`].
    pub fn try_from_wire_code(wire_code: u8) -> OsFilesystemErrorDomainAdmissionReturn {
        admit_by_wire_code(&Self::ALL, Self::wire_code, Self::Domain, wire_code)
    }
}

impl TryFrom<&str> for OsFilesystemErrorDomain {
    type Error = OsFilesystemErrorAdmissionError;

    fn try_from(value: &str) -> OsFilesystemErrorDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for OsFilesystemErrorDomain {
    type Error = OsFilesystemErrorAdmissionError;

    fn try_from(value: u8) -> OsFilesystemErrorDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl OsFilesystemPhase {
    /// Complete ordered array of all thirteen [`OsFilesystemPhase`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 13] = [
        Self::PathResolution,
        Self::DirectoryCreation,
        Self::PermissionVerification,
        Self::EntryRead,
        Self::StagingWrite,
        Self::StagingSync,
        Self::ProvisionalBackup,
        Self::AtomicRename,
        Self::ParentDirectorySync,
        Self::BackupRetirement,
        Self::ProvisionalRollback,
        Self::EntryRemoval,
        Self::DeadlineEnforcement,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this adapter lifecycle phase.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PathResolution => "path_resolution",
            Self::DirectoryCreation => "directory_creation",
            Self::PermissionVerification => "permission_verification",
            Self::EntryRead => "entry_read",
            Self::StagingWrite => "staging_write",
            Self::StagingSync => "staging_sync",
            Self::ProvisionalBackup => "provisional_backup",
            Self::AtomicRename => "atomic_rename",
            Self::ParentDirectorySync => "parent_directory_sync",
            Self::BackupRetirement => "backup_retirement",
            Self::ProvisionalRollback => "provisional_rollback",
            Self::EntryRemoval => "entry_removal",
            Self::DeadlineEnforcement => "deadline_enforcement",
        }
    }

    /// Admits boundary text into [`OsFilesystemPhase`].
    pub fn try_from_name(name: &str) -> OsFilesystemPhaseAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, OsFilesystemErrorDomain::Phase, name)
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=13_u8`) for this adapter lifecycle phase.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PathResolution => 1_u8,
            Self::DirectoryCreation => 2_u8,
            Self::PermissionVerification => 3_u8,
            Self::EntryRead => 4_u8,
            Self::StagingWrite => 5_u8,
            Self::StagingSync => 6_u8,
            Self::ProvisionalBackup => 7_u8,
            Self::AtomicRename => 8_u8,
            Self::ParentDirectorySync => 9_u8,
            Self::BackupRetirement => 10_u8,
            Self::ProvisionalRollback => 11_u8,
            Self::EntryRemoval => 12_u8,
            Self::DeadlineEnforcement => 13_u8,
        }
    }

    /// Admits a boundary `u8` wire code into [`OsFilesystemPhase`].
    pub fn try_from_wire_code(wire_code: u8) -> OsFilesystemPhaseAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            OsFilesystemErrorDomain::Phase,
            wire_code,
        )
    }
}

impl TryFrom<&str> for OsFilesystemPhase {
    type Error = OsFilesystemErrorAdmissionError;

    fn try_from(value: &str) -> OsFilesystemPhaseAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for OsFilesystemPhase {
    type Error = OsFilesystemErrorAdmissionError;

    fn try_from(value: u8) -> OsFilesystemPhaseAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

const KNOWN_STD_IO_ERROR_KINDS: [(std::io::ErrorKind, OsIoFailureKind); 18] = [
    (std::io::ErrorKind::NotFound, OsIoFailureKind::NotFound),
    (
        std::io::ErrorKind::PermissionDenied,
        OsIoFailureKind::PermissionDenied,
    ),
    (
        std::io::ErrorKind::AlreadyExists,
        OsIoFailureKind::AlreadyExists,
    ),
    (
        std::io::ErrorKind::InvalidInput,
        OsIoFailureKind::InvalidInput,
    ),
    (
        std::io::ErrorKind::InvalidData,
        OsIoFailureKind::InvalidData,
    ),
    (std::io::ErrorKind::TimedOut, OsIoFailureKind::TimedOut),
    (
        std::io::ErrorKind::Interrupted,
        OsIoFailureKind::Interrupted,
    ),
    (std::io::ErrorKind::WouldBlock, OsIoFailureKind::WouldBlock),
    (std::io::ErrorKind::WriteZero, OsIoFailureKind::WriteZero),
    (
        std::io::ErrorKind::UnexpectedEof,
        OsIoFailureKind::UnexpectedEof,
    ),
    (
        std::io::ErrorKind::StorageFull,
        OsIoFailureKind::StorageFull,
    ),
    (
        std::io::ErrorKind::ReadOnlyFilesystem,
        OsIoFailureKind::ReadOnlyFilesystem,
    ),
    (
        std::io::ErrorKind::NotADirectory,
        OsIoFailureKind::NotADirectory,
    ),
    (
        std::io::ErrorKind::IsADirectory,
        OsIoFailureKind::IsADirectory,
    ),
    (
        std::io::ErrorKind::DirectoryNotEmpty,
        OsIoFailureKind::DirectoryNotEmpty,
    ),
    (
        std::io::ErrorKind::CrossesDevices,
        OsIoFailureKind::CrossesDevices,
    ),
    (
        std::io::ErrorKind::InvalidFilename,
        OsIoFailureKind::InvalidFilename,
    ),
    (
        std::io::ErrorKind::Unsupported,
        OsIoFailureKind::Unsupported,
    ),
];

impl OsIoFailureKind {
    /// Complete ordered array of all nineteen [`OsIoFailureKind`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 19] = [
        Self::NotFound,
        Self::PermissionDenied,
        Self::AlreadyExists,
        Self::InvalidInput,
        Self::InvalidData,
        Self::TimedOut,
        Self::Interrupted,
        Self::WouldBlock,
        Self::WriteZero,
        Self::UnexpectedEof,
        Self::StorageFull,
        Self::ReadOnlyFilesystem,
        Self::NotADirectory,
        Self::IsADirectory,
        Self::DirectoryNotEmpty,
        Self::CrossesDevices,
        Self::InvalidFilename,
        Self::Unsupported,
        Self::Other,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this confined OS I/O failure kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NotFound => "not_found",
            Self::PermissionDenied => "permission_denied",
            Self::AlreadyExists => "already_exists",
            Self::InvalidInput => "invalid_input",
            Self::InvalidData => "invalid_data",
            Self::TimedOut => "timed_out",
            Self::Interrupted => "interrupted",
            Self::WouldBlock => "would_block",
            Self::WriteZero => "write_zero",
            Self::UnexpectedEof => "unexpected_eof",
            Self::StorageFull => "storage_full",
            Self::ReadOnlyFilesystem => "read_only_filesystem",
            Self::NotADirectory => "not_a_directory",
            Self::IsADirectory => "is_a_directory",
            Self::DirectoryNotEmpty => "directory_not_empty",
            Self::CrossesDevices => "crosses_devices",
            Self::InvalidFilename => "invalid_filename",
            Self::Unsupported => "unsupported",
            Self::Other => "other",
        }
    }

    /// Admits boundary text into [`OsIoFailureKind`].
    pub fn try_from_name(name: &str) -> OsIoFailureKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            OsFilesystemErrorDomain::IoFailureKind,
            name,
        )
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=19_u8`) for this confined OS I/O failure kind.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::NotFound => 1_u8,
            Self::PermissionDenied => 2_u8,
            Self::AlreadyExists => 3_u8,
            Self::InvalidInput => 4_u8,
            Self::InvalidData => 5_u8,
            Self::TimedOut => 6_u8,
            Self::Interrupted => 7_u8,
            Self::WouldBlock => 8_u8,
            Self::WriteZero => 9_u8,
            Self::UnexpectedEof => 10_u8,
            Self::StorageFull => 11_u8,
            Self::ReadOnlyFilesystem => 12_u8,
            Self::NotADirectory => 13_u8,
            Self::IsADirectory => 14_u8,
            Self::DirectoryNotEmpty => 15_u8,
            Self::CrossesDevices => 16_u8,
            Self::InvalidFilename => 17_u8,
            Self::Unsupported => 18_u8,
            Self::Other => 19_u8,
        }
    }

    /// Admits a boundary `u8` wire code into [`OsIoFailureKind`].
    pub fn try_from_wire_code(wire_code: u8) -> OsIoFailureKindAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            OsFilesystemErrorDomain::IoFailureKind,
            wire_code,
        )
    }

    /// Confines Rust's `#[non_exhaustive]` [`std::io::ErrorKind`] into a totally ordered closed [`OsIoFailureKind`] via exact equality comparison without wildcard `match` arms.
    #[must_use]
    pub fn from_io_error_kind(kind: std::io::ErrorKind) -> Self {
        for &(known_kind, mapped) in &KNOWN_STD_IO_ERROR_KINDS {
            if kind == known_kind {
                return mapped;
            }
        }
        Self::Other
    }
}

impl TryFrom<&str> for OsIoFailureKind {
    type Error = OsFilesystemErrorAdmissionError;

    fn try_from(value: &str) -> OsIoFailureKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for OsIoFailureKind {
    type Error = OsFilesystemErrorAdmissionError;

    fn try_from(value: u8) -> OsIoFailureKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl OsPermissionViolationKind {
    /// Complete ordered array of all five [`OsPermissionViolationKind`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 5] = [
        Self::ForeignPrincipalOwner,
        Self::OverPermissiveAccessMode,
        Self::ImmutableWriteSealMissing,
        Self::AclEnforcementUnsupported,
        Self::PermissionApplicationDenied,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this permission-violation kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ForeignPrincipalOwner => "foreign_principal_owner",
            Self::OverPermissiveAccessMode => "over_permissive_access_mode",
            Self::ImmutableWriteSealMissing => "immutable_write_seal_missing",
            Self::AclEnforcementUnsupported => "acl_enforcement_unsupported",
            Self::PermissionApplicationDenied => "permission_application_denied",
        }
    }

    /// Admits boundary text into [`OsPermissionViolationKind`].
    pub fn try_from_name(name: &str) -> OsPermissionViolationKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            OsFilesystemErrorDomain::PermissionViolationKind,
            name,
        )
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=5_u8`) for this permission-violation kind.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ForeignPrincipalOwner => 1_u8,
            Self::OverPermissiveAccessMode => 2_u8,
            Self::ImmutableWriteSealMissing => 3_u8,
            Self::AclEnforcementUnsupported => 4_u8,
            Self::PermissionApplicationDenied => 5_u8,
        }
    }

    /// Admits a boundary `u8` wire code into [`OsPermissionViolationKind`].
    pub fn try_from_wire_code(wire_code: u8) -> OsPermissionViolationKindAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            OsFilesystemErrorDomain::PermissionViolationKind,
            wire_code,
        )
    }
}

impl TryFrom<&str> for OsPermissionViolationKind {
    type Error = OsFilesystemErrorAdmissionError;

    fn try_from(value: &str) -> OsPermissionViolationKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for OsPermissionViolationKind {
    type Error = OsFilesystemErrorAdmissionError;

    fn try_from(value: u8) -> OsPermissionViolationKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl OsFilesystemFailureKind {
    /// Complete ordered array of all twenty-two [`OsFilesystemFailureKind`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 22] = [
        Self::IoOperation,
        Self::PermissionPosture,
        Self::SymlinkOrReparsePoint,
        Self::UnexpectedEntryKind,
        Self::RootConfinementEscape,
        Self::CrossVolumeStagingMove,
        Self::HolderScopeMismatch,
        Self::WritePayloadExceedsMaxIo,
        Self::ReadEntryExceedsMaxIo,
        Self::MerkleCommitmentMismatch,
        Self::MissingTargetEntry,
        Self::IdempotentTargetContentMismatch,
        Self::MissingProvisionalBackup,
        Self::MissingStagingArtifact,
        Self::ResumeByteLengthMismatch,
        Self::CallDeadlineExceeded,
        Self::BlockingTaskJoin,
        Self::Declaration,
        Self::Port,
        Self::SecretWrapper,
        Self::SingleUseWrapper,
        Self::IdempotencyPrimitive,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this adapter failure kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::IoOperation => "io_operation",
            Self::PermissionPosture => "permission_posture",
            Self::SymlinkOrReparsePoint => "symlink_or_reparse_point",
            Self::UnexpectedEntryKind => "unexpected_entry_kind",
            Self::RootConfinementEscape => "root_confinement_escape",
            Self::CrossVolumeStagingMove => "cross_volume_staging_move",
            Self::HolderScopeMismatch => "holder_scope_mismatch",
            Self::WritePayloadExceedsMaxIo => "write_payload_exceeds_max_io",
            Self::ReadEntryExceedsMaxIo => "read_entry_exceeds_max_io",
            Self::MerkleCommitmentMismatch => "merkle_commitment_mismatch",
            Self::MissingTargetEntry => "missing_target_entry",
            Self::IdempotentTargetContentMismatch => "idempotent_target_content_mismatch",
            Self::MissingProvisionalBackup => "missing_provisional_backup",
            Self::MissingStagingArtifact => "missing_staging_artifact",
            Self::ResumeByteLengthMismatch => "resume_byte_length_mismatch",
            Self::CallDeadlineExceeded => "call_deadline_exceeded",
            Self::BlockingTaskJoin => "blocking_task_join",
            Self::Declaration => "declaration",
            Self::Port => "port",
            Self::SecretWrapper => "secret_wrapper",
            Self::SingleUseWrapper => "single_use_wrapper",
            Self::IdempotencyPrimitive => "idempotency_primitive",
        }
    }

    /// Admits boundary text into [`OsFilesystemFailureKind`].
    pub fn try_from_name(name: &str) -> OsFilesystemFailureKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            OsFilesystemErrorDomain::FailureKind,
            name,
        )
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=22_u8`) for this adapter failure kind.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::IoOperation => 1_u8,
            Self::PermissionPosture => 2_u8,
            Self::SymlinkOrReparsePoint => 3_u8,
            Self::UnexpectedEntryKind => 4_u8,
            Self::RootConfinementEscape => 5_u8,
            Self::CrossVolumeStagingMove => 6_u8,
            Self::HolderScopeMismatch => 7_u8,
            Self::WritePayloadExceedsMaxIo => 8_u8,
            Self::ReadEntryExceedsMaxIo => 9_u8,
            Self::MerkleCommitmentMismatch => 10_u8,
            Self::MissingTargetEntry => 11_u8,
            Self::IdempotentTargetContentMismatch => 12_u8,
            Self::MissingProvisionalBackup => 13_u8,
            Self::MissingStagingArtifact => 14_u8,
            Self::ResumeByteLengthMismatch => 15_u8,
            Self::CallDeadlineExceeded => 16_u8,
            Self::BlockingTaskJoin => 17_u8,
            Self::Declaration => 18_u8,
            Self::Port => 19_u8,
            Self::SecretWrapper => 20_u8,
            Self::SingleUseWrapper => 21_u8,
            Self::IdempotencyPrimitive => 22_u8,
        }
    }

    /// Admits a boundary `u8` wire code into [`OsFilesystemFailureKind`].
    pub fn try_from_wire_code(wire_code: u8) -> OsFilesystemFailureKindAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            OsFilesystemErrorDomain::FailureKind,
            wire_code,
        )
    }
}

impl TryFrom<&str> for OsFilesystemFailureKind {
    type Error = OsFilesystemErrorAdmissionError;

    fn try_from(value: &str) -> OsFilesystemFailureKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for OsFilesystemFailureKind {
    type Error = OsFilesystemErrorAdmissionError;

    fn try_from(value: u8) -> OsFilesystemFailureKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
