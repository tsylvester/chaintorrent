//! Closed identifier `ALL` slices, total snake-case `name`, nonzero `wire_code`, and boundary `try_from_name` / `try_from_wire_code` / `TryFrom` admissions for [`super`].

use super::interface::{
    ContentAddressedArtifactKind, ContentAddressedArtifactKindPortAdmissionReturn,
    FilesystemMissingEntryPolicy, FilesystemMissingEntryPolicyPortAdmissionReturn,
    FilesystemPortDomain, FilesystemPortDomainPortAdmissionReturn, FilesystemPortError,
    InternalPortIdentifierAdmissionReturn, StagingArtifactRole,
    StagingArtifactRolePortAdmissionReturn,
};

pub(super) fn admit_port_identifier_by_name<T: Copy>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    domain: FilesystemPortDomain,
    candidate: &str,
) -> InternalPortIdentifierAdmissionReturn<T> {
    for &variant in all {
        if name_of(variant) == candidate {
            return Ok(variant);
        }
    }
    Err(FilesystemPortError::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

pub(super) fn admit_port_identifier_by_wire_code<T: Copy>(
    all: &[T],
    code_of: fn(T) -> u8,
    domain: FilesystemPortDomain,
    wire_code: u8,
) -> InternalPortIdentifierAdmissionReturn<T> {
    for &variant in all {
        if code_of(variant) == wire_code {
            return Ok(variant);
        }
    }
    Err(FilesystemPortError::UnknownWireCode { domain, wire_code })
}

impl FilesystemPortDomain {
    /// Complete ordered slice of all eight closed [`FilesystemPortDomain`] variants (`1_u8..=8_u8`).
    pub const ALL: [Self; 8] = [
        Self::Domain,
        Self::ContentAddressedArtifactKind,
        Self::StagingArtifactRole,
        Self::MissingEntryPolicy,
        Self::CompensableRollbackMode,
        Self::EntryKind,
        Self::AtomicWriteSettlement,
        Self::ProvisionalBackupOutcome,
    ];

    /// Total canonical lowercase snake-case spelling for this closed domain identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::ContentAddressedArtifactKind => "content_addressed_artifact_kind",
            Self::StagingArtifactRole => "staging_artifact_role",
            Self::MissingEntryPolicy => "missing_entry_policy",
            Self::CompensableRollbackMode => "compensable_rollback_mode",
            Self::EntryKind => "entry_kind",
            Self::AtomicWriteSettlement => "atomic_write_settlement",
            Self::ProvisionalBackupOutcome => "provisional_backup_outcome",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=8_u8`) for this domain identifier.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::ContentAddressedArtifactKind => 2_u8,
            Self::StagingArtifactRole => 3_u8,
            Self::MissingEntryPolicy => 4_u8,
            Self::CompensableRollbackMode => 5_u8,
            Self::EntryKind => 6_u8,
            Self::AtomicWriteSettlement => 7_u8,
            Self::ProvisionalBackupOutcome => 8_u8,
        }
    }

    /// Admits boundary text into its owning [`FilesystemPortDomain`] variant.
    pub fn try_from_name(name: &str) -> FilesystemPortDomainPortAdmissionReturn {
        admit_port_identifier_by_name(&Self::ALL, Self::name, Self::Domain, name)
    }

    /// Admits a boundary `u8` wire code into its owning [`FilesystemPortDomain`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> FilesystemPortDomainPortAdmissionReturn {
        admit_port_identifier_by_wire_code(&Self::ALL, Self::wire_code, Self::Domain, wire_code)
    }
}

impl TryFrom<&str> for FilesystemPortDomain {
    type Error = FilesystemPortError;

    fn try_from(value: &str) -> FilesystemPortDomainPortAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FilesystemPortDomain {
    type Error = FilesystemPortError;

    fn try_from(value: u8) -> FilesystemPortDomainPortAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ContentAddressedArtifactKind {
    /// Complete ordered slice of all closed [`ContentAddressedArtifactKind`] variants (`1_u8..=2_u8`).
    pub const ALL: [Self; 2] = [Self::PrimaryArtifact, Self::MerkleOutboard];

    /// Total canonical lowercase snake-case spelling for this artifact kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PrimaryArtifact => "primary_artifact",
            Self::MerkleOutboard => "merkle_outboard",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8`, `2_u8`) for this artifact kind.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PrimaryArtifact => 1_u8,
            Self::MerkleOutboard => 2_u8,
        }
    }

    /// Admits boundary text into its owning [`ContentAddressedArtifactKind`] variant.
    pub fn try_from_name(name: &str) -> ContentAddressedArtifactKindPortAdmissionReturn {
        admit_port_identifier_by_name(
            &Self::ALL,
            Self::name,
            FilesystemPortDomain::ContentAddressedArtifactKind,
            name,
        )
    }

    /// Admits a boundary `u8` wire code into its owning [`ContentAddressedArtifactKind`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> ContentAddressedArtifactKindPortAdmissionReturn {
        admit_port_identifier_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            FilesystemPortDomain::ContentAddressedArtifactKind,
            wire_code,
        )
    }
}

impl TryFrom<&str> for ContentAddressedArtifactKind {
    type Error = FilesystemPortError;

    fn try_from(value: &str) -> ContentAddressedArtifactKindPortAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ContentAddressedArtifactKind {
    type Error = FilesystemPortError;

    fn try_from(value: u8) -> ContentAddressedArtifactKindPortAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl StagingArtifactRole {
    /// Complete ordered slice of all closed [`StagingArtifactRole`] variants (`1_u8..=2_u8`).
    pub const ALL: [Self; 2] = [Self::StagingTemp, Self::ProvisionalBackup];

    /// Total canonical lowercase snake-case spelling for this staging artifact role.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::StagingTemp => "staging_temp",
            Self::ProvisionalBackup => "provisional_backup",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8`, `2_u8`) for this staging artifact role.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::StagingTemp => 1_u8,
            Self::ProvisionalBackup => 2_u8,
        }
    }

    /// Admits boundary text into its owning [`StagingArtifactRole`] variant.
    pub fn try_from_name(name: &str) -> StagingArtifactRolePortAdmissionReturn {
        admit_port_identifier_by_name(
            &Self::ALL,
            Self::name,
            FilesystemPortDomain::StagingArtifactRole,
            name,
        )
    }

    /// Admits a boundary `u8` wire code into its owning [`StagingArtifactRole`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> StagingArtifactRolePortAdmissionReturn {
        admit_port_identifier_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            FilesystemPortDomain::StagingArtifactRole,
            wire_code,
        )
    }
}

impl TryFrom<&str> for StagingArtifactRole {
    type Error = FilesystemPortError;

    fn try_from(value: &str) -> StagingArtifactRolePortAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for StagingArtifactRole {
    type Error = FilesystemPortError;

    fn try_from(value: u8) -> StagingArtifactRolePortAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl FilesystemMissingEntryPolicy {
    /// Complete ordered slice of all closed [`FilesystemMissingEntryPolicy`] variants (`1_u8..=2_u8`).
    pub const ALL: [Self; 2] = [Self::ReportAbsent, Self::RefuseWhenMissing];

    /// Total canonical lowercase snake-case spelling for this missing-entry policy.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ReportAbsent => "report_absent",
            Self::RefuseWhenMissing => "refuse_when_missing",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8`, `2_u8`) for this missing-entry policy.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ReportAbsent => 1_u8,
            Self::RefuseWhenMissing => 2_u8,
        }
    }

    /// Admits boundary text into its owning [`FilesystemMissingEntryPolicy`] variant.
    pub fn try_from_name(name: &str) -> FilesystemMissingEntryPolicyPortAdmissionReturn {
        admit_port_identifier_by_name(
            &Self::ALL,
            Self::name,
            FilesystemPortDomain::MissingEntryPolicy,
            name,
        )
    }

    /// Admits a boundary `u8` wire code into its owning [`FilesystemMissingEntryPolicy`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> FilesystemMissingEntryPolicyPortAdmissionReturn {
        admit_port_identifier_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            FilesystemPortDomain::MissingEntryPolicy,
            wire_code,
        )
    }
}

impl TryFrom<&str> for FilesystemMissingEntryPolicy {
    type Error = FilesystemPortError;

    fn try_from(value: &str) -> FilesystemMissingEntryPolicyPortAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FilesystemMissingEntryPolicy {
    type Error = FilesystemPortError;

    fn try_from(value: u8) -> FilesystemMissingEntryPolicyPortAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
