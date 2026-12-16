//! Closed form-kind, sharding-layout, permission, persistence, and replacement identifier implementations for [`super`].

use super::identifiers::{admit_by_name, admit_by_wire_code};
use super::interface::{
    AtomicTargetReplacementPolicy, AtomicTargetReplacementPolicyAdmissionReturn,
    ContentShardingLayout, ContentShardingLayoutAdmissionReturn, FilesystemDeclarationDomain,
    FilesystemDeclarationError, FilesystemHolderScope, FilesystemPathFormKind,
    FilesystemPathFormKindAdmissionReturn, PayloadPersistenceKind,
    PayloadPersistenceKindAdmissionReturn, PrincipalPermissionFormAdmissionReturn,
    PrincipalPermissionFormDescriptor,
};

impl FilesystemPathFormKind {
    /// Complete ordered slice of all five closed [`FilesystemPathFormKind`] variants in ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 5] = [
        Self::RootDirectory,
        Self::NamedRelativeEntry,
        Self::IdentityPartitioned,
        Self::ContentAddressedMerkle,
        Self::SameVolumeStagingTemp,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this path form kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RootDirectory => "root_directory",
            Self::NamedRelativeEntry => "named_relative_entry",
            Self::IdentityPartitioned => "identity_partitioned",
            Self::ContentAddressedMerkle => "content_addressed_merkle",
            Self::SameVolumeStagingTemp => "same_volume_staging_temp",
        }
    }

    /// Admits boundary text into [`FilesystemPathFormKind`].
    pub fn try_from_name(name: &str) -> FilesystemPathFormKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            FilesystemDeclarationDomain::PathFormKind,
            name,
        )
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=5_u8`) for this path form kind.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::RootDirectory => 1_u8,
            Self::NamedRelativeEntry => 2_u8,
            Self::IdentityPartitioned => 3_u8,
            Self::ContentAddressedMerkle => 4_u8,
            Self::SameVolumeStagingTemp => 5_u8,
        }
    }

    /// Admits a boundary `u8` wire code into [`FilesystemPathFormKind`].
    pub fn try_from_wire_code(wire_code: u8) -> FilesystemPathFormKindAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            FilesystemDeclarationDomain::PathFormKind,
            wire_code,
        )
    }
}

impl TryFrom<&str> for FilesystemPathFormKind {
    type Error = FilesystemDeclarationError;

    fn try_from(value: &str) -> FilesystemPathFormKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FilesystemPathFormKind {
    type Error = FilesystemDeclarationError;

    fn try_from(value: u8) -> FilesystemPathFormKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ContentShardingLayout {
    /// Complete ordered slice of all closed [`ContentShardingLayout`] variants in ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::TwoPrefixLevels, Self::SinglePrefixTier];

    /// Returns the total canonical lowercase snake-case spelling for this sharding layout.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::TwoPrefixLevels => "two_prefix_levels",
            Self::SinglePrefixTier => "single_prefix_tier",
        }
    }

    /// Admits boundary text into [`ContentShardingLayout`].
    pub fn try_from_name(name: &str) -> ContentShardingLayoutAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            FilesystemDeclarationDomain::ContentShardingLayout,
            name,
        )
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8` or `2_u8`) for this sharding layout.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::TwoPrefixLevels => 1_u8,
            Self::SinglePrefixTier => 2_u8,
        }
    }

    /// Admits a boundary `u8` wire code into [`ContentShardingLayout`].
    pub fn try_from_wire_code(wire_code: u8) -> ContentShardingLayoutAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            FilesystemDeclarationDomain::ContentShardingLayout,
            wire_code,
        )
    }
}

impl TryFrom<&str> for ContentShardingLayout {
    type Error = FilesystemDeclarationError;

    fn try_from(value: &str) -> ContentShardingLayoutAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ContentShardingLayout {
    type Error = FilesystemDeclarationError;

    fn try_from(value: u8) -> ContentShardingLayoutAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PrincipalPermissionFormDescriptor {
    /// Complete ordered slice of all four closed [`PrincipalPermissionFormDescriptor`] variants in ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 4] = [
        Self::DirectoryExclusive,
        Self::FileReadWrite,
        Self::ImmutableReadOnlyFile,
        Self::ProjectConfigReadWrite,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this permission posture.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DirectoryExclusive => "directory_exclusive",
            Self::FileReadWrite => "file_read_write",
            Self::ImmutableReadOnlyFile => "immutable_read_only_file",
            Self::ProjectConfigReadWrite => "project_config_read_write",
        }
    }

    /// Admits boundary text into [`PrincipalPermissionFormDescriptor`].
    pub fn try_from_name(name: &str) -> PrincipalPermissionFormAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            FilesystemDeclarationDomain::PrincipalPermissionForm,
            name,
        )
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=4_u8`) for this permission posture.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::DirectoryExclusive => 1_u8,
            Self::FileReadWrite => 2_u8,
            Self::ImmutableReadOnlyFile => 3_u8,
            Self::ProjectConfigReadWrite => 4_u8,
        }
    }

    /// Admits a boundary `u8` wire code into [`PrincipalPermissionFormDescriptor`].
    pub fn try_from_wire_code(wire_code: u8) -> PrincipalPermissionFormAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            FilesystemDeclarationDomain::PrincipalPermissionForm,
            wire_code,
        )
    }

    /// Returns `true` solely on [`Self::DirectoryExclusive`] and `false` on the three file-level postures.
    #[must_use]
    pub const fn is_directory_posture(self) -> bool {
        match self {
            Self::DirectoryExclusive => true,
            Self::FileReadWrite | Self::ImmutableReadOnlyFile | Self::ProjectConfigReadWrite => {
                false
            }
        }
    }

    /// Returns `true` when this permission posture is admitted on `holder_scope` (`SI-05`).
    #[must_use]
    pub const fn is_admitted_for_holder_scope(self, holder_scope: FilesystemHolderScope) -> bool {
        match self {
            Self::DirectoryExclusive | Self::FileReadWrite | Self::ImmutableReadOnlyFile => true,
            Self::ProjectConfigReadWrite => !holder_scope.requires_strict_owner_only_principal(),
        }
    }
}

impl TryFrom<&str> for PrincipalPermissionFormDescriptor {
    type Error = FilesystemDeclarationError;

    fn try_from(value: &str) -> PrincipalPermissionFormAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PrincipalPermissionFormDescriptor {
    type Error = FilesystemDeclarationError;

    fn try_from(value: u8) -> PrincipalPermissionFormAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PayloadPersistenceKind {
    /// Complete ordered slice of all closed [`PayloadPersistenceKind`] variants in ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::PublicOrAtRestCiphertext, Self::CustodyProtectedSecret];

    /// Returns the total canonical lowercase snake-case spelling for this persistence kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PublicOrAtRestCiphertext => "public_or_at_rest_ciphertext",
            Self::CustodyProtectedSecret => "custody_protected_secret",
        }
    }

    /// Admits boundary text into [`PayloadPersistenceKind`].
    pub fn try_from_name(name: &str) -> PayloadPersistenceKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            FilesystemDeclarationDomain::PayloadPersistenceKind,
            name,
        )
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8` or `2_u8`) for this persistence kind.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PublicOrAtRestCiphertext => 1_u8,
            Self::CustodyProtectedSecret => 2_u8,
        }
    }

    /// Admits a boundary `u8` wire code into [`PayloadPersistenceKind`].
    pub fn try_from_wire_code(wire_code: u8) -> PayloadPersistenceKindAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            FilesystemDeclarationDomain::PayloadPersistenceKind,
            wire_code,
        )
    }
}

impl TryFrom<&str> for PayloadPersistenceKind {
    type Error = FilesystemDeclarationError;

    fn try_from(value: &str) -> PayloadPersistenceKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PayloadPersistenceKind {
    type Error = FilesystemDeclarationError;

    fn try_from(value: u8) -> PayloadPersistenceKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl AtomicTargetReplacementPolicy {
    /// Complete ordered slice of all closed [`AtomicTargetReplacementPolicy`] variants in ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::CreateOrIdempotentMatch, Self::ProvisionalBackupSwap];

    /// Returns the total canonical lowercase snake-case spelling for this replacement policy.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CreateOrIdempotentMatch => "create_or_idempotent_match",
            Self::ProvisionalBackupSwap => "provisional_backup_swap",
        }
    }

    /// Admits boundary text into [`AtomicTargetReplacementPolicy`].
    pub fn try_from_name(name: &str) -> AtomicTargetReplacementPolicyAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            FilesystemDeclarationDomain::TargetReplacementPolicy,
            name,
        )
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8` or `2_u8`) for this replacement policy.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::CreateOrIdempotentMatch => 1_u8,
            Self::ProvisionalBackupSwap => 2_u8,
        }
    }

    /// Admits a boundary `u8` wire code into [`AtomicTargetReplacementPolicy`].
    pub fn try_from_wire_code(wire_code: u8) -> AtomicTargetReplacementPolicyAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            FilesystemDeclarationDomain::TargetReplacementPolicy,
            wire_code,
        )
    }
}

impl TryFrom<&str> for AtomicTargetReplacementPolicy {
    type Error = FilesystemDeclarationError;

    fn try_from(value: &str) -> AtomicTargetReplacementPolicyAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for AtomicTargetReplacementPolicy {
    type Error = FilesystemDeclarationError;

    fn try_from(value: u8) -> AtomicTargetReplacementPolicyAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
