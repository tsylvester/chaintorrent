//! Closed finality-mode, crash-repetition, compensable-action, and input-slot identifier implementations for [`super`].

use super::identifiers::{admit_by_name, admit_by_wire_code};
use super::interface::{
    CompensableActionKind, CompensableActionKindAdmissionReturn, FilesystemCrashRepetitionPolicy,
    FilesystemCrashRepetitionPolicyAdmissionReturn, FilesystemDeclarationDomain,
    FilesystemDeclarationError, FilesystemFinalityMode, FilesystemFinalityModeAdmissionReturn,
    FilesystemInputSlot, FilesystemInputSlotAdmissionReturn,
};

impl FilesystemFinalityMode {
    /// Complete ordered slice of all closed [`FilesystemFinalityMode`] variants in ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::Compensable, Self::Resumable];

    /// Returns the total canonical lowercase snake-case spelling for this finality mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Compensable => "compensable",
            Self::Resumable => "resumable",
        }
    }

    /// Admits boundary text into [`FilesystemFinalityMode`].
    pub fn try_from_name(name: &str) -> FilesystemFinalityModeAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            FilesystemDeclarationDomain::FinalityMode,
            name,
        )
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8` or `2_u8`) for this finality mode.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Compensable => 1_u8,
            Self::Resumable => 2_u8,
        }
    }

    /// Admits a boundary `u8` wire code into [`FilesystemFinalityMode`].
    pub fn try_from_wire_code(wire_code: u8) -> FilesystemFinalityModeAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            FilesystemDeclarationDomain::FinalityMode,
            wire_code,
        )
    }
}

impl TryFrom<&str> for FilesystemFinalityMode {
    type Error = FilesystemDeclarationError;

    fn try_from(value: &str) -> FilesystemFinalityModeAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FilesystemFinalityMode {
    type Error = FilesystemDeclarationError;

    fn try_from(value: u8) -> FilesystemFinalityModeAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl FilesystemCrashRepetitionPolicy {
    /// Complete ordered slice of all closed [`FilesystemCrashRepetitionPolicy`] variants in ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [
        Self::DeduplicatedByStagingKey,
        Self::IdempotentTargetConvergence,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this crash-repetition policy.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DeduplicatedByStagingKey => "deduplicated_by_staging_key",
            Self::IdempotentTargetConvergence => "idempotent_target_convergence",
        }
    }

    /// Admits boundary text into [`FilesystemCrashRepetitionPolicy`].
    pub fn try_from_name(name: &str) -> FilesystemCrashRepetitionPolicyAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            FilesystemDeclarationDomain::CrashRepetitionPolicy,
            name,
        )
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8` or `2_u8`) for this crash-repetition policy.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::DeduplicatedByStagingKey => 1_u8,
            Self::IdempotentTargetConvergence => 2_u8,
        }
    }

    /// Admits a boundary `u8` wire code into [`FilesystemCrashRepetitionPolicy`].
    pub fn try_from_wire_code(wire_code: u8) -> FilesystemCrashRepetitionPolicyAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            FilesystemDeclarationDomain::CrashRepetitionPolicy,
            wire_code,
        )
    }
}

impl TryFrom<&str> for FilesystemCrashRepetitionPolicy {
    type Error = FilesystemDeclarationError;

    fn try_from(value: &str) -> FilesystemCrashRepetitionPolicyAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FilesystemCrashRepetitionPolicy {
    type Error = FilesystemDeclarationError;

    fn try_from(value: u8) -> FilesystemCrashRepetitionPolicyAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl CompensableActionKind {
    /// Complete ordered slice of all closed [`CompensableActionKind`] variants in ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [
        Self::RetireProvisionalBackup,
        Self::RestoreSnapshotOrRemoveTarget,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this compensable action kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RetireProvisionalBackup => "retire_provisional_backup",
            Self::RestoreSnapshotOrRemoveTarget => "restore_snapshot_or_remove_target",
        }
    }

    /// Admits boundary text into [`CompensableActionKind`].
    pub fn try_from_name(name: &str) -> CompensableActionKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            FilesystemDeclarationDomain::CompensableActionKind,
            name,
        )
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8` or `2_u8`) for this compensable action kind.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::RetireProvisionalBackup => 1_u8,
            Self::RestoreSnapshotOrRemoveTarget => 2_u8,
        }
    }

    /// Admits a boundary `u8` wire code into [`CompensableActionKind`].
    pub fn try_from_wire_code(wire_code: u8) -> CompensableActionKindAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            FilesystemDeclarationDomain::CompensableActionKind,
            wire_code,
        )
    }
}

impl TryFrom<&str> for CompensableActionKind {
    type Error = FilesystemDeclarationError;

    fn try_from(value: &str) -> CompensableActionKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for CompensableActionKind {
    type Error = FilesystemDeclarationError;

    fn try_from(value: u8) -> CompensableActionKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl FilesystemInputSlot {
    /// Complete ordered slice of all five closed [`FilesystemInputSlot`] variants in ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 5] = [
        Self::TargetPath,
        Self::PrincipalPermission,
        Self::AtomicWritePayload,
        Self::SingleUseToken,
        Self::MerkleCommitmentRoot,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this stage input slot.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::TargetPath => "target_path",
            Self::PrincipalPermission => "principal_permission",
            Self::AtomicWritePayload => "atomic_write_payload",
            Self::SingleUseToken => "single_use_token",
            Self::MerkleCommitmentRoot => "merkle_commitment_root",
        }
    }

    /// Admits boundary text into [`FilesystemInputSlot`].
    pub fn try_from_name(name: &str) -> FilesystemInputSlotAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            FilesystemDeclarationDomain::InputSlot,
            name,
        )
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=5_u8`) for this stage input slot.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::TargetPath => 1_u8,
            Self::PrincipalPermission => 2_u8,
            Self::AtomicWritePayload => 3_u8,
            Self::SingleUseToken => 4_u8,
            Self::MerkleCommitmentRoot => 5_u8,
        }
    }

    /// Admits a boundary `u8` wire code into [`FilesystemInputSlot`].
    pub fn try_from_wire_code(wire_code: u8) -> FilesystemInputSlotAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            FilesystemDeclarationDomain::InputSlot,
            wire_code,
        )
    }
}

impl TryFrom<&str> for FilesystemInputSlot {
    type Error = FilesystemDeclarationError;

    fn try_from(value: &str) -> FilesystemInputSlotAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FilesystemInputSlot {
    type Error = FilesystemDeclarationError;

    fn try_from(value: u8) -> FilesystemInputSlotAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
