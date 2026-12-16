//! Closed identifier `ALL` slices, `name`, `wire_code`, and boundary admissions for [`super::CompensableRollbackMode`], [`super::FilesystemEntryKind`], [`super::FilesystemAtomicWriteSettlement`], and [`super::ProvisionalBackupOutcome`].

use super::identifiers::{admit_port_identifier_by_name, admit_port_identifier_by_wire_code};
use super::interface::{
    CompensableRollbackMode, CompensableRollbackModePortAdmissionReturn,
    FilesystemAtomicWriteSettlement, FilesystemAtomicWriteSettlementPortAdmissionReturn,
    FilesystemEntryKind, FilesystemEntryKindPortAdmissionReturn, FilesystemPortDomain,
    FilesystemPortError, ProvisionalBackupOutcome, ProvisionalBackupOutcomePortAdmissionReturn,
};

impl CompensableRollbackMode {
    /// Complete ordered slice of all closed [`CompensableRollbackMode`] variants (`1_u8..=2_u8`).
    pub const ALL: [Self; 2] = [
        Self::RestoreProvisionalBackup,
        Self::RemoveNewlyCreatedTarget,
    ];

    /// Total canonical lowercase snake-case spelling for this rollback mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RestoreProvisionalBackup => "restore_provisional_backup",
            Self::RemoveNewlyCreatedTarget => "remove_newly_created_target",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8`, `2_u8`) for this rollback mode.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::RestoreProvisionalBackup => 1_u8,
            Self::RemoveNewlyCreatedTarget => 2_u8,
        }
    }

    /// Admits boundary text into its owning [`CompensableRollbackMode`] variant.
    pub fn try_from_name(name: &str) -> CompensableRollbackModePortAdmissionReturn {
        admit_port_identifier_by_name(
            &Self::ALL,
            Self::name,
            FilesystemPortDomain::CompensableRollbackMode,
            name,
        )
    }

    /// Admits a boundary `u8` wire code into its owning [`CompensableRollbackMode`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> CompensableRollbackModePortAdmissionReturn {
        admit_port_identifier_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            FilesystemPortDomain::CompensableRollbackMode,
            wire_code,
        )
    }
}

impl TryFrom<&str> for CompensableRollbackMode {
    type Error = FilesystemPortError;

    fn try_from(value: &str) -> CompensableRollbackModePortAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for CompensableRollbackMode {
    type Error = FilesystemPortError;

    fn try_from(value: u8) -> CompensableRollbackModePortAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl FilesystemEntryKind {
    /// Complete ordered slice of all closed [`FilesystemEntryKind`] variants (`1_u8..=2_u8`).
    pub const ALL: [Self; 2] = [Self::Directory, Self::RegularFile];

    /// Total canonical lowercase snake-case spelling for this verified entry kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Directory => "directory",
            Self::RegularFile => "regular_file",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8`, `2_u8`) for this verified entry kind.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Directory => 1_u8,
            Self::RegularFile => 2_u8,
        }
    }

    /// Admits boundary text into its owning [`FilesystemEntryKind`] variant.
    pub fn try_from_name(name: &str) -> FilesystemEntryKindPortAdmissionReturn {
        admit_port_identifier_by_name(
            &Self::ALL,
            Self::name,
            FilesystemPortDomain::EntryKind,
            name,
        )
    }

    /// Admits a boundary `u8` wire code into its owning [`FilesystemEntryKind`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> FilesystemEntryKindPortAdmissionReturn {
        admit_port_identifier_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            FilesystemPortDomain::EntryKind,
            wire_code,
        )
    }
}

impl TryFrom<&str> for FilesystemEntryKind {
    type Error = FilesystemPortError;

    fn try_from(value: &str) -> FilesystemEntryKindPortAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FilesystemEntryKind {
    type Error = FilesystemPortError;

    fn try_from(value: u8) -> FilesystemEntryKindPortAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl FilesystemAtomicWriteSettlement {
    /// Complete ordered slice of all closed [`FilesystemAtomicWriteSettlement`] variants (`1_u8..=3_u8`).
    pub const ALL: [Self; 3] = [
        Self::StagedAndRenamed,
        Self::IdempotentExistingTargetMatched,
        Self::PromotedStagedTempOnResume,
    ];

    /// Total canonical lowercase snake-case spelling for this settlement classification.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::StagedAndRenamed => "staged_and_renamed",
            Self::IdempotentExistingTargetMatched => "idempotent_existing_target_matched",
            Self::PromotedStagedTempOnResume => "promoted_staged_temp_on_resume",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`) for this settlement classification.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::StagedAndRenamed => 1_u8,
            Self::IdempotentExistingTargetMatched => 2_u8,
            Self::PromotedStagedTempOnResume => 3_u8,
        }
    }

    /// Admits boundary text into its owning [`FilesystemAtomicWriteSettlement`] variant.
    pub fn try_from_name(name: &str) -> FilesystemAtomicWriteSettlementPortAdmissionReturn {
        admit_port_identifier_by_name(
            &Self::ALL,
            Self::name,
            FilesystemPortDomain::AtomicWriteSettlement,
            name,
        )
    }

    /// Admits a boundary `u8` wire code into its owning [`FilesystemAtomicWriteSettlement`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> FilesystemAtomicWriteSettlementPortAdmissionReturn {
        admit_port_identifier_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            FilesystemPortDomain::AtomicWriteSettlement,
            wire_code,
        )
    }
}

impl TryFrom<&str> for FilesystemAtomicWriteSettlement {
    type Error = FilesystemPortError;

    fn try_from(value: &str) -> FilesystemAtomicWriteSettlementPortAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FilesystemAtomicWriteSettlement {
    type Error = FilesystemPortError;

    fn try_from(value: u8) -> FilesystemAtomicWriteSettlementPortAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ProvisionalBackupOutcome {
    /// Complete ordered slice of all closed [`ProvisionalBackupOutcome`] variants (`1_u8..=3_u8`).
    pub const ALL: [Self; 3] = [
        Self::NotApplicable,
        Self::BackedUpPriorTarget,
        Self::NoPriorTargetExisted,
    ];

    /// Total canonical lowercase snake-case spelling for this provisional-backup classification.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NotApplicable => "not_applicable",
            Self::BackedUpPriorTarget => "backed_up_prior_target",
            Self::NoPriorTargetExisted => "no_prior_target_existed",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`) for this provisional-backup classification.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::NotApplicable => 1_u8,
            Self::BackedUpPriorTarget => 2_u8,
            Self::NoPriorTargetExisted => 3_u8,
        }
    }

    /// Admits boundary text into its owning [`ProvisionalBackupOutcome`] variant.
    pub fn try_from_name(name: &str) -> ProvisionalBackupOutcomePortAdmissionReturn {
        admit_port_identifier_by_name(
            &Self::ALL,
            Self::name,
            FilesystemPortDomain::ProvisionalBackupOutcome,
            name,
        )
    }

    /// Admits a boundary `u8` wire code into its owning [`ProvisionalBackupOutcome`] variant.
    pub fn try_from_wire_code(wire_code: u8) -> ProvisionalBackupOutcomePortAdmissionReturn {
        admit_port_identifier_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            FilesystemPortDomain::ProvisionalBackupOutcome,
            wire_code,
        )
    }
}

impl TryFrom<&str> for ProvisionalBackupOutcome {
    type Error = FilesystemPortError;

    fn try_from(value: &str) -> ProvisionalBackupOutcomePortAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ProvisionalBackupOutcome {
    type Error = FilesystemPortError;

    fn try_from(value: u8) -> ProvisionalBackupOutcomePortAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
