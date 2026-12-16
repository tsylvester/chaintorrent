//! Reserved staging-directory constant and closed port identifier types for [`super`].

use super::interface_error::FilesystemPortError;

/// Reserved directory segment (`"tmp"`) confining `{holder_root}/tmp/` exclusively to `SameVolumeStagingTemp` `.tmp` and `.bak` staging files.
pub const RESERVED_STAGING_DIRECTORY_SEGMENT: &str = "tmp";

/// Closed identifier naming every closed-set identifier domain in [`super`] for typed boundary refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemPortDomain {
    /// Domain identifier set itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Content-addressed artifact kind set (`"content_addressed_artifact_kind"`, wire code `2_u8`).
    ContentAddressedArtifactKind,
    /// Staging artifact role set (`"staging_artifact_role"`, wire code `3_u8`).
    StagingArtifactRole,
    /// Missing-entry read policy set (`"missing_entry_policy"`, wire code `4_u8`).
    MissingEntryPolicy,
    /// Compensable rollback mode set (`"compensable_rollback_mode"`, wire code `5_u8`).
    CompensableRollbackMode,
    /// Verified filesystem entry kind set (`"entry_kind"`, wire code `6_u8`).
    EntryKind,
    /// Atomic-write settlement classification set (`"atomic_write_settlement"`, wire code `7_u8`).
    AtomicWriteSettlement,
    /// Provisional backup outcome classification set (`"provisional_backup_outcome"`, wire code `8_u8`).
    ProvisionalBackupOutcome,
}

/// Two-arm boundary admission return type for [`FilesystemPortDomain`].
pub type FilesystemPortDomainPortAdmissionReturn =
    Result<FilesystemPortDomain, FilesystemPortError>;

/// Closed content-addressed artifact role inside a `{root_hex}/` shard directory (`PR-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ContentAddressedArtifactKind {
    /// Primary tarball, ciphertext, or sidecar payload file (`"primary_artifact"`, wire code `1_u8`).
    PrimaryArtifact,
    /// Companion Bao pre-order Merkle outboard file (`"merkle_outboard"`, wire code `2_u8`).
    MerkleOutboard,
}

/// Two-arm boundary admission return type for [`ContentAddressedArtifactKind`].
pub type ContentAddressedArtifactKindPortAdmissionReturn =
    Result<ContentAddressedArtifactKind, FilesystemPortError>;

/// Closed staging artifact role beneath `{holder_root}/tmp/` selecting `.tmp` staging files or `.bak` provisional backups.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StagingArtifactRole {
    /// Active or orphaned `.tmp` staged write file (`"staging_temp"`, wire code `1_u8`).
    StagingTemp,
    /// Pre-swap `.bak` provisional backup snapshot (`"provisional_backup"`, wire code `2_u8`).
    ProvisionalBackup,
}

/// Two-arm boundary admission return type for [`StagingArtifactRole`].
pub type StagingArtifactRolePortAdmissionReturn = Result<StagingArtifactRole, FilesystemPortError>;

/// Closed missing-entry read policy distinguishing expected absent probes from fail-closed missing-target refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemMissingEntryPolicy {
    /// Returns [`super::FilesystemReadOutcome::Absent`] when the committed entry does not exist (`"report_absent"`, wire code `1_u8`).
    ReportAbsent,
    /// Fails closed with `FilesystemDisposition::ValueRefusal` when the committed entry does not exist (`"refuse_when_missing"`, wire code `2_u8`).
    RefuseWhenMissing,
}

/// Two-arm boundary admission return type for [`FilesystemMissingEntryPolicy`].
pub type FilesystemMissingEntryPolicyPortAdmissionReturn =
    Result<FilesystemMissingEntryPolicy, FilesystemPortError>;

/// Closed rollback mode for `CompensateProvisionalWrite` saga compensation legs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CompensableRollbackMode {
    /// Restores a backed-up pre-existing target from `{holder_root}/tmp/<key>.bak`, failing closed if `.bak` is missing (`"restore_provisional_backup"`, wire code `1_u8`).
    RestoreProvisionalBackup,
    /// Removes a newly created provisional target that had no pre-existing entry (`"remove_newly_created_target"`, wire code `2_u8`).
    RemoveNewlyCreatedTarget,
}

/// Two-arm boundary admission return type for [`CompensableRollbackMode`].
pub type CompensableRollbackModePortAdmissionReturn =
    Result<CompensableRollbackMode, FilesystemPortError>;

/// Closed verified filesystem entry kind excluding symlinks, reparse points, and device nodes (`SI-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemEntryKind {
    /// Verified principal-permissioned directory (`"directory"`, wire code `1_u8`).
    Directory,
    /// Verified principal-permissioned regular file (`"regular_file"`, wire code `2_u8`).
    RegularFile,
}

/// Two-arm boundary admission return type for [`FilesystemEntryKind`].
pub type FilesystemEntryKindPortAdmissionReturn = Result<FilesystemEntryKind, FilesystemPortError>;

/// Closed settlement classification recording how `AtomicTempThenRenameWrite` reached committed durability.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilesystemAtomicWriteSettlement {
    /// Staged `.tmp` bytes, verified invariants, synced, and atomically renamed into place (`"staged_and_renamed"`, wire code `1_u8`).
    StagedAndRenamed,
    /// Matched an already-committed idempotent target without mutating disk state (`"idempotent_existing_target_matched"`, wire code `2_u8`).
    IdempotentExistingTargetMatched,
    /// Promoted a previously staged `.tmp` artifact to the committed target during `ResumeByKey` (`"promoted_staged_temp_on_resume"`, wire code `3_u8`).
    PromotedStagedTempOnResume,
}

/// Two-arm boundary admission return type for [`FilesystemAtomicWriteSettlement`].
pub type FilesystemAtomicWriteSettlementPortAdmissionReturn =
    Result<FilesystemAtomicWriteSettlement, FilesystemPortError>;

/// Closed provisional-backup outcome reported by `AtomicTempThenRenameWrite`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProvisionalBackupOutcome {
    /// Write executed under `CreateOrIdempotentMatch` where provisional backups do not apply (`"not_applicable"`, wire code `1_u8`).
    NotApplicable,
    /// `ProvisionalBackupSwap` captured a pre-existing target into `{holder_root}/tmp/<key>.bak` (`"backed_up_prior_target"`, wire code `2_u8`).
    BackedUpPriorTarget,
    /// `ProvisionalBackupSwap` created a fresh target because no prior entry existed (`"no_prior_target_existed"`, wire code `3_u8`).
    NoPriorTargetExisted,
}

/// Two-arm boundary admission return type for [`ProvisionalBackupOutcome`].
pub type ProvisionalBackupOutcomePortAdmissionReturn =
    Result<ProvisionalBackupOutcome, FilesystemPortError>;
