//! Reusable `test-support` builders (`*Overrides` and `build_*`) for [`super`] read-entry, atomic-write-outcome, and boundary [`super::FilesystemOutput`] types.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitReceipt, build_single_use_commit_receipt,
};
use protocol_products::merkle_commitment::MerkleRootProduct;

use crate::declaration::{
    FilesystemOperationKind, FilesystemOutputFormDescriptor, PrincipalPermissionFormDescriptor,
    StagingTempKeyDescriptor, build_filesystem_output_form_descriptor,
    build_staging_temp_key_descriptor,
};

use super::interface::{
    CompensableRollbackMode, FilesystemAtomicWriteOutcome, FilesystemAtomicWriteOutcomeParams,
    FilesystemAtomicWriteSettlement, FilesystemEntryKind, FilesystemOperationOutput,
    FilesystemOutput, FilesystemOutputParams, FilesystemReadContent, FilesystemReadEntry,
    FilesystemReadEntryParams, FilesystemReadOutcome, FilesystemTargetPath,
    ProvisionalBackupOutcome,
};
use super::mock::{build_merkle_root_product_for_form, build_target_path_matching_form};

const DEFAULT_READ_BYTES: &[u8] = b"committed-filesystem-entry-bytes";

/// Optional field overrides for [`build_filesystem_read_entry_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilesystemReadEntryParamsOverrides {
    /// Optional replacement [`FilesystemEntryKind`].
    pub entry_kind: Option<FilesystemEntryKind>,
    /// Optional replacement [`PrincipalPermissionFormDescriptor`].
    pub observed_permission: Option<PrincipalPermissionFormDescriptor>,
    /// Optional replacement `byte_length`.
    pub byte_length: Option<u64>,
    /// Optional replacement [`FilesystemReadContent`].
    pub content: Option<FilesystemReadContent>,
    /// Optional replacement `optional_verified_merkle_root`.
    pub optional_verified_merkle_root: Option<Option<MerkleRootProduct>>,
}

/// Builds a valid [`FilesystemReadEntryParams`] with entry-kind-aligned defaults.
#[must_use]
pub fn build_filesystem_read_entry_params(
    overrides: FilesystemReadEntryParamsOverrides,
) -> FilesystemReadEntryParams {
    let entry_kind = overrides
        .entry_kind
        .unwrap_or(FilesystemEntryKind::RegularFile);
    let default_permission = match entry_kind {
        FilesystemEntryKind::Directory => PrincipalPermissionFormDescriptor::DirectoryExclusive,
        FilesystemEntryKind::RegularFile => PrincipalPermissionFormDescriptor::FileReadWrite,
    };
    let observed_permission = overrides.observed_permission.unwrap_or(default_permission);
    let content = overrides.content.unwrap_or_else(|| match entry_kind {
        FilesystemEntryKind::Directory => FilesystemReadContent::DirectoryMetadataOnly,
        FilesystemEntryKind::RegularFile => {
            FilesystemReadContent::PublicOrAtRestCiphertext(DEFAULT_READ_BYTES.to_vec())
        }
    });
    let computed_len = match &content {
        FilesystemReadContent::DirectoryMetadataOnly => 0_u64,
        FilesystemReadContent::PublicOrAtRestCiphertext(bytes) => {
            u64::try_from(bytes.len()).expect("default read bytes fit in u64")
        }
        FilesystemReadContent::CustodyProtectedSecret(secret) => {
            u64::try_from(secret.form_descriptor().declared_byte_length())
                .expect("secret declared byte length fits in u64")
        }
    };
    let byte_length = overrides.byte_length.unwrap_or(computed_len);
    let optional_verified_merkle_root = overrides.optional_verified_merkle_root.unwrap_or(None);
    FilesystemReadEntryParams {
        entry_kind,
        observed_permission,
        byte_length,
        content,
        optional_verified_merkle_root,
    }
}

/// Optional field overrides for [`build_filesystem_read_entry`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilesystemReadEntryOverrides {
    /// Optional replacement [`FilesystemEntryKind`].
    pub entry_kind: Option<FilesystemEntryKind>,
    /// Optional replacement [`PrincipalPermissionFormDescriptor`].
    pub observed_permission: Option<PrincipalPermissionFormDescriptor>,
    /// Optional replacement `byte_length`.
    pub byte_length: Option<u64>,
    /// Optional replacement [`FilesystemReadContent`].
    pub content: Option<FilesystemReadContent>,
    /// Optional replacement `optional_verified_merkle_root`.
    pub optional_verified_merkle_root: Option<Option<MerkleRootProduct>>,
}

/// Builds a valid [`FilesystemReadEntry`] via [`FilesystemReadEntry::try_new`].
#[must_use]
pub fn build_filesystem_read_entry(overrides: FilesystemReadEntryOverrides) -> FilesystemReadEntry {
    FilesystemReadEntry::try_new(build_filesystem_read_entry_params(
        FilesystemReadEntryParamsOverrides {
            entry_kind: overrides.entry_kind,
            observed_permission: overrides.observed_permission,
            byte_length: overrides.byte_length,
            content: overrides.content,
            optional_verified_merkle_root: overrides.optional_verified_merkle_root,
        },
    ))
    .expect("built FilesystemReadEntryParams satisfy read-entry invariants")
}

/// Optional field overrides for [`build_filesystem_atomic_write_outcome_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilesystemAtomicWriteOutcomeParamsOverrides {
    /// Optional replacement [`StagingTempKeyDescriptor`].
    pub staging_key: Option<StagingTempKeyDescriptor>,
    /// Optional replacement `committed_byte_length`.
    pub committed_byte_length: Option<u64>,
    /// Optional replacement [`FilesystemAtomicWriteSettlement`].
    pub settlement_kind: Option<FilesystemAtomicWriteSettlement>,
    /// Optional replacement [`ProvisionalBackupOutcome`].
    pub provisional_backup_state: Option<ProvisionalBackupOutcome>,
    /// Optional replacement [`OutputSlotCustodyMode`].
    pub settled_output_custody: Option<OutputSlotCustodyMode>,
    /// Optional replacement `optional_verified_merkle_root`.
    pub optional_verified_merkle_root: Option<Option<MerkleRootProduct>>,
    /// Optional replacement `optional_single_use_commit_receipt`.
    pub optional_single_use_commit_receipt: Option<Option<SingleUseCommitReceipt>>,
}

/// Builds a valid [`FilesystemAtomicWriteOutcomeParams`] aligning `optional_single_use_commit_receipt` with `settled_output_custody`.
#[must_use]
pub fn build_filesystem_atomic_write_outcome_params(
    overrides: FilesystemAtomicWriteOutcomeParamsOverrides,
) -> FilesystemAtomicWriteOutcomeParams {
    let settled_output_custody = overrides
        .settled_output_custody
        .unwrap_or(OutputSlotCustodyMode::PublicMultiUse);
    let optional_single_use_commit_receipt = overrides
        .optional_single_use_commit_receipt
        .unwrap_or_else(|| {
            if settled_output_custody.is_single_use() {
                Some(build_single_use_commit_receipt(Default::default()))
            } else {
                None
            }
        });
    FilesystemAtomicWriteOutcomeParams {
        staging_key: overrides
            .staging_key
            .unwrap_or_else(|| build_staging_temp_key_descriptor(Default::default())),
        committed_byte_length: overrides.committed_byte_length.unwrap_or(35_u64),
        settlement_kind: overrides
            .settlement_kind
            .unwrap_or(FilesystemAtomicWriteSettlement::StagedAndRenamed),
        provisional_backup_state: overrides
            .provisional_backup_state
            .unwrap_or(ProvisionalBackupOutcome::BackedUpPriorTarget),
        settled_output_custody,
        optional_verified_merkle_root: overrides.optional_verified_merkle_root.unwrap_or(None),
        optional_single_use_commit_receipt,
    }
}

/// Optional field overrides for [`build_filesystem_atomic_write_outcome`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilesystemAtomicWriteOutcomeOverrides {
    /// Optional replacement [`StagingTempKeyDescriptor`].
    pub staging_key: Option<StagingTempKeyDescriptor>,
    /// Optional replacement `committed_byte_length`.
    pub committed_byte_length: Option<u64>,
    /// Optional replacement [`FilesystemAtomicWriteSettlement`].
    pub settlement_kind: Option<FilesystemAtomicWriteSettlement>,
    /// Optional replacement [`ProvisionalBackupOutcome`].
    pub provisional_backup_state: Option<ProvisionalBackupOutcome>,
    /// Optional replacement [`OutputSlotCustodyMode`].
    pub settled_output_custody: Option<OutputSlotCustodyMode>,
    /// Optional replacement `optional_verified_merkle_root`.
    pub optional_verified_merkle_root: Option<Option<MerkleRootProduct>>,
    /// Optional replacement `optional_single_use_commit_receipt`.
    pub optional_single_use_commit_receipt: Option<Option<SingleUseCommitReceipt>>,
}

/// Builds a valid [`FilesystemAtomicWriteOutcome`] via [`FilesystemAtomicWriteOutcome::try_new`].
#[must_use]
pub fn build_filesystem_atomic_write_outcome(
    overrides: FilesystemAtomicWriteOutcomeOverrides,
) -> FilesystemAtomicWriteOutcome {
    FilesystemAtomicWriteOutcome::try_new(build_filesystem_atomic_write_outcome_params(
        FilesystemAtomicWriteOutcomeParamsOverrides {
            staging_key: overrides.staging_key,
            committed_byte_length: overrides.committed_byte_length,
            settlement_kind: overrides.settlement_kind,
            provisional_backup_state: overrides.provisional_backup_state,
            settled_output_custody: overrides.settled_output_custody,
            optional_verified_merkle_root: overrides.optional_verified_merkle_root,
            optional_single_use_commit_receipt: overrides.optional_single_use_commit_receipt,
        },
    ))
    .expect("built FilesystemAtomicWriteOutcomeParams satisfy atomic-write-outcome invariants")
}

/// Optional field overrides for [`build_filesystem_output_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilesystemOutputParamsOverrides {
    /// Optional replacement [`FilesystemOutputFormDescriptor`].
    pub output_form: Option<FilesystemOutputFormDescriptor>,
    /// Optional replacement [`FilesystemTargetPath`].
    pub target_path: Option<FilesystemTargetPath>,
    /// Optional replacement [`PrincipalPermissionFormDescriptor`].
    pub applied_permission: Option<PrincipalPermissionFormDescriptor>,
    /// Optional replacement [`FilesystemOperationOutput`].
    pub detail: Option<FilesystemOperationOutput>,
}

/// Builds a valid [`FilesystemOutputParams`] aligned with `output_form` across operation, path form, permission, byte ceiling, and Merkle root form.
#[must_use]
pub fn build_filesystem_output_params(
    overrides: FilesystemOutputParamsOverrides,
) -> FilesystemOutputParams {
    let output_form = overrides
        .output_form
        .unwrap_or_else(|| build_filesystem_output_form_descriptor(Default::default()));
    let target_path = overrides
        .target_path
        .unwrap_or_else(|| build_target_path_matching_form(output_form.committed_path_form()));
    let applied_permission = overrides
        .applied_permission
        .unwrap_or_else(|| output_form.applied_permission_form());
    let detail = overrides.detail.unwrap_or_else(|| {
        let verified_root = output_form
            .verified_merkle_root_form()
            .map(|form| build_merkle_root_product_for_form(form, 0x61_u8));
        match output_form.operation_kind() {
            FilesystemOperationKind::EnsureScopedDirectory => {
                FilesystemOperationOutput::DirectoryEnsured {
                    created_directory: true,
                    staging_directory_ensured: true,
                }
            }
            FilesystemOperationKind::ReadCommittedEntry => {
                if applied_permission.is_directory_posture() {
                    FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Present(
                        build_filesystem_read_entry(FilesystemReadEntryOverrides {
                            entry_kind: Some(FilesystemEntryKind::Directory),
                            observed_permission: Some(applied_permission),
                            ..Default::default()
                        }),
                    ))
                } else {
                    let cap = usize::try_from(output_form.max_output_bytes()).unwrap_or(usize::MAX);
                    let slice_len = DEFAULT_READ_BYTES.len().min(cap);
                    let bytes = DEFAULT_READ_BYTES.get(..slice_len).unwrap_or(&[]).to_vec();
                    let len_u64 = u64::try_from(bytes.len()).unwrap_or(0_u64);
                    FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Present(
                        build_filesystem_read_entry(FilesystemReadEntryOverrides {
                            entry_kind: Some(FilesystemEntryKind::RegularFile),
                            observed_permission: Some(applied_permission),
                            byte_length: Some(len_u64),
                            content: Some(FilesystemReadContent::PublicOrAtRestCiphertext(bytes)),
                            optional_verified_merkle_root: Some(verified_root),
                        }),
                    ))
                }
            }
            FilesystemOperationKind::AtomicTempThenRenameWrite => {
                let committed = 35_u64.min(output_form.max_output_bytes());
                FilesystemOperationOutput::AtomicWriteCommitted(
                    build_filesystem_atomic_write_outcome(FilesystemAtomicWriteOutcomeOverrides {
                        committed_byte_length: Some(committed),
                        optional_verified_merkle_root: Some(verified_root),
                        ..Default::default()
                    }),
                )
            }
            FilesystemOperationKind::FinalizeProvisionalWrite => {
                FilesystemOperationOutput::ProvisionalWriteFinalized {
                    provisional_staging_key: build_staging_temp_key_descriptor(Default::default()),
                    retired_backup_file: true,
                }
            }
            FilesystemOperationKind::CompensateProvisionalWrite => {
                FilesystemOperationOutput::ProvisionalWriteCompensated {
                    provisional_staging_key: build_staging_temp_key_descriptor(Default::default()),
                    rollback_mode: CompensableRollbackMode::RestoreProvisionalBackup,
                    restored_or_removed: true,
                }
            }
            FilesystemOperationKind::RemoveScopedEntry => {
                FilesystemOperationOutput::ScopedEntryRemoved {
                    existed_prior_to_removal: true,
                }
            }
        }
    });
    FilesystemOutputParams {
        output_form,
        target_path,
        applied_permission,
        detail,
    }
}

/// Optional field overrides for [`build_filesystem_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilesystemOutputOverrides {
    /// Optional replacement [`FilesystemOutputFormDescriptor`].
    pub output_form: Option<FilesystemOutputFormDescriptor>,
    /// Optional replacement [`FilesystemTargetPath`].
    pub target_path: Option<FilesystemTargetPath>,
    /// Optional replacement [`PrincipalPermissionFormDescriptor`].
    pub applied_permission: Option<PrincipalPermissionFormDescriptor>,
    /// Optional replacement [`FilesystemOperationOutput`].
    pub detail: Option<FilesystemOperationOutput>,
}

/// Builds a valid [`FilesystemOutput`] via [`FilesystemOutput::try_new`].
#[must_use]
pub fn build_filesystem_output(overrides: FilesystemOutputOverrides) -> FilesystemOutput {
    FilesystemOutput::try_new(build_filesystem_output_params(
        FilesystemOutputParamsOverrides {
            output_form: overrides.output_form,
            target_path: overrides.target_path,
            applied_permission: overrides.applied_permission,
            detail: overrides.detail,
        },
    ))
    .expect("built FilesystemOutputParams satisfy output-form agreement invariants")
}
