//! Constructors and accessors for [`super::FilesystemReadEntry`], [`super::FilesystemAtomicWriteOutcome`], [`super::FilesystemOperationOutput`], and [`super::FilesystemOutput`].

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use boundary_wrappers::single_use_wrapper::SingleUseCommitReceipt;
use protocol_products::merkle_commitment::MerkleRootProduct;

use crate::declaration::{
    FilesystemOperationKind, FilesystemOutputFormDescriptor, MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
    PrincipalPermissionFormDescriptor, StagingTempKeyDescriptor,
};

use super::interface::{
    FilesystemAtomicWriteOutcome, FilesystemAtomicWriteOutcomeParams,
    FilesystemAtomicWriteOutcomeReturn, FilesystemAtomicWriteSettlement, FilesystemEntryKind,
    FilesystemOperationOutput, FilesystemOutput, FilesystemOutputParams, FilesystemOutputReturn,
    FilesystemPortError, FilesystemReadContent, FilesystemReadEntry, FilesystemReadEntryParams,
    FilesystemReadEntryReturn, FilesystemReadOutcome, FilesystemTargetPath,
    ProvisionalBackupOutcome,
};

impl FilesystemReadEntry {
    /// Validates directory and regular-file permission postures, byte-ceiling bounds, byte-length agreement, and non-`MemoryOnly` secret custody (`SI-05`, `PR-04`).
    pub fn try_new(params: FilesystemReadEntryParams) -> FilesystemReadEntryReturn {
        match params.entry_kind {
            FilesystemEntryKind::Directory => {
                if params.observed_permission
                    != PrincipalPermissionFormDescriptor::DirectoryExclusive
                    || params.byte_length != 0
                    || !matches!(params.content, FilesystemReadContent::DirectoryMetadataOnly)
                    || params.optional_verified_merkle_root.is_some()
                {
                    return Err(FilesystemPortError::InvalidDirectoryReadEntry);
                }
            }
            FilesystemEntryKind::RegularFile => {
                if params.observed_permission.is_directory_posture() {
                    return Err(FilesystemPortError::DirectoryPermissionOnRegularFileRead {
                        actual_permission: params.observed_permission,
                    });
                }
                if matches!(params.content, FilesystemReadContent::DirectoryMetadataOnly) {
                    return Err(FilesystemPortError::RegularFileReadMissingContent);
                }
                if params.byte_length > MAX_ATOMIC_WRITE_PAYLOAD_BYTES {
                    return Err(FilesystemPortError::ReadEntryBytesExceedMaximum {
                        actual_bytes: params.byte_length,
                        max_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
                    });
                }
                match &params.content {
                    FilesystemReadContent::DirectoryMetadataOnly => {
                        return Err(FilesystemPortError::RegularFileReadMissingContent);
                    }
                    FilesystemReadContent::PublicOrAtRestCiphertext(bytes) => {
                        let actual_content_bytes = bytes.len();
                        let Ok(content_u64) = u64::try_from(actual_content_bytes) else {
                            return Err(FilesystemPortError::ReadEntryByteLengthMismatch {
                                declared_bytes: params.byte_length,
                                actual_content_bytes,
                            });
                        };
                        if content_u64 != params.byte_length {
                            return Err(FilesystemPortError::ReadEntryByteLengthMismatch {
                                declared_bytes: params.byte_length,
                                actual_content_bytes,
                            });
                        }
                    }
                    FilesystemReadContent::CustodyProtectedSecret(secret) => {
                        let descriptor = secret.form_descriptor();
                        if descriptor.custody_class() == SecretCustodyClass::MemoryOnly {
                            return Err(FilesystemPortError::MemoryOnlyReadSecretFormRefused {
                                material_kind: descriptor.material_kind(),
                            });
                        }
                        let actual_content_bytes = descriptor.declared_byte_length();
                        let Ok(content_u64) = u64::try_from(actual_content_bytes) else {
                            return Err(FilesystemPortError::ReadEntryByteLengthMismatch {
                                declared_bytes: params.byte_length,
                                actual_content_bytes,
                            });
                        };
                        if content_u64 != params.byte_length {
                            return Err(FilesystemPortError::ReadEntryByteLengthMismatch {
                                declared_bytes: params.byte_length,
                                actual_content_bytes,
                            });
                        }
                    }
                }
            }
        }

        Ok(Self {
            entry_kind: params.entry_kind,
            observed_permission: params.observed_permission,
            byte_length: params.byte_length,
            content: params.content,
            optional_verified_merkle_root: params.optional_verified_merkle_root,
        })
    }

    /// Returns the verified [`FilesystemEntryKind`].
    #[must_use]
    pub const fn entry_kind(&self) -> FilesystemEntryKind {
        self.entry_kind
    }

    /// Returns the observed intended-principal [`PrincipalPermissionFormDescriptor`].
    #[must_use]
    pub const fn observed_permission(&self) -> PrincipalPermissionFormDescriptor {
        self.observed_permission
    }

    /// Returns the verified byte length (`0` on `Directory`).
    #[must_use]
    pub const fn byte_length(&self) -> u64 {
        self.byte_length
    }

    /// Borrows the [`FilesystemReadContent`].
    #[must_use]
    pub const fn content(&self) -> &FilesystemReadContent {
        &self.content
    }

    /// Borrows the optional verified [`MerkleRootProduct`].
    #[must_use]
    pub const fn optional_verified_merkle_root(&self) -> Option<&MerkleRootProduct> {
        self.optional_verified_merkle_root.as_ref()
    }
}

impl FilesystemAtomicWriteOutcome {
    /// Enforces `committed_byte_length <= MAX_ATOMIC_WRITE_PAYLOAD_BYTES` and `settled_output_custody.is_single_use() == optional_single_use_commit_receipt.is_some()`.
    pub fn try_new(
        params: FilesystemAtomicWriteOutcomeParams,
    ) -> FilesystemAtomicWriteOutcomeReturn {
        if params.committed_byte_length > MAX_ATOMIC_WRITE_PAYLOAD_BYTES {
            return Err(FilesystemPortError::CommittedBytesExceedMaximum {
                actual_bytes: params.committed_byte_length,
                max_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
            });
        }
        let has_commit_receipt = params.optional_single_use_commit_receipt.is_some();
        if params.settled_output_custody.is_single_use() != has_commit_receipt {
            return Err(FilesystemPortError::SingleUseCustodyReceiptMismatch {
                settled_output_custody: params.settled_output_custody,
                has_commit_receipt,
            });
        }
        Ok(Self {
            staging_key: params.staging_key,
            committed_byte_length: params.committed_byte_length,
            settlement_kind: params.settlement_kind,
            provisional_backup_state: params.provisional_backup_state,
            settled_output_custody: params.settled_output_custody,
            optional_verified_merkle_root: params.optional_verified_merkle_root,
            optional_single_use_commit_receipt: params.optional_single_use_commit_receipt,
        })
    }

    /// Borrows the [`StagingTempKeyDescriptor`].
    #[must_use]
    pub const fn staging_key(&self) -> &StagingTempKeyDescriptor {
        &self.staging_key
    }

    /// Returns the committed target byte length (`0..=MAX_ATOMIC_WRITE_PAYLOAD_BYTES`).
    #[must_use]
    pub const fn committed_byte_length(&self) -> u64 {
        self.committed_byte_length
    }

    /// Returns the [`FilesystemAtomicWriteSettlement`] classification.
    #[must_use]
    pub const fn settlement_kind(&self) -> FilesystemAtomicWriteSettlement {
        self.settlement_kind
    }

    /// Returns the [`ProvisionalBackupOutcome`] classification.
    #[must_use]
    pub const fn provisional_backup_state(&self) -> ProvisionalBackupOutcome {
        self.provisional_backup_state
    }

    /// Returns the durable [`OutputSlotCustodyMode`].
    #[must_use]
    pub const fn settled_output_custody(&self) -> OutputSlotCustodyMode {
        self.settled_output_custody
    }

    /// Borrows the optional verified [`MerkleRootProduct`].
    #[must_use]
    pub const fn optional_verified_merkle_root(&self) -> Option<&MerkleRootProduct> {
        self.optional_verified_merkle_root.as_ref()
    }

    /// Returns the optional [`SingleUseCommitReceipt`].
    #[must_use]
    pub const fn optional_single_use_commit_receipt(&self) -> Option<SingleUseCommitReceipt> {
        self.optional_single_use_commit_receipt
    }
}

impl FilesystemOperationOutput {
    /// Projects this operation output onto its closed [`FilesystemOperationKind`].
    #[must_use]
    pub const fn operation_kind(&self) -> FilesystemOperationKind {
        match self {
            Self::DirectoryEnsured { .. } => FilesystemOperationKind::EnsureScopedDirectory,
            Self::ReadEntry(_) => FilesystemOperationKind::ReadCommittedEntry,
            Self::AtomicWriteCommitted(_) => FilesystemOperationKind::AtomicTempThenRenameWrite,
            Self::ProvisionalWriteFinalized { .. } => {
                FilesystemOperationKind::FinalizeProvisionalWrite
            }
            Self::ProvisionalWriteCompensated { .. } => {
                FilesystemOperationKind::CompensateProvisionalWrite
            }
            Self::ScopedEntryRemoved { .. } => FilesystemOperationKind::RemoveScopedEntry,
        }
    }
}

impl FilesystemOutput {
    /// Enforces operation-kind, path-form, permission-form, byte-ceiling, and `MerkleRootForm` agreement with `params.output_form` (`SI-05`, `PR-04`).
    pub fn try_new(params: FilesystemOutputParams) -> FilesystemOutputReturn {
        let actual_operation = params.detail.operation_kind();
        let expected_operation = params.output_form.operation_kind();
        if actual_operation != expected_operation {
            return Err(FilesystemPortError::OutputOperationMismatch {
                expected_operation,
                actual_operation,
            });
        }
        let actual_path_form = params.target_path.path_form_descriptor();
        let expected_path_form = params.output_form.committed_path_form();
        if actual_path_form != expected_path_form {
            return Err(FilesystemPortError::OutputPathFormMismatch {
                expected_path_form,
                actual_path_form,
            });
        }
        let expected_permission = params.output_form.applied_permission_form();
        if params.applied_permission != expected_permission {
            return Err(FilesystemPortError::OutputPermissionFormMismatch {
                expected_permission,
                actual_permission: params.applied_permission,
            });
        }

        let max_output_bytes = params.output_form.max_output_bytes();
        let expected_merkle_form = params.output_form.verified_merkle_root_form();

        match &params.detail {
            FilesystemOperationOutput::AtomicWriteCommitted(outcome) => {
                if outcome.committed_byte_length() > max_output_bytes {
                    return Err(FilesystemPortError::OutputBytesExceedDeclaredMaximum {
                        actual_bytes: outcome.committed_byte_length(),
                        max_output_bytes,
                    });
                }
                let actual_form = outcome
                    .optional_verified_merkle_root()
                    .map(MerkleRootProduct::form);
                if actual_form != expected_merkle_form {
                    return Err(FilesystemPortError::OutputMerkleRootFormMismatch {
                        expected_form: expected_merkle_form,
                        actual_form,
                    });
                }
            }
            FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Present(entry)) => {
                if entry.byte_length() > max_output_bytes {
                    return Err(FilesystemPortError::OutputBytesExceedDeclaredMaximum {
                        actual_bytes: entry.byte_length(),
                        max_output_bytes,
                    });
                }
                if entry.entry_kind() == FilesystemEntryKind::RegularFile {
                    let actual_form = entry
                        .optional_verified_merkle_root()
                        .map(MerkleRootProduct::form);
                    if actual_form != expected_merkle_form {
                        return Err(FilesystemPortError::OutputMerkleRootFormMismatch {
                            expected_form: expected_merkle_form,
                            actual_form,
                        });
                    }
                }
            }
            FilesystemOperationOutput::ReadEntry(FilesystemReadOutcome::Absent)
            | FilesystemOperationOutput::DirectoryEnsured { .. }
            | FilesystemOperationOutput::ProvisionalWriteFinalized { .. }
            | FilesystemOperationOutput::ProvisionalWriteCompensated { .. }
            | FilesystemOperationOutput::ScopedEntryRemoved { .. } => {}
        }

        Ok(Self {
            output_form: params.output_form,
            target_path: params.target_path,
            applied_permission: params.applied_permission,
            detail: params.detail,
        })
    }

    /// Returns the governing [`FilesystemOutputFormDescriptor`].
    #[must_use]
    pub const fn output_form(&self) -> FilesystemOutputFormDescriptor {
        self.output_form
    }

    /// Borrows the [`FilesystemTargetPath`].
    #[must_use]
    pub const fn target_path(&self) -> &FilesystemTargetPath {
        &self.target_path
    }

    /// Returns the applied or verified [`PrincipalPermissionFormDescriptor`].
    #[must_use]
    pub const fn applied_permission(&self) -> PrincipalPermissionFormDescriptor {
        self.applied_permission
    }

    /// Borrows the [`FilesystemOperationOutput`] detail.
    #[must_use]
    pub const fn detail(&self) -> &FilesystemOperationOutput {
        &self.detail
    }
}
