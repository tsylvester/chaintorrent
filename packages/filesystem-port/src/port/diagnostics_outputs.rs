//! Metadata-only `Debug` and `Display` implementations and `#[cfg(any(test, feature = "test-support"))]` constant-time-preserving equality for [`super`] read, atomic-write, operation, and boundary outputs.

use std::fmt::{Debug, Display, Formatter};

use protocol_products::merkle_commitment::MerkleRootProduct;

use super::interface::{
    FilesystemAtomicWriteOutcome, FilesystemOperationOutput, FilesystemOutput,
    FilesystemReadContent, FilesystemReadEntry, FilesystemReadOutcome,
};

impl Debug for FilesystemReadContent {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DirectoryMetadataOnly => f.write_str("DirectoryMetadataOnly"),
            Self::PublicOrAtRestCiphertext(bytes) => f
                .debug_struct("PublicOrAtRestCiphertext")
                .field("byte_length", &bytes.len())
                .finish(),
            Self::CustodyProtectedSecret(secret) => f
                .debug_struct("CustodyProtectedSecret")
                .field("form_descriptor", &secret.form_descriptor())
                .finish(),
        }
    }
}

impl Display for FilesystemReadContent {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DirectoryMetadataOnly => f.write_str("DirectoryMetadataOnly"),
            Self::PublicOrAtRestCiphertext(bytes) => {
                write!(f, "PublicOrAtRestCiphertext(byte_length={})", bytes.len())
            }
            Self::CustodyProtectedSecret(secret) => {
                write!(f, "CustodyProtectedSecret({})", secret.form_descriptor())
            }
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for FilesystemReadContent {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::DirectoryMetadataOnly, Self::DirectoryMetadataOnly) => true,
            (Self::PublicOrAtRestCiphertext(lhs), Self::PublicOrAtRestCiphertext(rhs)) => {
                lhs == rhs
            }
            (Self::CustodyProtectedSecret(lhs), Self::CustodyProtectedSecret(rhs)) => lhs == rhs,
            (
                Self::DirectoryMetadataOnly,
                Self::PublicOrAtRestCiphertext(_) | Self::CustodyProtectedSecret(_),
            )
            | (
                Self::PublicOrAtRestCiphertext(_),
                Self::DirectoryMetadataOnly | Self::CustodyProtectedSecret(_),
            )
            | (
                Self::CustodyProtectedSecret(_),
                Self::DirectoryMetadataOnly | Self::PublicOrAtRestCiphertext(_),
            ) => false,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for FilesystemReadContent {}

impl Debug for FilesystemReadEntry {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FilesystemReadEntry")
            .field("entry_kind", &self.entry_kind)
            .field("observed_permission", &self.observed_permission)
            .field("byte_length", &self.byte_length)
            .field("content", &self.content)
            .field(
                "optional_verified_merkle_root_form",
                &self
                    .optional_verified_merkle_root
                    .as_ref()
                    .map(MerkleRootProduct::form),
            )
            .finish()
    }
}

impl Display for FilesystemReadEntry {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "FilesystemReadEntry(kind={}, perm={}, bytes={}, content={})",
            self.entry_kind.name(),
            self.observed_permission.name(),
            self.byte_length,
            self.content
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for FilesystemReadEntry {
    fn eq(&self, other: &Self) -> bool {
        self.entry_kind == other.entry_kind
            && self.observed_permission == other.observed_permission
            && self.byte_length == other.byte_length
            && self.content == other.content
            && self.optional_verified_merkle_root == other.optional_verified_merkle_root
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for FilesystemReadEntry {}

impl Debug for FilesystemReadOutcome {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Absent => f.write_str("Absent"),
            Self::Present(entry) => f.debug_tuple("Present").field(entry).finish(),
        }
    }
}

impl Display for FilesystemReadOutcome {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Absent => f.write_str("FilesystemReadOutcome::Absent"),
            Self::Present(entry) => write!(f, "FilesystemReadOutcome::Present({entry})"),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for FilesystemReadOutcome {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Absent, Self::Absent) => true,
            (Self::Present(lhs), Self::Present(rhs)) => lhs == rhs,
            (Self::Absent, Self::Present(_)) | (Self::Present(_), Self::Absent) => false,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for FilesystemReadOutcome {}

impl Debug for FilesystemAtomicWriteOutcome {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FilesystemAtomicWriteOutcome")
            .field("staging_key", &self.staging_key)
            .field("committed_byte_length", &self.committed_byte_length)
            .field("settlement_kind", &self.settlement_kind)
            .field("provisional_backup_state", &self.provisional_backup_state)
            .field("settled_output_custody", &self.settled_output_custody)
            .field(
                "optional_verified_merkle_root_form",
                &self
                    .optional_verified_merkle_root
                    .as_ref()
                    .map(MerkleRootProduct::form),
            )
            .field(
                "optional_single_use_commit_receipt",
                &self.optional_single_use_commit_receipt,
            )
            .finish()
    }
}

impl Display for FilesystemAtomicWriteOutcome {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "FilesystemAtomicWriteOutcome(bytes={}, settlement={}, backup={}, custody={})",
            self.committed_byte_length,
            self.settlement_kind.name(),
            self.provisional_backup_state.name(),
            self.settled_output_custody.name()
        )
    }
}

impl Debug for FilesystemOperationOutput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DirectoryEnsured {
                created_directory,
                staging_directory_ensured,
            } => f
                .debug_struct("DirectoryEnsured")
                .field("created_directory", created_directory)
                .field("staging_directory_ensured", staging_directory_ensured)
                .finish(),
            Self::ReadEntry(outcome) => f.debug_tuple("ReadEntry").field(outcome).finish(),
            Self::AtomicWriteCommitted(outcome) => f
                .debug_tuple("AtomicWriteCommitted")
                .field(outcome)
                .finish(),
            Self::ProvisionalWriteFinalized {
                provisional_staging_key,
                retired_backup_file,
            } => f
                .debug_struct("ProvisionalWriteFinalized")
                .field("provisional_staging_key", provisional_staging_key)
                .field("retired_backup_file", retired_backup_file)
                .finish(),
            Self::ProvisionalWriteCompensated {
                provisional_staging_key,
                rollback_mode,
                restored_or_removed,
            } => f
                .debug_struct("ProvisionalWriteCompensated")
                .field("provisional_staging_key", provisional_staging_key)
                .field("rollback_mode", rollback_mode)
                .field("restored_or_removed", restored_or_removed)
                .finish(),
            Self::ScopedEntryRemoved {
                existed_prior_to_removal,
            } => f
                .debug_struct("ScopedEntryRemoved")
                .field("existed_prior_to_removal", existed_prior_to_removal)
                .finish(),
        }
    }
}

impl Display for FilesystemOperationOutput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DirectoryEnsured {
                created_directory,
                staging_directory_ensured,
            } => write!(
                f,
                "DirectoryEnsured(created={created_directory}, staging_ensured={staging_directory_ensured})"
            ),
            Self::ReadEntry(outcome) => write!(f, "ReadEntry({outcome})"),
            Self::AtomicWriteCommitted(outcome) => write!(f, "AtomicWriteCommitted({outcome})"),
            Self::ProvisionalWriteFinalized {
                retired_backup_file,
                ..
            } => write!(
                f,
                "ProvisionalWriteFinalized(retired_backup={retired_backup_file})"
            ),
            Self::ProvisionalWriteCompensated {
                rollback_mode,
                restored_or_removed,
                ..
            } => write!(
                f,
                "ProvisionalWriteCompensated(mode={}, changed={restored_or_removed})",
                rollback_mode.name()
            ),
            Self::ScopedEntryRemoved {
                existed_prior_to_removal,
            } => write!(f, "ScopedEntryRemoved(existed={existed_prior_to_removal})"),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for FilesystemOperationOutput {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::DirectoryEnsured {
                    created_directory: l_created,
                    staging_directory_ensured: l_staging,
                },
                Self::DirectoryEnsured {
                    created_directory: r_created,
                    staging_directory_ensured: r_staging,
                },
            ) => l_created == r_created && l_staging == r_staging,
            (Self::ReadEntry(lhs), Self::ReadEntry(rhs)) => lhs == rhs,
            (Self::AtomicWriteCommitted(lhs), Self::AtomicWriteCommitted(rhs)) => lhs == rhs,
            (
                Self::ProvisionalWriteFinalized {
                    provisional_staging_key: l_key,
                    retired_backup_file: l_ret,
                },
                Self::ProvisionalWriteFinalized {
                    provisional_staging_key: r_key,
                    retired_backup_file: r_ret,
                },
            ) => l_key == r_key && l_ret == r_ret,
            (
                Self::ProvisionalWriteCompensated {
                    provisional_staging_key: l_key,
                    rollback_mode: l_mode,
                    restored_or_removed: l_chg,
                },
                Self::ProvisionalWriteCompensated {
                    provisional_staging_key: r_key,
                    rollback_mode: r_mode,
                    restored_or_removed: r_chg,
                },
            ) => l_key == r_key && l_mode == r_mode && l_chg == r_chg,
            (
                Self::ScopedEntryRemoved {
                    existed_prior_to_removal: lhs,
                },
                Self::ScopedEntryRemoved {
                    existed_prior_to_removal: rhs,
                },
            ) => lhs == rhs,
            (
                Self::DirectoryEnsured { .. },
                Self::ReadEntry(_)
                | Self::AtomicWriteCommitted(_)
                | Self::ProvisionalWriteFinalized { .. }
                | Self::ProvisionalWriteCompensated { .. }
                | Self::ScopedEntryRemoved { .. },
            )
            | (
                Self::ReadEntry(_),
                Self::DirectoryEnsured { .. }
                | Self::AtomicWriteCommitted(_)
                | Self::ProvisionalWriteFinalized { .. }
                | Self::ProvisionalWriteCompensated { .. }
                | Self::ScopedEntryRemoved { .. },
            )
            | (
                Self::AtomicWriteCommitted(_),
                Self::DirectoryEnsured { .. }
                | Self::ReadEntry(_)
                | Self::ProvisionalWriteFinalized { .. }
                | Self::ProvisionalWriteCompensated { .. }
                | Self::ScopedEntryRemoved { .. },
            )
            | (
                Self::ProvisionalWriteFinalized { .. },
                Self::DirectoryEnsured { .. }
                | Self::ReadEntry(_)
                | Self::AtomicWriteCommitted(_)
                | Self::ProvisionalWriteCompensated { .. }
                | Self::ScopedEntryRemoved { .. },
            )
            | (
                Self::ProvisionalWriteCompensated { .. },
                Self::DirectoryEnsured { .. }
                | Self::ReadEntry(_)
                | Self::AtomicWriteCommitted(_)
                | Self::ProvisionalWriteFinalized { .. }
                | Self::ScopedEntryRemoved { .. },
            )
            | (
                Self::ScopedEntryRemoved { .. },
                Self::DirectoryEnsured { .. }
                | Self::ReadEntry(_)
                | Self::AtomicWriteCommitted(_)
                | Self::ProvisionalWriteFinalized { .. }
                | Self::ProvisionalWriteCompensated { .. },
            ) => false,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for FilesystemOperationOutput {}

impl Debug for FilesystemOutput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FilesystemOutput")
            .field("output_form", &self.output_form)
            .field("target_path_form", &self.target_path.path_form_descriptor())
            .field("applied_permission", &self.applied_permission)
            .field("detail", &self.detail)
            .finish()
    }
}

impl Display for FilesystemOutput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "FilesystemOutput(op={}, scope={}, perm={}, detail={})",
            self.output_form.operation_kind().name(),
            self.output_form.holder_scope().name(),
            self.applied_permission.name(),
            self.detail
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for FilesystemOutput {
    fn eq(&self, other: &Self) -> bool {
        self.output_form == other.output_form
            && self.target_path == other.target_path
            && self.applied_permission == other.applied_permission
            && self.detail == other.detail
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for FilesystemOutput {}
