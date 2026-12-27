//! Implementations for closed failure-classification identifiers and [`RedbStorageError`] in [`super`].

use std::error::Error;
use std::fmt;

use filesystem_port::declaration::FilesystemDeclarationError;
use filesystem_port::error::{FilesystemDisposition, FilesystemError};
use storage_port::declaration::{StorageDeclarationError, StorageIdentifier};
use storage_port::error::{OptionalStdErrorSource, StorageDisposition};

use crate::declaration::RedbStorageDeclarationError;

use super::interface::{
    RedbCommitPhase, RedbEngineFailureKind, RedbEngineFailureStage, RedbStorageError,
    RedbTableInvariantViolation,
};

impl RedbEngineFailureStage {
    /// All six closed [`RedbEngineFailureStage`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 6] = [
        Self::DatabaseOpen,
        Self::TransactionBegin,
        Self::TableAccess,
        Self::CommitSync,
        Self::SavepointRestore,
        Self::Compaction,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this engine failure stage.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DatabaseOpen => "database_open",
            Self::TransactionBegin => "transaction_begin",
            Self::TableAccess => "table_access",
            Self::CommitSync => "commit_sync",
            Self::SavepointRestore => "savepoint_restore",
            Self::Compaction => "compaction",
        }
    }
}

impl fmt::Display for RedbEngineFailureStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl RedbEngineFailureKind {
    /// All seven closed [`RedbEngineFailureKind`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 7] = [
        Self::IoFailure,
        Self::CorruptedStore,
        Self::LockContention,
        Self::SchemaMismatch,
        Self::PreviousTransactionUncommitted,
        Self::OutOfSpace,
        Self::UpgradeRequired,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this engine failure kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::IoFailure => "io_failure",
            Self::CorruptedStore => "corrupted_store",
            Self::LockContention => "lock_contention",
            Self::SchemaMismatch => "schema_mismatch",
            Self::PreviousTransactionUncommitted => "previous_transaction_uncommitted",
            Self::OutOfSpace => "out_of_space",
            Self::UpgradeRequired => "upgrade_required",
        }
    }
}

impl fmt::Display for RedbEngineFailureKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl RedbCommitPhase {
    /// All three closed [`RedbCommitPhase`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 3] = [
        Self::PreDurableWrite,
        Self::InFlightCommit,
        Self::PostSettlement,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this commit phase.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PreDurableWrite => "pre_durable_write",
            Self::InFlightCommit => "in_flight_commit",
            Self::PostSettlement => "post_settlement",
        }
    }

    /// Maps this commit-lifecycle phase onto its exact [`StorageDisposition`] (`XA-03@v2`, `XA-04@v4`).
    #[must_use]
    pub const fn into_disposition(self) -> StorageDisposition {
        match self {
            Self::PreDurableWrite => StorageDisposition::PreEffectFailure,
            Self::InFlightCommit => StorageDisposition::AmbiguousInFlightFailure,
            Self::PostSettlement => StorageDisposition::SettledPostEffectFailure,
        }
    }
}

impl fmt::Display for RedbCommitPhase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl RedbTableInvariantViolation {
    /// All six closed [`RedbTableInvariantViolation`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 6] = [
        Self::KeyEncodingMalformed,
        Self::ValueEncodingMalformed,
        Self::CompareAndSwapConflict,
        Self::BudgetDomainViolation,
        Self::ObligatedHoldingEvictionRefused,
        Self::PersistedErrorForbidden,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this table-invariant violation.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::KeyEncodingMalformed => "key_encoding_malformed",
            Self::ValueEncodingMalformed => "value_encoding_malformed",
            Self::CompareAndSwapConflict => "compare_and_swap_conflict",
            Self::BudgetDomainViolation => "budget_domain_violation",
            Self::ObligatedHoldingEvictionRefused => "obligated_holding_eviction_refused",
            Self::PersistedErrorForbidden => "persisted_error_forbidden",
        }
    }
}

impl fmt::Display for RedbTableInvariantViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl RedbStorageError {
    /// Classifies this adapter member error onto its exact [`StorageDisposition`] (`XA-03@v2`, `XA-04@v4`).
    #[must_use]
    pub fn disposition(&self) -> StorageDisposition {
        match self {
            Self::Declaration(_)
            | Self::StorageDeclaration(_)
            | Self::FilesystemDeclaration(_)
            | Self::StoreRootOutOfScope { .. }
            | Self::TableInvariant { .. }
            | Self::CheckpointPrecondition { .. } => StorageDisposition::ValueRefusal,
            Self::Filesystem(inner) => match inner.disposition() {
                FilesystemDisposition::ValueRefusal => StorageDisposition::ValueRefusal,
                FilesystemDisposition::PreEffectFailure => StorageDisposition::PreEffectFailure,
                FilesystemDisposition::SettledPostEffectFailure => {
                    StorageDisposition::SettledPostEffectFailure
                }
                FilesystemDisposition::AmbiguousInFlightFailure => {
                    StorageDisposition::AmbiguousInFlightFailure
                }
            },
            Self::CallDeadlineExceeded { phase, .. } | Self::Engine { phase, .. } => {
                phase.into_disposition()
            }
        }
    }

    /// Borrows the preserved [`RedbStorageDeclarationError`] when present.
    #[must_use]
    pub fn declaration_error(&self) -> Option<&RedbStorageDeclarationError> {
        match self {
            Self::Declaration(inner) => Some(inner.as_ref()),
            Self::StorageDeclaration(_)
            | Self::FilesystemDeclaration(_)
            | Self::Filesystem(_)
            | Self::StoreRootOutOfScope { .. }
            | Self::TableInvariant { .. }
            | Self::CheckpointPrecondition { .. }
            | Self::CallDeadlineExceeded { .. }
            | Self::Engine { .. } => None,
        }
    }

    /// Borrows the preserved [`StorageDeclarationError`] when present.
    #[must_use]
    pub fn storage_declaration_error(&self) -> Option<&StorageDeclarationError> {
        match self {
            Self::StorageDeclaration(inner) => Some(inner.as_ref()),
            Self::Declaration(_)
            | Self::FilesystemDeclaration(_)
            | Self::Filesystem(_)
            | Self::StoreRootOutOfScope { .. }
            | Self::TableInvariant { .. }
            | Self::CheckpointPrecondition { .. }
            | Self::CallDeadlineExceeded { .. }
            | Self::Engine { .. } => None,
        }
    }

    /// Borrows the preserved [`FilesystemDeclarationError`] when present.
    #[must_use]
    pub fn filesystem_declaration_error(&self) -> Option<&FilesystemDeclarationError> {
        match self {
            Self::FilesystemDeclaration(inner) => Some(inner.as_ref()),
            Self::Declaration(_)
            | Self::StorageDeclaration(_)
            | Self::Filesystem(_)
            | Self::StoreRootOutOfScope { .. }
            | Self::TableInvariant { .. }
            | Self::CheckpointPrecondition { .. }
            | Self::CallDeadlineExceeded { .. }
            | Self::Engine { .. } => None,
        }
    }

    /// Borrows the preserved inner [`FilesystemError`] when present.
    #[must_use]
    pub fn filesystem_error(&self) -> Option<&FilesystemError> {
        match self {
            Self::Filesystem(inner) => Some(inner.as_ref()),
            Self::Declaration(_)
            | Self::StorageDeclaration(_)
            | Self::FilesystemDeclaration(_)
            | Self::StoreRootOutOfScope { .. }
            | Self::TableInvariant { .. }
            | Self::CheckpointPrecondition { .. }
            | Self::CallDeadlineExceeded { .. }
            | Self::Engine { .. } => None,
        }
    }
}

impl fmt::Display for RedbStorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let member = StorageIdentifier::Redb.name();
        match self {
            Self::Declaration(inner) => write!(f, "{member} declaration error: {inner}"),
            Self::StorageDeclaration(inner) => {
                write!(f, "{member} storage_declaration error: {inner}")
            }
            Self::FilesystemDeclaration(inner) => {
                write!(f, "{member} filesystem_declaration error: {inner}")
            }
            Self::Filesystem(inner) => write!(f, "{member} filesystem collaborator error: {inner}"),
            Self::StoreRootOutOfScope { store_root } => {
                write!(f, "{member} store_root_out_of_scope: {}", store_root.name())
            }
            Self::TableInvariant {
                table_id,
                violation,
            } => write!(
                f,
                "{member} table_invariant refusal on {}: {}",
                table_id.name(),
                violation.name()
            ),
            Self::CheckpointPrecondition {
                store_root,
                operation_kind,
            } => write!(
                f,
                "{member} checkpoint_precondition refusal on {} during {}",
                store_root.name(),
                operation_kind.name()
            ),
            Self::CallDeadlineExceeded {
                store_root,
                phase,
                deadline_millis,
            } => write!(
                f,
                "{member} call_deadline_exceeded on {} during {} (deadline_millis={deadline_millis})",
                store_root.name(),
                phase.name()
            ),
            Self::Engine {
                store_root,
                stage,
                kind,
                phase,
            } => write!(
                f,
                "{member} engine failure on {} at {} ({}, phase={})",
                store_root.name(),
                stage.name(),
                kind.name(),
                phase.name()
            ),
        }
    }
}

impl Error for RedbStorageError {
    fn source(&self) -> OptionalStdErrorSource<'_> {
        match self {
            Self::Declaration(inner) => Some(inner.as_ref()),
            Self::StorageDeclaration(inner) => Some(inner.as_ref()),
            Self::FilesystemDeclaration(inner) => Some(inner.as_ref()),
            Self::Filesystem(inner) => Some(inner.as_ref()),
            Self::StoreRootOutOfScope { .. }
            | Self::TableInvariant { .. }
            | Self::CheckpointPrecondition { .. }
            | Self::CallDeadlineExceeded { .. }
            | Self::Engine { .. } => None,
        }
    }
}
