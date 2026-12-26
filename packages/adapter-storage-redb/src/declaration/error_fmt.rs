//! Error conversions, secret-free [`fmt::Display`] formatting, and [`Error::source`]
//! implementations for [`RedbStorageDeclarationError`].

use std::error::Error;
use std::fmt;

use storage_port::declaration::StorageDeclarationError;

use super::interface::RedbStorageDeclarationError;

impl From<StorageDeclarationError> for RedbStorageDeclarationError {
    fn from(source: StorageDeclarationError) -> Self {
        Self::StorageDeclaration(source)
    }
}

impl fmt::Display for RedbStorageDeclarationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StorageDeclaration(source) => {
                write!(f, "redb storage declaration upstream error: {source}")
            }
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized redb storage declaration identifier `{unrecognized_name}` in domain `{}`",
                domain.name()
            ),
            Self::UnexpectedMemberIdentifier { actual_identifier } => write!(
                f,
                "unexpected storage member identifier `{}`; expected `redb`",
                actual_identifier.name()
            ),
            Self::UnsupportedSchemaVersionRange {
                min_retained,
                max_supported,
            } => write!(
                f,
                "unsupported redb schema version range `{}..={}`; expected `v1..=v1`",
                min_retained.name(),
                max_supported.name()
            ),
            Self::UnexpectedOperationBatchCeiling {
                expected_max_operations,
                actual_max_operations,
            } => write!(
                f,
                "unexpected redb transaction batch ceiling {actual_max_operations}; expected {expected_max_operations}"
            ),
            Self::MissingRequiredCrossSlotRelation { missing_relation } => write!(
                f,
                "redb storage declaration missing required cross-slot relation `{}`",
                missing_relation.name()
            ),
            Self::UnexpectedInnerBacking { actual_backing } => write!(
                f,
                "unexpected redb inner backing `{}`; expected `scoped_filesystem`",
                actual_backing.name()
            ),
            Self::InvalidFinalityContract => write!(
                f,
                "redb storage declaration violated ACID resumable finality with zero post-effect refusals"
            ),
            Self::ScopeSettingsMismatch { scope_kind } => write!(
                f,
                "redb storage declaration settings and derived forms disagreed with scope `{}`",
                scope_kind.name()
            ),
            Self::NoTableSchemasForScopedStoreRoots => write!(
                f,
                "holder-scoped store roots matched zero table schemas for redb storage declaration"
            ),
            Self::CacheSizeOutOfBounds {
                actual_bytes,
                min_bytes,
                max_bytes,
            } => write!(
                f,
                "redb cache size {actual_bytes} bytes is outside inclusive bounds {min_bytes}..={max_bytes}"
            ),
            Self::CallDeadlineOutOfBounds {
                actual_millis,
                min_millis,
                max_millis,
            } => write!(
                f,
                "redb call deadline {actual_millis} ms is outside inclusive bounds {min_millis}..={max_millis}"
            ),
            Self::StoreRootScopeWideningRefused { disallowed_root } => write!(
                f,
                "cannot widen holder-scoped redb declaration with store root `{}`",
                disallowed_root.name()
            ),
            Self::CacheSizeWideningRefused {
                parent_cache_size_bytes,
                requested_cache_size_bytes,
            } => write!(
                f,
                "cannot widen redb cache size from {parent_cache_size_bytes} to {requested_cache_size_bytes} bytes"
            ),
            Self::CallDeadlineWideningRefused {
                parent_deadline_millis,
                requested_deadline_millis,
            } => write!(
                f,
                "cannot widen redb call deadline from {parent_deadline_millis} to {requested_deadline_millis} ms"
            ),
            Self::DatabasePathNarrowingMismatch => write!(
                f,
                "cannot repoint database_path while narrowing an already holder-scoped redb declaration"
            ),
            Self::PlanStoreRootOutOfScope { store_root } => write!(
                f,
                "stage plan store root `{}` is outside redb declaration scope",
                store_root.name()
            ),
            Self::PlanTableSchemaUnaccepted { table_schema } => write!(
                f,
                "stage plan table schema `{}` is not accepted by redb declaration",
                table_schema.name()
            ),
            Self::PlanTransactionFormUnaccepted { transaction_form } => write!(
                f,
                "stage plan transaction form `{}` is not accepted by redb declaration",
                transaction_form.name()
            ),
            Self::PlanBatchOperationsExceedCeiling {
                requested_operations,
                max_operations,
            } => write!(
                f,
                "stage plan batch size {requested_operations} exceeds redb ceiling {max_operations}"
            ),
            Self::PlanCheckpointFormUnaccepted { checkpoint_form } => write!(
                f,
                "stage plan checkpoint form `{}` is not accepted by redb declaration",
                checkpoint_form.name()
            ),
            Self::PlanSchemaVersionOutsideRetainedRange { schema_version } => write!(
                f,
                "stage plan schema version `{}` is outside redb retained range",
                schema_version.name()
            ),
        }
    }
}

impl Error for RedbStorageDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::StorageDeclaration(source) => Some(source),
            Self::UnknownIdentifierName { .. }
            | Self::UnexpectedMemberIdentifier { .. }
            | Self::UnsupportedSchemaVersionRange { .. }
            | Self::UnexpectedOperationBatchCeiling { .. }
            | Self::MissingRequiredCrossSlotRelation { .. }
            | Self::UnexpectedInnerBacking { .. }
            | Self::InvalidFinalityContract
            | Self::ScopeSettingsMismatch { .. }
            | Self::NoTableSchemasForScopedStoreRoots
            | Self::CacheSizeOutOfBounds { .. }
            | Self::CallDeadlineOutOfBounds { .. }
            | Self::StoreRootScopeWideningRefused { .. }
            | Self::CacheSizeWideningRefused { .. }
            | Self::CallDeadlineWideningRefused { .. }
            | Self::DatabasePathNarrowingMismatch
            | Self::PlanStoreRootOutOfScope { .. }
            | Self::PlanTableSchemaUnaccepted { .. }
            | Self::PlanTransactionFormUnaccepted { .. }
            | Self::PlanBatchOperationsExceedCeiling { .. }
            | Self::PlanCheckpointFormUnaccepted { .. }
            | Self::PlanSchemaVersionOutsideRetainedRange { .. } => None,
        }
    }
}
