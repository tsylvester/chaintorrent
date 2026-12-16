//! Closed identifier `ALL` arrays, canonical spellings, wire codes, boundary admissions, and classification
//! projections for [`super`].

use super::interface::{
    InternalAdmissionReturn, StorageBudgetDomain, StorageBudgetDomainAdmissionReturn,
    StorageCheckpointOperationKind, StorageCheckpointOperationKindAdmissionReturn,
    StorageCrashRepetitionBehavior, StorageCrashRepetitionBehaviorAdmissionReturn,
    StorageCrossSlotRelation, StorageCrossSlotRelationAdmissionReturn, StorageDeclarationDomain,
    StorageDeclarationDomainAdmissionReturn, StorageDeclarationError, StorageEncodingVersion,
    StorageEncodingVersionAdmissionReturn, StorageFinalityMode, StorageFinalityModeAdmissionReturn,
    StorageHoldingKind, StorageHoldingKindAdmissionReturn, StorageIdentifier,
    StorageIdentifierAdmissionReturn, StorageInheritedProperty,
    StorageInheritedPropertyAdmissionReturn, StorageInnerBackingKind,
    StorageInnerBackingKindAdmissionReturn, StorageInputSlot, StorageInputSlotAdmissionReturn,
    StorageIsolationLevel, StorageIsolationLevelAdmissionReturn, StorageProductKind,
    StorageProductKindAdmissionReturn, StorageRecordOperationKind,
    StorageRecordOperationKindAdmissionReturn, StorageRootIdentifier,
    StorageRootIdentifierAdmissionReturn, StorageSchemaVersion,
    StorageSchemaVersionAdmissionReturn, StorageTableId, StorageTableIdAdmissionReturn,
    StorageTransactionMode, StorageTransactionModeAdmissionReturn,
};

pub(super) fn admit_by_name<T: Copy>(
    all: &[T],
    name_of: fn(T) -> &'static str,
    domain: StorageDeclarationDomain,
    candidate: &str,
) -> InternalAdmissionReturn<T> {
    for variant in all {
        if name_of(*variant) == candidate {
            return Ok(*variant);
        }
    }
    Err(StorageDeclarationError::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

pub(super) fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_of: fn(T) -> u8,
    domain: StorageDeclarationDomain,
    wire_code: u8,
) -> InternalAdmissionReturn<T> {
    for variant in all {
        if code_of(*variant) == wire_code {
            return Ok(*variant);
        }
    }
    Err(StorageDeclarationError::UnknownWireCode { domain, wire_code })
}

pub(super) const fn is_schema_wire_code_within_retained_range(
    self_wire_code: u8,
    min_retained_wire_code: u8,
    max_supported_wire_code: u8,
) -> bool {
    min_retained_wire_code <= self_wire_code && self_wire_code <= max_supported_wire_code
}

macro_rules! impl_closed_identifier_admissions {
    ($ty:ty, $ret:ty, $domain:expr) => {
        impl $ty {
            /// Admits a canonical lowercase snake-case boundary spelling into [`Self`].
            pub fn try_from_name(name: &str) -> $ret {
                admit_by_name(&Self::ALL, Self::name, $domain, name)
            }

            /// Admits a nonzero `u8` boundary wire code into [`Self`].
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                admit_by_wire_code(&Self::ALL, Self::wire_code, $domain, wire_code)
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = StorageDeclarationError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = StorageDeclarationError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

macro_rules! impl_parameterless_closed_identifier {
    ($ty:ty, $len:expr, $ret:ty, $domain:expr, [ $(($var:ident, $name:literal, $code:expr)),+ $(,)? ]) => {
        impl $ty {
            /// Complete ordered array of all closed variants in ascending `Ord` and `wire_code` order.
            pub const ALL: [Self; $len] = [ $(Self::$var),+ ];

            /// Total canonical lowercase snake-case spelling for this closed identifier.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::$var => $name,)+
                }
            }

            /// Distinct nonzero `u8` wire code for this closed identifier (`0_u8` reserved).
            #[must_use]
            pub const fn wire_code(self) -> u8 {
                match self {
                    $(Self::$var => $code,)+
                }
            }
        }
        impl_closed_identifier_admissions!($ty, $ret, $domain);
    };
}

impl_parameterless_closed_identifier!(
    StorageDeclarationDomain,
    24,
    StorageDeclarationDomainAdmissionReturn,
    StorageDeclarationDomain::Domain,
    [
        (Domain, "domain", 1_u8),
        (StorageMember, "storage_member", 2_u8),
        (EncodingVersion, "encoding_version", 3_u8),
        (SchemaVersion, "schema_version", 4_u8),
        (StoreRoot, "store_root", 5_u8),
        (BudgetDomain, "budget_domain", 6_u8),
        (TableId, "table_id", 7_u8),
        (HoldingKind, "holding_kind", 8_u8),
        (TransactionMode, "transaction_mode", 9_u8),
        (IsolationLevel, "isolation_level", 10_u8),
        (RecordOperationKind, "record_operation_kind", 11_u8),
        (CheckpointOperationKind, "checkpoint_operation_kind", 12_u8),
        (InputSlot, "input_slot", 13_u8),
        (InheritedProperty, "inherited_property", 14_u8),
        (FinalityMode, "finality_mode", 15_u8),
        (CrashRepetition, "crash_repetition", 16_u8),
        (InnerBackingKind, "inner_backing_kind", 17_u8),
        (CrossSlotRelation, "cross_slot_relation", 18_u8),
        (ProductKind, "product_kind", 19_u8),
        (TableSchemaForm, "table_schema_form", 20_u8),
        (TransactionForm, "transaction_form", 21_u8),
        (TransactionResultForm, "transaction_result_form", 22_u8),
        (CheckpointForm, "checkpoint_form", 23_u8),
        (CheckpointResultForm, "checkpoint_result_form", 24_u8)
    ]
);
impl_parameterless_closed_identifier!(
    StorageIdentifier,
    1,
    StorageIdentifierAdmissionReturn,
    StorageDeclarationDomain::StorageMember,
    [(Redb, "redb", 1_u8)]
);
impl_parameterless_closed_identifier!(
    StorageEncodingVersion,
    1,
    StorageEncodingVersionAdmissionReturn,
    StorageDeclarationDomain::EncodingVersion,
    [(V1, "v1", 1_u8)]
);
impl_parameterless_closed_identifier!(
    StorageSchemaVersion,
    1,
    StorageSchemaVersionAdmissionReturn,
    StorageDeclarationDomain::SchemaVersion,
    [(V1, "v1", 1_u8)]
);

impl StorageSchemaVersion {
    /// Checks whether `self` lies within `[min_retained..=max_supported]` by ordered wire code.
    #[must_use]
    pub const fn is_within_retained_range(self, min_retained: Self, max_supported: Self) -> bool {
        is_schema_wire_code_within_retained_range(
            self.wire_code(),
            min_retained.wire_code(),
            max_supported.wire_code(),
        )
    }
}

impl_parameterless_closed_identifier!(
    StorageRootIdentifier,
    6,
    StorageRootIdentifierAdmissionReturn,
    StorageDeclarationDomain::StoreRoot,
    [
        (Configuration, "configuration", 1_u8),
        (PlaintextCas, "plaintext_cas", 2_u8),
        (OwnedCiphertext, "owned_ciphertext", 3_u8),
        (JobStore, "job_store", 4_u8),
        (LogsAndMetrics, "logs_and_metrics", 5_u8),
        (Temporary, "temporary", 6_u8)
    ]
);
impl_parameterless_closed_identifier!(
    StorageBudgetDomain,
    3,
    StorageBudgetDomainAdmissionReturn,
    StorageDeclarationDomain::BudgetDomain,
    [
        (TransactionalMetadata, "transactional_metadata", 1_u8),
        (PlaintextCas, "plaintext_cas", 2_u8),
        (CiphertextStore, "ciphertext_store", 3_u8)
    ]
);
impl_parameterless_closed_identifier!(
    StorageHoldingKind,
    2,
    StorageHoldingKindAdmissionReturn,
    StorageDeclarationDomain::HoldingKind,
    [
        (Obligated, "obligated", 1_u8),
        (Voluntary, "voluntary", 2_u8)
    ]
);

impl StorageHoldingKind {
    /// Returns `false` on [`Self::Obligated`] and `true` on [`Self::Voluntary`] (`SW-05`).
    #[must_use]
    pub const fn is_evictable(self) -> bool {
        match self {
            Self::Obligated => false,
            Self::Voluntary => true,
        }
    }

    /// Merges two retention classifications, preserving [`Self::Obligated`] whenever either input is obligated (`SW-05`).
    #[must_use]
    pub const fn merge_retention(self, other: Self) -> Self {
        match (self, other) {
            (Self::Obligated, Self::Obligated | Self::Voluntary)
            | (Self::Voluntary, Self::Obligated) => Self::Obligated,
            (Self::Voluntary, Self::Voluntary) => Self::Voluntary,
        }
    }
}

impl_parameterless_closed_identifier!(
    StorageTableId,
    11,
    StorageTableIdAdmissionReturn,
    StorageDeclarationDomain::TableId,
    [
        (Jobs, "jobs", 1_u8),
        (Resolutions, "resolutions", 2_u8),
        (CiphertextIndex, "ciphertext_index", 3_u8),
        (CasIndex, "cas_index", 4_u8),
        (Entitlements, "entitlements", 5_u8),
        (Requests, "requests", 6_u8),
        (Independence, "independence", 7_u8),
        (StateViews, "state_views", 8_u8),
        (Settings, "settings", 9_u8),
        (Health, "health", 10_u8),
        (ConsentTrace, "consent_trace", 11_u8)
    ]
);

impl StorageTableId {
    /// Projects this table identifier onto its owning [`StorageBudgetDomain`] (`SW-05`).
    #[must_use]
    pub const fn budget_domain(self) -> StorageBudgetDomain {
        match self {
            Self::CiphertextIndex => StorageBudgetDomain::CiphertextStore,
            Self::CasIndex => StorageBudgetDomain::PlaintextCas,
            Self::Jobs
            | Self::Resolutions
            | Self::Entitlements
            | Self::Requests
            | Self::Independence
            | Self::StateViews
            | Self::Settings
            | Self::Health
            | Self::ConsentTrace => StorageBudgetDomain::TransactionalMetadata,
        }
    }

    /// Projects this table identifier onto its owning [`StorageRootIdentifier`].
    #[must_use]
    pub const fn store_root(self) -> StorageRootIdentifier {
        match self {
            Self::Jobs
            | Self::Resolutions
            | Self::Requests
            | Self::Independence
            | Self::StateViews => StorageRootIdentifier::JobStore,
            Self::CiphertextIndex => StorageRootIdentifier::OwnedCiphertext,
            Self::CasIndex => StorageRootIdentifier::PlaintextCas,
            Self::Entitlements | Self::Settings | Self::ConsentTrace => {
                StorageRootIdentifier::Configuration
            }
            Self::Health => StorageRootIdentifier::LogsAndMetrics,
        }
    }
}

impl_parameterless_closed_identifier!(
    StorageTransactionMode,
    2,
    StorageTransactionModeAdmissionReturn,
    StorageDeclarationDomain::TransactionMode,
    [
        (ReadOnlySnapshot, "read_only_snapshot", 1_u8),
        (ReadWriteAtomic, "read_write_atomic", 2_u8)
    ]
);

impl StorageTransactionMode {
    /// Returns whether transactions in this mode mutate durable table state.
    #[must_use]
    pub const fn mutates_state(self) -> bool {
        match self {
            Self::ReadOnlySnapshot => false,
            Self::ReadWriteAtomic => true,
        }
    }
}

impl_parameterless_closed_identifier!(
    StorageIsolationLevel,
    1,
    StorageIsolationLevelAdmissionReturn,
    StorageDeclarationDomain::IsolationLevel,
    [(SnapshotSerializable, "snapshot_serializable", 1_u8)]
);
impl_parameterless_closed_identifier!(
    StorageRecordOperationKind,
    5,
    StorageRecordOperationKindAdmissionReturn,
    StorageDeclarationDomain::RecordOperationKind,
    [
        (GetByKey, "get_by_key", 1_u8),
        (RangeScan, "range_scan", 2_u8),
        (UpsertRecord, "upsert_record", 3_u8),
        (CompareAndSwapRecord, "compare_and_swap_record", 4_u8),
        (DeleteByKey, "delete_by_key", 5_u8)
    ]
);

impl StorageRecordOperationKind {
    /// Returns whether this per-record operation mutates table state.
    #[must_use]
    pub const fn is_mutation(self) -> bool {
        match self {
            Self::GetByKey | Self::RangeScan => false,
            Self::UpsertRecord | Self::CompareAndSwapRecord | Self::DeleteByKey => true,
        }
    }
}

impl_parameterless_closed_identifier!(
    StorageCheckpointOperationKind,
    5,
    StorageCheckpointOperationKindAdmissionReturn,
    StorageDeclarationDomain::CheckpointOperationKind,
    [
        (
            CreateConsistentCheckpoint,
            "create_consistent_checkpoint",
            1_u8
        ),
        (
            VerifyCheckpointIntegrity,
            "verify_checkpoint_integrity",
            2_u8
        ),
        (PrepareSchemaMigration, "prepare_schema_migration", 3_u8),
        (CommitSchemaMigration, "commit_schema_migration", 4_u8),
        (RollbackToCheckpoint, "rollback_to_checkpoint", 5_u8)
    ]
);

impl StorageCheckpointOperationKind {
    /// Returns whether this checkpoint operation mutates store-root or checkpoint state.
    #[must_use]
    pub const fn mutates_state(self) -> bool {
        match self {
            Self::VerifyCheckpointIntegrity => false,
            Self::CreateConsistentCheckpoint
            | Self::PrepareSchemaMigration
            | Self::CommitSchemaMigration
            | Self::RollbackToCheckpoint => true,
        }
    }

    /// Returns whether this checkpoint operation requires a [`super::SingleUseStorageCheckpointTicket`].
    #[must_use]
    pub const fn requires_single_use_ticket(self) -> bool {
        match self {
            Self::PrepareSchemaMigration | Self::CommitSchemaMigration => true,
            Self::CreateConsistentCheckpoint
            | Self::VerifyCheckpointIntegrity
            | Self::RollbackToCheckpoint => false,
        }
    }
}

impl_parameterless_closed_identifier!(
    StorageInputSlot,
    4,
    StorageInputSlotAdmissionReturn,
    StorageDeclarationDomain::InputSlot,
    [
        (TableSchemaSlot, "table_schema_slot", 1_u8),
        (TransactionRequestSlot, "transaction_request_slot", 2_u8),
        (CheckpointRequestSlot, "checkpoint_request_slot", 3_u8),
        (MigrationTicketSlot, "migration_ticket_slot", 4_u8)
    ]
);
impl_parameterless_closed_identifier!(
    StorageInheritedProperty,
    7,
    StorageInheritedPropertyAdmissionReturn,
    StorageDeclarationDomain::InheritedProperty,
    [
        (TableSchema, "table_schema", 1_u8),
        (TransactionMode, "transaction_mode", 2_u8),
        (FencingRequirement, "fencing_requirement", 3_u8),
        (StoreRoot, "store_root", 4_u8),
        (SourceSchemaVersion, "source_schema_version", 5_u8),
        (TargetSchemaVersion, "target_schema_version", 6_u8),
        (CheckpointOperation, "checkpoint_operation", 7_u8)
    ]
);
impl_parameterless_closed_identifier!(
    StorageProductKind,
    5,
    StorageProductKindAdmissionReturn,
    StorageDeclarationDomain::ProductKind,
    [
        (TransactionRequest, "transaction_request", 1_u8),
        (TransactionResponse, "transaction_response", 2_u8),
        (
            SingleUseCheckpointTicket,
            "single_use_checkpoint_ticket",
            3_u8
        ),
        (CheckpointRequest, "checkpoint_request", 4_u8),
        (CheckpointResponse, "checkpoint_response", 5_u8)
    ]
);
impl_parameterless_closed_identifier!(
    StorageFinalityMode,
    3,
    StorageFinalityModeAdmissionReturn,
    StorageDeclarationDomain::FinalityMode,
    [
        (Compensable, "compensable", 1_u8),
        (Resumable, "resumable", 2_u8),
        (Terminal, "terminal", 3_u8)
    ]
);
impl_parameterless_closed_identifier!(
    StorageCrashRepetitionBehavior,
    2,
    StorageCrashRepetitionBehaviorAdmissionReturn,
    StorageDeclarationDomain::CrashRepetition,
    [
        (ReadOnlyIdempotent, "read_only_idempotent", 1_u8),
        (
            AcidRollbackAndKeyIdempotent,
            "acid_rollback_and_key_idempotent",
            2_u8
        )
    ]
);
impl_parameterless_closed_identifier!(
    StorageInnerBackingKind,
    2,
    StorageInnerBackingKindAdmissionReturn,
    StorageDeclarationDomain::InnerBackingKind,
    [
        (None, "none", 1_u8),
        (ScopedFilesystem, "scoped_filesystem", 2_u8)
    ]
);
impl_parameterless_closed_identifier!(
    StorageCrossSlotRelation,
    5,
    StorageCrossSlotRelationAdmissionReturn,
    StorageDeclarationDomain::CrossSlotRelation,
    [
        (
            TransactionOperationsMatchTableSchema,
            "transaction_operations_match_table_schema",
            1_u8
        ),
        (
            SeparateCasAndCiphertextBudgets,
            "separate_cas_and_ciphertext_budgets",
            2_u8
        ),
        (
            MigrationTicketMatchesCheckpointForm,
            "migration_ticket_matches_checkpoint_form",
            3_u8
        ),
        (
            CheckpointTablesWithinRetainedSchemaRange,
            "checkpoint_tables_within_retained_schema_range",
            4_u8
        ),
        (
            ZeroRawSecretAndZeroErrorPersistence,
            "zero_raw_secret_and_zero_error_persistence",
            5_u8
        )
    ]
);
