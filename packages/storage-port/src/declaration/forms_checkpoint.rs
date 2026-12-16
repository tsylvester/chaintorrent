//! Closed finite checkpoint-request and checkpoint-response form-descriptor `ALL` arrays, canonical spellings,
//! wire codes, boundary admissions, single-use ticket descriptor projections, and inheritance rules.

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};

use super::identifiers::{admit_by_name, admit_by_wire_code};
use super::interface::{
    SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES, StorageCheckpointOperationKind,
    StorageDeclarationDomain, StorageDeclarationError, StorageInheritedProperty, StorageInputSlot,
    StorageRootIdentifier, StorageSchemaVersion,
};
use super::interface_forms::{
    StorageCheckpointForm, StorageCheckpointFormAdmissionReturn, StorageCheckpointResultForm,
    StorageCheckpointResultFormAdmissionReturn, StorageFormInheritanceRule,
};

const NON_MIGRATION_CHECKPOINT_INHERITANCE_RULES: [StorageFormInheritanceRule; 4] = [
    StorageFormInheritanceRule {
        inherited_property: StorageInheritedProperty::StoreRoot,
        source_slot: StorageInputSlot::CheckpointRequestSlot,
    },
    StorageFormInheritanceRule {
        inherited_property: StorageInheritedProperty::SourceSchemaVersion,
        source_slot: StorageInputSlot::CheckpointRequestSlot,
    },
    StorageFormInheritanceRule {
        inherited_property: StorageInheritedProperty::TargetSchemaVersion,
        source_slot: StorageInputSlot::CheckpointRequestSlot,
    },
    StorageFormInheritanceRule {
        inherited_property: StorageInheritedProperty::CheckpointOperation,
        source_slot: StorageInputSlot::CheckpointRequestSlot,
    },
];

const MIGRATION_CHECKPOINT_INHERITANCE_RULES: [StorageFormInheritanceRule; 8] = [
    StorageFormInheritanceRule {
        inherited_property: StorageInheritedProperty::StoreRoot,
        source_slot: StorageInputSlot::CheckpointRequestSlot,
    },
    StorageFormInheritanceRule {
        inherited_property: StorageInheritedProperty::StoreRoot,
        source_slot: StorageInputSlot::MigrationTicketSlot,
    },
    StorageFormInheritanceRule {
        inherited_property: StorageInheritedProperty::SourceSchemaVersion,
        source_slot: StorageInputSlot::CheckpointRequestSlot,
    },
    StorageFormInheritanceRule {
        inherited_property: StorageInheritedProperty::SourceSchemaVersion,
        source_slot: StorageInputSlot::MigrationTicketSlot,
    },
    StorageFormInheritanceRule {
        inherited_property: StorageInheritedProperty::TargetSchemaVersion,
        source_slot: StorageInputSlot::CheckpointRequestSlot,
    },
    StorageFormInheritanceRule {
        inherited_property: StorageInheritedProperty::TargetSchemaVersion,
        source_slot: StorageInputSlot::MigrationTicketSlot,
    },
    StorageFormInheritanceRule {
        inherited_property: StorageInheritedProperty::CheckpointOperation,
        source_slot: StorageInputSlot::CheckpointRequestSlot,
    },
    StorageFormInheritanceRule {
        inherited_property: StorageInheritedProperty::CheckpointOperation,
        source_slot: StorageInputSlot::MigrationTicketSlot,
    },
];

macro_rules! generate_checkpoint_forms {
    ($(($root:ident, $c1:expr, $c2:expr, $c3:expr, $c4:expr, $c5:expr, $root_name:literal)),+ $(,)?) => {
        impl StorageCheckpointForm {
            /// Complete ordered array of all `30` closed [`StorageCheckpointForm`] variants (`1_u8..=30_u8`).
            pub const ALL: [Self; 30] = [
                $(Self::CreateCheckpoint { store_root: StorageRootIdentifier::$root, schema_version: StorageSchemaVersion::V1 },)+
                $(Self::VerifyCheckpoint { store_root: StorageRootIdentifier::$root, schema_version: StorageSchemaVersion::V1 },)+
                $(Self::PrepareMigration { store_root: StorageRootIdentifier::$root, source_version: StorageSchemaVersion::V1, target_version: StorageSchemaVersion::V1 },)+
                $(Self::CommitMigration { store_root: StorageRootIdentifier::$root, source_version: StorageSchemaVersion::V1, target_version: StorageSchemaVersion::V1 },)+
                $(Self::RollbackCheckpoint { store_root: StorageRootIdentifier::$root, target_version: StorageSchemaVersion::V1 },)+
            ];

            /// Total canonical lowercase snake-case spelling for this checkpoint-request form descriptor.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::CreateCheckpoint { store_root: StorageRootIdentifier::$root, schema_version: StorageSchemaVersion::V1 } => concat!("create_checkpoint_", $root_name, "_v1"),)+
                    $(Self::VerifyCheckpoint { store_root: StorageRootIdentifier::$root, schema_version: StorageSchemaVersion::V1 } => concat!("verify_checkpoint_", $root_name, "_v1"),)+
                    $(Self::PrepareMigration { store_root: StorageRootIdentifier::$root, source_version: StorageSchemaVersion::V1, target_version: StorageSchemaVersion::V1 } => concat!("prepare_migration_", $root_name, "_v1_to_v1"),)+
                    $(Self::CommitMigration { store_root: StorageRootIdentifier::$root, source_version: StorageSchemaVersion::V1, target_version: StorageSchemaVersion::V1 } => concat!("commit_migration_", $root_name, "_v1_to_v1"),)+
                    $(Self::RollbackCheckpoint { store_root: StorageRootIdentifier::$root, target_version: StorageSchemaVersion::V1 } => concat!("rollback_checkpoint_", $root_name, "_v1"),)+
                }
            }

            /// Distinct nonzero `u8` wire code (`1_u8..=30_u8`) for this checkpoint-request form descriptor.
            #[must_use]
            pub const fn wire_code(self) -> u8 {
                match self {
                    $(Self::CreateCheckpoint { store_root: StorageRootIdentifier::$root, schema_version: StorageSchemaVersion::V1 } => $c1,)+
                    $(Self::VerifyCheckpoint { store_root: StorageRootIdentifier::$root, schema_version: StorageSchemaVersion::V1 } => $c2,)+
                    $(Self::PrepareMigration { store_root: StorageRootIdentifier::$root, source_version: StorageSchemaVersion::V1, target_version: StorageSchemaVersion::V1 } => $c3,)+
                    $(Self::CommitMigration { store_root: StorageRootIdentifier::$root, source_version: StorageSchemaVersion::V1, target_version: StorageSchemaVersion::V1 } => $c4,)+
                    $(Self::RollbackCheckpoint { store_root: StorageRootIdentifier::$root, target_version: StorageSchemaVersion::V1 } => $c5,)+
                }
            }
        }

        impl StorageCheckpointResultForm {
            /// Complete ordered array of all `30` closed [`StorageCheckpointResultForm`] variants (`1_u8..=30_u8`).
            pub const ALL: [Self; 30] = [
                $(Self::CheckpointSnapshotReceipt { store_root: StorageRootIdentifier::$root, schema_version: StorageSchemaVersion::V1 },)+
                $(Self::CheckpointVerifiedReceipt { store_root: StorageRootIdentifier::$root, schema_version: StorageSchemaVersion::V1 },)+
                $(Self::MigrationPreparedReceipt { store_root: StorageRootIdentifier::$root, source_version: StorageSchemaVersion::V1, target_version: StorageSchemaVersion::V1 },)+
                $(Self::MigrationCommittedReceipt { store_root: StorageRootIdentifier::$root, source_version: StorageSchemaVersion::V1, target_version: StorageSchemaVersion::V1 },)+
                $(Self::CheckpointRolledBackReceipt { store_root: StorageRootIdentifier::$root, target_version: StorageSchemaVersion::V1 },)+
            ];

            /// Total canonical lowercase snake-case spelling for this checkpoint-response form descriptor.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::CheckpointSnapshotReceipt { store_root: StorageRootIdentifier::$root, schema_version: StorageSchemaVersion::V1 } => concat!("checkpoint_snapshot_receipt_", $root_name, "_v1"),)+
                    $(Self::CheckpointVerifiedReceipt { store_root: StorageRootIdentifier::$root, schema_version: StorageSchemaVersion::V1 } => concat!("checkpoint_verified_receipt_", $root_name, "_v1"),)+
                    $(Self::MigrationPreparedReceipt { store_root: StorageRootIdentifier::$root, source_version: StorageSchemaVersion::V1, target_version: StorageSchemaVersion::V1 } => concat!("migration_prepared_receipt_", $root_name, "_v1_to_v1"),)+
                    $(Self::MigrationCommittedReceipt { store_root: StorageRootIdentifier::$root, source_version: StorageSchemaVersion::V1, target_version: StorageSchemaVersion::V1 } => concat!("migration_committed_receipt_", $root_name, "_v1_to_v1"),)+
                    $(Self::CheckpointRolledBackReceipt { store_root: StorageRootIdentifier::$root, target_version: StorageSchemaVersion::V1 } => concat!("checkpoint_rolled_back_receipt_", $root_name, "_v1"),)+
                }
            }

            /// Distinct nonzero `u8` wire code (`1_u8..=30_u8`) for this checkpoint-response form descriptor.
            #[must_use]
            pub const fn wire_code(self) -> u8 {
                match self {
                    $(Self::CheckpointSnapshotReceipt { store_root: StorageRootIdentifier::$root, schema_version: StorageSchemaVersion::V1 } => $c1,)+
                    $(Self::CheckpointVerifiedReceipt { store_root: StorageRootIdentifier::$root, schema_version: StorageSchemaVersion::V1 } => $c2,)+
                    $(Self::MigrationPreparedReceipt { store_root: StorageRootIdentifier::$root, source_version: StorageSchemaVersion::V1, target_version: StorageSchemaVersion::V1 } => $c3,)+
                    $(Self::MigrationCommittedReceipt { store_root: StorageRootIdentifier::$root, source_version: StorageSchemaVersion::V1, target_version: StorageSchemaVersion::V1 } => $c4,)+
                    $(Self::CheckpointRolledBackReceipt { store_root: StorageRootIdentifier::$root, target_version: StorageSchemaVersion::V1 } => $c5,)+
                }
            }
        }
    };
}

generate_checkpoint_forms!(
    (
        Configuration,
        1_u8,
        7_u8,
        13_u8,
        19_u8,
        25_u8,
        "configuration"
    ),
    (
        PlaintextCas,
        2_u8,
        8_u8,
        14_u8,
        20_u8,
        26_u8,
        "plaintext_cas"
    ),
    (
        OwnedCiphertext,
        3_u8,
        9_u8,
        15_u8,
        21_u8,
        27_u8,
        "owned_ciphertext"
    ),
    (JobStore, 4_u8, 10_u8, 16_u8, 22_u8, 28_u8, "job_store"),
    (
        LogsAndMetrics,
        5_u8,
        11_u8,
        17_u8,
        23_u8,
        29_u8,
        "logs_and_metrics"
    ),
    (Temporary, 6_u8, 12_u8, 18_u8, 24_u8, 30_u8, "temporary"),
);

impl StorageCheckpointForm {
    /// Admits a canonical snake-case spelling into [`Self`].
    pub fn try_from_name(name: &str) -> StorageCheckpointFormAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            StorageDeclarationDomain::CheckpointForm,
            name,
        )
    }

    /// Admits a nonzero `u8` wire code into [`Self`].
    pub fn try_from_wire_code(wire_code: u8) -> StorageCheckpointFormAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            StorageDeclarationDomain::CheckpointForm,
            wire_code,
        )
    }

    /// Projects the target [`StorageRootIdentifier`].
    #[must_use]
    pub const fn store_root(self) -> StorageRootIdentifier {
        match self {
            Self::CreateCheckpoint { store_root, .. }
            | Self::VerifyCheckpoint { store_root, .. }
            | Self::PrepareMigration { store_root, .. }
            | Self::CommitMigration { store_root, .. }
            | Self::RollbackCheckpoint { store_root, .. } => store_root,
        }
    }

    /// Projects the closed [`StorageCheckpointOperationKind`].
    #[must_use]
    pub const fn operation_kind(self) -> StorageCheckpointOperationKind {
        match self {
            Self::CreateCheckpoint { .. } => {
                StorageCheckpointOperationKind::CreateConsistentCheckpoint
            }
            Self::VerifyCheckpoint { .. } => {
                StorageCheckpointOperationKind::VerifyCheckpointIntegrity
            }
            Self::PrepareMigration { .. } => StorageCheckpointOperationKind::PrepareSchemaMigration,
            Self::CommitMigration { .. } => StorageCheckpointOperationKind::CommitSchemaMigration,
            Self::RollbackCheckpoint { .. } => StorageCheckpointOperationKind::RollbackToCheckpoint,
        }
    }

    /// Projects the active or pre-migration source [`StorageSchemaVersion`].
    #[must_use]
    pub const fn source_or_active_version(self) -> StorageSchemaVersion {
        match self {
            Self::CreateCheckpoint { schema_version, .. }
            | Self::VerifyCheckpoint { schema_version, .. } => schema_version,
            Self::PrepareMigration { source_version, .. }
            | Self::CommitMigration { source_version, .. } => source_version,
            Self::RollbackCheckpoint { target_version, .. } => target_version,
        }
    }

    /// Projects the active, restored, or post-migration target [`StorageSchemaVersion`].
    #[must_use]
    pub const fn target_version(self) -> StorageSchemaVersion {
        match self {
            Self::CreateCheckpoint { schema_version, .. }
            | Self::VerifyCheckpoint { schema_version, .. } => schema_version,
            Self::PrepareMigration { target_version, .. }
            | Self::CommitMigration { target_version, .. }
            | Self::RollbackCheckpoint { target_version, .. } => target_version,
        }
    }

    /// Returns whether this checkpoint form mutates durable state.
    #[must_use]
    pub const fn mutates_state(self) -> bool {
        self.operation_kind().mutates_state()
    }

    /// Returns whether this checkpoint form requires a [`super::SingleUseStorageCheckpointTicket`].
    #[must_use]
    pub const fn requires_single_use_ticket(self) -> bool {
        self.operation_kind().requires_single_use_ticket()
    }

    /// Returns the expected [`SingleUseFormDescriptor`] on migration variants and `None` otherwise.
    #[must_use]
    pub const fn single_use_ticket_form(self) -> Option<SingleUseFormDescriptor> {
        match self {
            Self::PrepareMigration { .. } | Self::CommitMigration { .. } => {
                Some(SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                    declared_byte_length: SINGLE_USE_CHECKPOINT_TICKET_ENCODED_BYTES,
                })
            }
            Self::CreateCheckpoint { .. }
            | Self::VerifyCheckpoint { .. }
            | Self::RollbackCheckpoint { .. } => None,
        }
    }
}

impl TryFrom<&str> for StorageCheckpointForm {
    type Error = StorageDeclarationError;

    fn try_from(value: &str) -> StorageCheckpointFormAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for StorageCheckpointForm {
    type Error = StorageDeclarationError;

    fn try_from(value: u8) -> StorageCheckpointFormAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl StorageCheckpointResultForm {
    /// Admits a canonical snake-case spelling into [`Self`].
    pub fn try_from_name(name: &str) -> StorageCheckpointResultFormAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            StorageDeclarationDomain::CheckpointResultForm,
            name,
        )
    }

    /// Admits a nonzero `u8` wire code into [`Self`].
    pub fn try_from_wire_code(wire_code: u8) -> StorageCheckpointResultFormAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            StorageDeclarationDomain::CheckpointResultForm,
            wire_code,
        )
    }

    /// Computes the output [`StorageCheckpointResultForm`] inherited from `request_form`.
    #[must_use]
    pub const fn from_request_form(request_form: StorageCheckpointForm) -> Self {
        match request_form {
            StorageCheckpointForm::CreateCheckpoint {
                store_root,
                schema_version,
            } => Self::CheckpointSnapshotReceipt {
                store_root,
                schema_version,
            },
            StorageCheckpointForm::VerifyCheckpoint {
                store_root,
                schema_version,
            } => Self::CheckpointVerifiedReceipt {
                store_root,
                schema_version,
            },
            StorageCheckpointForm::PrepareMigration {
                store_root,
                source_version,
                target_version,
            } => Self::MigrationPreparedReceipt {
                store_root,
                source_version,
                target_version,
            },
            StorageCheckpointForm::CommitMigration {
                store_root,
                source_version,
                target_version,
            } => Self::MigrationCommittedReceipt {
                store_root,
                source_version,
                target_version,
            },
            StorageCheckpointForm::RollbackCheckpoint {
                store_root,
                target_version,
            } => Self::CheckpointRolledBackReceipt {
                store_root,
                target_version,
            },
        }
    }

    /// Projects the inherited [`StorageRootIdentifier`].
    #[must_use]
    pub const fn store_root(self) -> StorageRootIdentifier {
        match self {
            Self::CheckpointSnapshotReceipt { store_root, .. }
            | Self::CheckpointVerifiedReceipt { store_root, .. }
            | Self::MigrationPreparedReceipt { store_root, .. }
            | Self::MigrationCommittedReceipt { store_root, .. }
            | Self::CheckpointRolledBackReceipt { store_root, .. } => store_root,
        }
    }

    /// Projects the inherited [`StorageCheckpointOperationKind`].
    #[must_use]
    pub const fn operation_kind(self) -> StorageCheckpointOperationKind {
        match self {
            Self::CheckpointSnapshotReceipt { .. } => {
                StorageCheckpointOperationKind::CreateConsistentCheckpoint
            }
            Self::CheckpointVerifiedReceipt { .. } => {
                StorageCheckpointOperationKind::VerifyCheckpointIntegrity
            }
            Self::MigrationPreparedReceipt { .. } => {
                StorageCheckpointOperationKind::PrepareSchemaMigration
            }
            Self::MigrationCommittedReceipt { .. } => {
                StorageCheckpointOperationKind::CommitSchemaMigration
            }
            Self::CheckpointRolledBackReceipt { .. } => {
                StorageCheckpointOperationKind::RollbackToCheckpoint
            }
        }
    }

    /// Projects the inherited source or active [`StorageSchemaVersion`].
    #[must_use]
    pub const fn source_or_active_version(self) -> StorageSchemaVersion {
        match self {
            Self::CheckpointSnapshotReceipt { schema_version, .. }
            | Self::CheckpointVerifiedReceipt { schema_version, .. } => schema_version,
            Self::MigrationPreparedReceipt { source_version, .. }
            | Self::MigrationCommittedReceipt { source_version, .. } => source_version,
            Self::CheckpointRolledBackReceipt { target_version, .. } => target_version,
        }
    }

    /// Projects the inherited target [`StorageSchemaVersion`].
    #[must_use]
    pub const fn target_version(self) -> StorageSchemaVersion {
        match self {
            Self::CheckpointSnapshotReceipt { schema_version, .. }
            | Self::CheckpointVerifiedReceipt { schema_version, .. } => schema_version,
            Self::MigrationPreparedReceipt { target_version, .. }
            | Self::MigrationCommittedReceipt { target_version, .. }
            | Self::CheckpointRolledBackReceipt { target_version, .. } => target_version,
        }
    }

    /// Returns the strictly ascending [`StorageFormInheritanceRule`] slice naming inherited request/ticket properties.
    #[must_use]
    pub const fn inherited_input_fields(self) -> &'static [StorageFormInheritanceRule] {
        match self {
            Self::CheckpointSnapshotReceipt { .. }
            | Self::CheckpointVerifiedReceipt { .. }
            | Self::CheckpointRolledBackReceipt { .. } => {
                &NON_MIGRATION_CHECKPOINT_INHERITANCE_RULES
            }
            Self::MigrationPreparedReceipt { .. } | Self::MigrationCommittedReceipt { .. } => {
                &MIGRATION_CHECKPOINT_INHERITANCE_RULES
            }
        }
    }
}

impl TryFrom<&str> for StorageCheckpointResultForm {
    type Error = StorageDeclarationError;

    fn try_from(value: &str) -> StorageCheckpointResultFormAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for StorageCheckpointResultForm {
    type Error = StorageDeclarationError;

    fn try_from(value: u8) -> StorageCheckpointResultFormAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
