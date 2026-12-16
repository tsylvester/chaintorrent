//! Boundary admissions, metadata projections, `TryFrom` delegations, and output-form inheritance rules for
//! [`StorageTableSchemaForm`], [`StorageTransactionForm`], and [`StorageTransactionResultForm`].

use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::SwarmLocatorKind;

use super::identifiers::{admit_by_name, admit_by_wire_code};
use super::interface::{
    StorageBudgetDomain, StorageDeclarationDomain, StorageDeclarationError,
    StorageInheritedProperty, StorageInputSlot, StorageIsolationLevel, StorageRootIdentifier,
    StorageSchemaVersion, StorageTableId, StorageTransactionMode,
};
use super::interface_forms::{
    StorageFormInheritanceRule, StorageTableSchemaForm, StorageTableSchemaFormAdmissionReturn,
    StorageTransactionForm, StorageTransactionFormAdmissionReturn, StorageTransactionResultForm,
    StorageTransactionResultFormAdmissionReturn,
};

const TRANSACTION_RESULT_INHERITANCE_RULES: [StorageFormInheritanceRule; 3] = [
    StorageFormInheritanceRule {
        inherited_property: StorageInheritedProperty::TableSchema,
        source_slot: StorageInputSlot::TransactionRequestSlot,
    },
    StorageFormInheritanceRule {
        inherited_property: StorageInheritedProperty::TransactionMode,
        source_slot: StorageInputSlot::TransactionRequestSlot,
    },
    StorageFormInheritanceRule {
        inherited_property: StorageInheritedProperty::FencingRequirement,
        source_slot: StorageInputSlot::TransactionRequestSlot,
    },
];

impl StorageTableSchemaForm {
    /// Admits a canonical snake-case spelling into [`Self`].
    pub fn try_from_name(name: &str) -> StorageTableSchemaFormAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            StorageDeclarationDomain::TableSchemaForm,
            name,
        )
    }

    /// Admits a nonzero `u8` wire code into [`Self`].
    pub fn try_from_wire_code(wire_code: u8) -> StorageTableSchemaFormAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            StorageDeclarationDomain::TableSchemaForm,
            wire_code,
        )
    }

    /// Projects this schema form onto its owning [`StorageTableId`].
    #[must_use]
    pub const fn table_id(self) -> StorageTableId {
        match self {
            Self::CiphertextIndex { .. } => StorageTableId::CiphertextIndex,
            Self::CasIndex { .. } => StorageTableId::CasIndex,
            Self::Entitlements { .. } => StorageTableId::Entitlements,
            Self::Settings { .. } => StorageTableId::Settings,
            Self::ConsentTrace { .. } => StorageTableId::ConsentTrace,
            Self::Jobs { .. } => StorageTableId::Jobs,
            Self::Resolutions { .. } => StorageTableId::Resolutions,
            Self::Requests { .. } => StorageTableId::Requests,
            Self::Independence { .. } => StorageTableId::Independence,
            Self::StateViews { .. } => StorageTableId::StateViews,
            Self::Health { .. } => StorageTableId::Health,
        }
    }

    /// Projects the persisted [`StorageSchemaVersion`].
    #[must_use]
    pub const fn schema_version(self) -> StorageSchemaVersion {
        match self {
            Self::CiphertextIndex { schema_version, .. }
            | Self::CasIndex { schema_version }
            | Self::Entitlements { schema_version, .. }
            | Self::Settings { schema_version, .. }
            | Self::ConsentTrace { schema_version, .. }
            | Self::Jobs { schema_version }
            | Self::Resolutions { schema_version }
            | Self::Requests { schema_version }
            | Self::Independence { schema_version }
            | Self::StateViews { schema_version }
            | Self::Health { schema_version } => schema_version,
        }
    }

    /// Projects the isolated [`StorageBudgetDomain`] (`SW-05`).
    #[must_use]
    pub const fn budget_domain(self) -> StorageBudgetDomain {
        self.table_id().budget_domain()
    }

    /// Projects the owning [`StorageRootIdentifier`].
    #[must_use]
    pub const fn store_root(self) -> StorageRootIdentifier {
        self.table_id().store_root()
    }

    /// Projects the optional [`CommitmentSchemeId`] (`CtMerkle512_4kV1` on `CasIndex`, declared `scheme_id` on `CiphertextIndex`).
    #[must_use]
    pub const fn commitment_scheme_id(self) -> Option<CommitmentSchemeId> {
        match self {
            Self::CiphertextIndex { scheme_id, .. } => Some(scheme_id),
            Self::CasIndex { .. } => Some(CommitmentSchemeId::CtMerkle512_4kV1),
            Self::Entitlements { .. }
            | Self::Settings { .. }
            | Self::ConsentTrace { .. }
            | Self::Jobs { .. }
            | Self::Resolutions { .. }
            | Self::Requests { .. }
            | Self::Independence { .. }
            | Self::StateViews { .. }
            | Self::Health { .. } => None,
        }
    }

    /// Projects the optional [`SwarmLocatorKind`] (`Some` on `CiphertextIndex` alone).
    #[must_use]
    pub const fn locator_kind(self) -> Option<SwarmLocatorKind> {
        match self {
            Self::CiphertextIndex { locator_kind, .. } => Some(locator_kind),
            Self::CasIndex { .. }
            | Self::Entitlements { .. }
            | Self::Settings { .. }
            | Self::ConsentTrace { .. }
            | Self::Jobs { .. }
            | Self::Resolutions { .. }
            | Self::Requests { .. }
            | Self::Independence { .. }
            | Self::StateViews { .. }
            | Self::Health { .. } => None,
        }
    }

    /// Projects the optional [`PrincipalIdFormDescriptor`] (`Some` on `Settings` and `ConsentTrace`).
    #[must_use]
    pub const fn principal_id_form(self) -> Option<PrincipalIdFormDescriptor> {
        match self {
            Self::Settings {
                principal_id_form, ..
            }
            | Self::ConsentTrace {
                principal_id_form, ..
            } => Some(principal_id_form),
            Self::CiphertextIndex { .. }
            | Self::CasIndex { .. }
            | Self::Entitlements { .. }
            | Self::Jobs { .. }
            | Self::Resolutions { .. }
            | Self::Requests { .. }
            | Self::Independence { .. }
            | Self::StateViews { .. }
            | Self::Health { .. } => None,
        }
    }

    /// Projects the optional [`EntitlementIdFormDescriptor`] (`Some` on `Entitlements` alone).
    #[must_use]
    pub const fn entitlement_id_form(self) -> Option<EntitlementIdFormDescriptor> {
        match self {
            Self::Entitlements {
                entitlement_id_form,
                ..
            } => Some(entitlement_id_form),
            Self::CiphertextIndex { .. }
            | Self::CasIndex { .. }
            | Self::Settings { .. }
            | Self::ConsentTrace { .. }
            | Self::Jobs { .. }
            | Self::Resolutions { .. }
            | Self::Requests { .. }
            | Self::Independence { .. }
            | Self::StateViews { .. }
            | Self::Health { .. } => None,
        }
    }
}

impl TryFrom<&str> for StorageTableSchemaForm {
    type Error = StorageDeclarationError;

    fn try_from(value: &str) -> StorageTableSchemaFormAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for StorageTableSchemaForm {
    type Error = StorageDeclarationError;

    fn try_from(value: u8) -> StorageTableSchemaFormAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl StorageTransactionForm {
    /// Admits a canonical snake-case spelling into [`Self`].
    pub fn try_from_name(name: &str) -> StorageTransactionFormAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            StorageDeclarationDomain::TransactionForm,
            name,
        )
    }

    /// Admits a nonzero `u8` wire code into [`Self`].
    pub fn try_from_wire_code(wire_code: u8) -> StorageTransactionFormAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            StorageDeclarationDomain::TransactionForm,
            wire_code,
        )
    }

    /// Projects the target [`StorageTableSchemaForm`].
    #[must_use]
    pub const fn table_schema(self) -> StorageTableSchemaForm {
        match self {
            Self::ReadSnapshot { table_schema }
            | Self::AtomicWrite { table_schema }
            | Self::LeaseFencedAtomicWrite { table_schema } => table_schema,
        }
    }

    /// Projects the [`StorageTransactionMode`].
    #[must_use]
    pub const fn mode(self) -> StorageTransactionMode {
        match self {
            Self::ReadSnapshot { .. } => StorageTransactionMode::ReadOnlySnapshot,
            Self::AtomicWrite { .. } | Self::LeaseFencedAtomicWrite { .. } => {
                StorageTransactionMode::ReadWriteAtomic
            }
        }
    }

    /// Projects the [`StorageIsolationLevel`].
    #[must_use]
    pub const fn isolation_level(self) -> StorageIsolationLevel {
        match self {
            Self::ReadSnapshot { .. }
            | Self::AtomicWrite { .. }
            | Self::LeaseFencedAtomicWrite { .. } => StorageIsolationLevel::SnapshotSerializable,
        }
    }

    /// Returns whether this transaction form requires an active lease [`boundary_wrappers::idempotency_primitives::FencingToken`].
    #[must_use]
    pub const fn requires_fencing_token(self) -> bool {
        match self {
            Self::ReadSnapshot { .. } | Self::AtomicWrite { .. } => false,
            Self::LeaseFencedAtomicWrite { .. } => true,
        }
    }
}

impl TryFrom<&str> for StorageTransactionForm {
    type Error = StorageDeclarationError;

    fn try_from(value: &str) -> StorageTransactionFormAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for StorageTransactionForm {
    type Error = StorageDeclarationError;

    fn try_from(value: u8) -> StorageTransactionFormAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl StorageTransactionResultForm {
    /// Admits a canonical snake-case spelling into [`Self`].
    pub fn try_from_name(name: &str) -> StorageTransactionResultFormAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            StorageDeclarationDomain::TransactionResultForm,
            name,
        )
    }

    /// Admits a nonzero `u8` wire code into [`Self`].
    pub fn try_from_wire_code(wire_code: u8) -> StorageTransactionResultFormAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            StorageDeclarationDomain::TransactionResultForm,
            wire_code,
        )
    }

    /// Computes the output [`StorageTransactionResultForm`] inherited from `request_form`.
    #[must_use]
    pub const fn from_request_form(request_form: StorageTransactionForm) -> Self {
        match request_form {
            StorageTransactionForm::ReadSnapshot { table_schema } => {
                Self::SnapshotRecords { table_schema }
            }
            StorageTransactionForm::AtomicWrite { table_schema } => Self::CommittedWriteReceipt {
                table_schema,
                fenced: false,
            },
            StorageTransactionForm::LeaseFencedAtomicWrite { table_schema } => {
                Self::CommittedWriteReceipt {
                    table_schema,
                    fenced: true,
                }
            }
        }
    }

    /// Projects the inherited [`StorageTableSchemaForm`].
    #[must_use]
    pub const fn table_schema(self) -> StorageTableSchemaForm {
        match self {
            Self::SnapshotRecords { table_schema }
            | Self::CommittedWriteReceipt { table_schema, .. } => table_schema,
        }
    }

    /// Projects the inherited [`StorageTransactionMode`].
    #[must_use]
    pub const fn mode(self) -> StorageTransactionMode {
        match self {
            Self::SnapshotRecords { .. } => StorageTransactionMode::ReadOnlySnapshot,
            Self::CommittedWriteReceipt { .. } => StorageTransactionMode::ReadWriteAtomic,
        }
    }

    /// Returns whether this output receipt form records an authoritative lease fencing token.
    #[must_use]
    pub const fn is_fenced(self) -> bool {
        match self {
            Self::SnapshotRecords { .. } => false,
            Self::CommittedWriteReceipt { fenced, .. } => fenced,
        }
    }

    /// Returns the strictly ascending [`StorageFormInheritanceRule`] slice naming inherited request properties.
    #[must_use]
    pub const fn inherited_input_fields(self) -> &'static [StorageFormInheritanceRule] {
        match self {
            Self::SnapshotRecords { .. } | Self::CommittedWriteReceipt { .. } => {
                &TRANSACTION_RESULT_INHERITANCE_RULES
            }
        }
    }
}

impl TryFrom<&str> for StorageTransactionResultForm {
    type Error = StorageDeclarationError;

    fn try_from(value: &str) -> StorageTransactionResultFormAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for StorageTransactionResultForm {
    type Error = StorageDeclarationError;

    fn try_from(value: u8) -> StorageTransactionResultFormAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
