//! Closed identifier `ALL` arrays, canonical snake-case spellings, nonzero `u8` wire codes, boundary admissions, and slot/inheritance mappings for [`super`].

use super::identifiers::{admit_by_name, admit_by_wire_code};
use super::interface_descriptors::PlatformPathsDeclarationError;
use super::interface_identifiers::{
    PlatformPathsDeclarationDomain, PlatformPathsInheritedProperty,
    PlatformPathsInheritedPropertyAdmissionReturn, PlatformPathsInputSlot,
    PlatformPathsInputSlotAdmissionReturn, PlatformPathsIrreversibilityMode,
    PlatformPathsIrreversibilityModeAdmissionReturn, PlatformPathsSlot, PlatformPathsSlotRelation,
    PlatformPathsSlotRelationAdmissionReturn, PlatformPathsTransientFailureClass,
    PlatformPathsTransientFailureClassAdmissionReturn, StoreRootPersistenceClass,
    StoreRootPersistenceClassAdmissionReturn, StoreRootRelocationMode,
    StoreRootRelocationModeAdmissionReturn,
};

impl StoreRootPersistenceClass {
    /// Complete ordered array of both closed [`StoreRootPersistenceClass`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::DurableAcrossRestart, Self::EphemeralRepointable];

    /// Returns the canonical lowercase snake-case spelling for this store-root persistence class.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DurableAcrossRestart => "durable_across_restart",
            Self::EphemeralRepointable => "ephemeral_repointable",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=2_u8`) for this store-root persistence class.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::DurableAcrossRestart => 1_u8,
            Self::EphemeralRepointable => 2_u8,
        }
    }

    /// Admits boundary text into [`StoreRootPersistenceClass`].
    pub fn try_from_name(name: &str) -> StoreRootPersistenceClassAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PlatformPathsDeclarationDomain::StoreRootPersistenceClass,
            name,
        )
    }

    /// Admits a boundary nonzero `u8` wire code into [`StoreRootPersistenceClass`].
    pub fn try_from_wire_code(wire_code: u8) -> StoreRootPersistenceClassAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            PlatformPathsDeclarationDomain::StoreRootPersistenceClass,
            wire_code,
        )
    }
}

impl TryFrom<&str> for StoreRootPersistenceClass {
    type Error = PlatformPathsDeclarationError;

    fn try_from(value: &str) -> StoreRootPersistenceClassAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for StoreRootPersistenceClass {
    type Error = PlatformPathsDeclarationError;

    fn try_from(value: u8) -> StoreRootPersistenceClassAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl StoreRootRelocationMode {
    /// Complete ordered array of both closed [`StoreRootRelocationMode`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [
        Self::RepointableMigrationRequired,
        Self::RepointableMigrationWithRestart,
    ];

    /// Returns the canonical lowercase snake-case spelling for this store-root relocation mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RepointableMigrationRequired => "repointable_migration_required",
            Self::RepointableMigrationWithRestart => "repointable_migration_with_restart",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=2_u8`) for this store-root relocation mode.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::RepointableMigrationRequired => 1_u8,
            Self::RepointableMigrationWithRestart => 2_u8,
        }
    }

    /// Admits boundary text into [`StoreRootRelocationMode`].
    pub fn try_from_name(name: &str) -> StoreRootRelocationModeAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PlatformPathsDeclarationDomain::StoreRootRelocationMode,
            name,
        )
    }

    /// Admits a boundary nonzero `u8` wire code into [`StoreRootRelocationMode`].
    pub fn try_from_wire_code(wire_code: u8) -> StoreRootRelocationModeAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            PlatformPathsDeclarationDomain::StoreRootRelocationMode,
            wire_code,
        )
    }
}

impl TryFrom<&str> for StoreRootRelocationMode {
    type Error = PlatformPathsDeclarationError;

    fn try_from(value: &str) -> StoreRootRelocationModeAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for StoreRootRelocationMode {
    type Error = PlatformPathsDeclarationError;

    fn try_from(value: u8) -> StoreRootRelocationModeAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PlatformPathsInputSlot {
    /// Complete ordered array of both closed [`PlatformPathsInputSlot`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::HolderPrincipal, Self::HostTarget];

    /// Returns the canonical lowercase snake-case spelling for this input slot.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::HolderPrincipal => "holder_principal",
            Self::HostTarget => "host_target",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=2_u8`) for this input slot.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::HolderPrincipal => 1_u8,
            Self::HostTarget => 2_u8,
        }
    }

    /// Admits boundary text into [`PlatformPathsInputSlot`].
    pub fn try_from_name(name: &str) -> PlatformPathsInputSlotAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PlatformPathsDeclarationDomain::InputSlot,
            name,
        )
    }

    /// Admits a boundary nonzero `u8` wire code into [`PlatformPathsInputSlot`].
    pub fn try_from_wire_code(wire_code: u8) -> PlatformPathsInputSlotAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            PlatformPathsDeclarationDomain::InputSlot,
            wire_code,
        )
    }
}

impl TryFrom<&str> for PlatformPathsInputSlot {
    type Error = PlatformPathsDeclarationError;

    fn try_from(value: &str) -> PlatformPathsInputSlotAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PlatformPathsInputSlot {
    type Error = PlatformPathsDeclarationError;

    fn try_from(value: u8) -> PlatformPathsInputSlotAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PlatformPathsSlot {
    /// Returns the canonical lowercase snake-case spelling of the wrapped input or output slot.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Input(slot) => slot.name(),
            Self::Output(root) => root.name(),
        }
    }
}

impl PlatformPathsSlotRelation {
    /// Complete ordered array of all four closed [`PlatformPathsSlotRelation`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 4] = [
        Self::HostTargetPathSyntaxMatchesMember,
        Self::HostArchitectureSupportedByMember,
        Self::PermissionScopeEnforcedAcrossAllSixRoots,
        Self::AllSixStoreRootsDistinctAndNonCoincident,
    ];

    /// Returns the canonical lowercase snake-case spelling for this cross-slot relation.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::HostTargetPathSyntaxMatchesMember => "host_target_path_syntax_matches_member",
            Self::HostArchitectureSupportedByMember => "host_architecture_supported_by_member",
            Self::PermissionScopeEnforcedAcrossAllSixRoots => {
                "permission_scope_enforced_across_all_six_roots"
            }
            Self::AllSixStoreRootsDistinctAndNonCoincident => {
                "all_six_store_roots_distinct_and_non_coincident"
            }
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=4_u8`) for this cross-slot relation.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::HostTargetPathSyntaxMatchesMember => 1_u8,
            Self::HostArchitectureSupportedByMember => 2_u8,
            Self::PermissionScopeEnforcedAcrossAllSixRoots => 3_u8,
            Self::AllSixStoreRootsDistinctAndNonCoincident => 4_u8,
        }
    }

    /// Admits boundary text into [`PlatformPathsSlotRelation`].
    pub fn try_from_name(name: &str) -> PlatformPathsSlotRelationAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PlatformPathsDeclarationDomain::SlotRelation,
            name,
        )
    }

    /// Admits a boundary nonzero `u8` wire code into [`PlatformPathsSlotRelation`].
    pub fn try_from_wire_code(wire_code: u8) -> PlatformPathsSlotRelationAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            PlatformPathsDeclarationDomain::SlotRelation,
            wire_code,
        )
    }
}

impl TryFrom<&str> for PlatformPathsSlotRelation {
    type Error = PlatformPathsDeclarationError;

    fn try_from(value: &str) -> PlatformPathsSlotRelationAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PlatformPathsSlotRelation {
    type Error = PlatformPathsDeclarationError;

    fn try_from(value: u8) -> PlatformPathsSlotRelationAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PlatformPathsInheritedProperty {
    /// Complete ordered array of all three closed [`PlatformPathsInheritedProperty`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 3] = [
        Self::HolderPrincipalScope,
        Self::PathSyntax,
        Self::PrincipalPermissionScope,
    ];

    /// Returns the canonical lowercase snake-case spelling for this inherited property.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::HolderPrincipalScope => "holder_principal_scope",
            Self::PathSyntax => "path_syntax",
            Self::PrincipalPermissionScope => "principal_permission_scope",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=3_u8`) for this inherited property.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::HolderPrincipalScope => 1_u8,
            Self::PathSyntax => 2_u8,
            Self::PrincipalPermissionScope => 3_u8,
        }
    }

    /// Maps this inherited output property to the input slot from which it is inherited.
    #[must_use]
    pub const fn source_input_slot(self) -> PlatformPathsInputSlot {
        match self {
            Self::HolderPrincipalScope => PlatformPathsInputSlot::HolderPrincipal,
            Self::PathSyntax | Self::PrincipalPermissionScope => PlatformPathsInputSlot::HostTarget,
        }
    }

    /// Admits boundary text into [`PlatformPathsInheritedProperty`].
    pub fn try_from_name(name: &str) -> PlatformPathsInheritedPropertyAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PlatformPathsDeclarationDomain::InheritedProperty,
            name,
        )
    }

    /// Admits a boundary nonzero `u8` wire code into [`PlatformPathsInheritedProperty`].
    pub fn try_from_wire_code(wire_code: u8) -> PlatformPathsInheritedPropertyAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            PlatformPathsDeclarationDomain::InheritedProperty,
            wire_code,
        )
    }
}

impl TryFrom<&str> for PlatformPathsInheritedProperty {
    type Error = PlatformPathsDeclarationError;

    fn try_from(value: &str) -> PlatformPathsInheritedPropertyAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PlatformPathsInheritedProperty {
    type Error = PlatformPathsDeclarationError;

    fn try_from(value: u8) -> PlatformPathsInheritedPropertyAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PlatformPathsIrreversibilityMode {
    /// Complete ordered array of the closed [`PlatformPathsIrreversibilityMode`] variant in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 1] = [Self::NonIrreversibleReadOnly];

    /// Returns the canonical lowercase snake-case spelling for this irreversibility mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NonIrreversibleReadOnly => "non_irreversible_read_only",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8`) for this irreversibility mode.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::NonIrreversibleReadOnly => 1_u8,
        }
    }

    /// Admits boundary text into [`PlatformPathsIrreversibilityMode`].
    pub fn try_from_name(name: &str) -> PlatformPathsIrreversibilityModeAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PlatformPathsDeclarationDomain::IrreversibilityMode,
            name,
        )
    }

    /// Admits a boundary nonzero `u8` wire code into [`PlatformPathsIrreversibilityMode`].
    pub fn try_from_wire_code(wire_code: u8) -> PlatformPathsIrreversibilityModeAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            PlatformPathsDeclarationDomain::IrreversibilityMode,
            wire_code,
        )
    }
}

impl TryFrom<&str> for PlatformPathsIrreversibilityMode {
    type Error = PlatformPathsDeclarationError;

    fn try_from(value: &str) -> PlatformPathsIrreversibilityModeAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PlatformPathsIrreversibilityMode {
    type Error = PlatformPathsDeclarationError;

    fn try_from(value: u8) -> PlatformPathsIrreversibilityModeAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PlatformPathsTransientFailureClass {
    /// Complete ordered array of both closed [`PlatformPathsTransientFailureClass`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [
        Self::OsEnvironmentLookupBusy,
        Self::PlatformDirectoryApiTemporarilyUnavailable,
    ];

    /// Returns the canonical lowercase snake-case spelling for this transient failure class.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::OsEnvironmentLookupBusy => "os_environment_lookup_busy",
            Self::PlatformDirectoryApiTemporarilyUnavailable => {
                "platform_directory_api_temporarily_unavailable"
            }
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=2_u8`) for this transient failure class.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::OsEnvironmentLookupBusy => 1_u8,
            Self::PlatformDirectoryApiTemporarilyUnavailable => 2_u8,
        }
    }

    /// Admits boundary text into [`PlatformPathsTransientFailureClass`].
    pub fn try_from_name(name: &str) -> PlatformPathsTransientFailureClassAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PlatformPathsDeclarationDomain::TransientFailureClass,
            name,
        )
    }

    /// Admits a boundary nonzero `u8` wire code into [`PlatformPathsTransientFailureClass`].
    pub fn try_from_wire_code(wire_code: u8) -> PlatformPathsTransientFailureClassAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            PlatformPathsDeclarationDomain::TransientFailureClass,
            wire_code,
        )
    }
}

impl TryFrom<&str> for PlatformPathsTransientFailureClass {
    type Error = PlatformPathsDeclarationError;

    fn try_from(value: &str) -> PlatformPathsTransientFailureClassAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PlatformPathsTransientFailureClass {
    type Error = PlatformPathsDeclarationError;

    fn try_from(value: u8) -> PlatformPathsTransientFailureClassAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
