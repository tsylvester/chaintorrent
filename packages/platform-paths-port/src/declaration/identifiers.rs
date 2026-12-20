//! Closed identifier `ALL` arrays, canonical snake-case spellings, nonzero `u8` wire codes, boundary admissions, and store-root classifications for [`super`].

use super::interface_descriptors::PlatformPathsDeclarationError;
use super::interface_identifiers::{
    HostArchitectureIdentifier, HostArchitectureIdentifierAdmissionReturn,
    InternalIdentifierAdmissionReturn, PathSyntaxKind, PathSyntaxKindAdmissionReturn,
    PlatformPathsDeclarationDomain, PlatformPathsDeclarationDomainAdmissionReturn,
    PlatformPathsIdentifier, PlatformPathsIdentifierAdmissionReturn, PrincipalPermissionScope,
    PrincipalPermissionScopeAdmissionReturn, ST02_STORE_ROOT_COUNT, StoreRootKind,
    StoreRootKindAdmissionReturn, StoreRootPersistenceClass, StoreRootRelocationMode,
};

/// Admits boundary `name` into `T` by total comparison across `all`, or fails closed with [`PlatformPathsDeclarationError::UnknownIdentifierName`].
pub(super) fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: PlatformPathsDeclarationDomain,
    name: &str,
) -> InternalIdentifierAdmissionReturn<T> {
    for &candidate in all {
        if name_fn(candidate) == name {
            return Ok(candidate);
        }
    }
    Err(PlatformPathsDeclarationError::UnknownIdentifierName { domain })
}

/// Admits boundary `wire_code` into `T` by total comparison across `all`, or fails closed with [`PlatformPathsDeclarationError::UnknownWireCode`].
pub(super) fn admit_by_wire_code<T: Copy>(
    all: &[T],
    wire_fn: fn(T) -> u8,
    domain: PlatformPathsDeclarationDomain,
    wire_code: u8,
) -> InternalIdentifierAdmissionReturn<T> {
    for &candidate in all {
        if wire_fn(candidate) == wire_code {
            return Ok(candidate);
        }
    }
    Err(PlatformPathsDeclarationError::UnknownWireCode { domain, wire_code })
}

impl PlatformPathsDeclarationDomain {
    /// Complete ordered array of all thirteen closed [`PlatformPathsDeclarationDomain`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 13] = [
        Self::DeclarationDomain,
        Self::PlatformIdentifier,
        Self::HostArchitecture,
        Self::PathSyntax,
        Self::PrincipalPermissionScope,
        Self::StoreRootKind,
        Self::StoreRootPersistenceClass,
        Self::StoreRootRelocationMode,
        Self::InputSlot,
        Self::SlotRelation,
        Self::InheritedProperty,
        Self::IrreversibilityMode,
        Self::TransientFailureClass,
    ];

    /// Returns the canonical lowercase snake-case spelling for this declaration domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DeclarationDomain => "declaration_domain",
            Self::PlatformIdentifier => "platform_identifier",
            Self::HostArchitecture => "host_architecture",
            Self::PathSyntax => "path_syntax",
            Self::PrincipalPermissionScope => "principal_permission_scope",
            Self::StoreRootKind => "store_root_kind",
            Self::StoreRootPersistenceClass => "store_root_persistence_class",
            Self::StoreRootRelocationMode => "store_root_relocation_mode",
            Self::InputSlot => "input_slot",
            Self::SlotRelation => "slot_relation",
            Self::InheritedProperty => "inherited_property",
            Self::IrreversibilityMode => "irreversibility_mode",
            Self::TransientFailureClass => "transient_failure_class",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=13_u8`) for this declaration domain.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::DeclarationDomain => 1_u8,
            Self::PlatformIdentifier => 2_u8,
            Self::HostArchitecture => 3_u8,
            Self::PathSyntax => 4_u8,
            Self::PrincipalPermissionScope => 5_u8,
            Self::StoreRootKind => 6_u8,
            Self::StoreRootPersistenceClass => 7_u8,
            Self::StoreRootRelocationMode => 8_u8,
            Self::InputSlot => 9_u8,
            Self::SlotRelation => 10_u8,
            Self::InheritedProperty => 11_u8,
            Self::IrreversibilityMode => 12_u8,
            Self::TransientFailureClass => 13_u8,
        }
    }

    /// Admits boundary text into [`PlatformPathsDeclarationDomain`].
    pub fn try_from_name(name: &str) -> PlatformPathsDeclarationDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, Self::DeclarationDomain, name)
    }

    /// Admits a boundary nonzero `u8` wire code into [`PlatformPathsDeclarationDomain`].
    pub fn try_from_wire_code(wire_code: u8) -> PlatformPathsDeclarationDomainAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            Self::DeclarationDomain,
            wire_code,
        )
    }
}

impl TryFrom<&str> for PlatformPathsDeclarationDomain {
    type Error = PlatformPathsDeclarationError;

    fn try_from(value: &str) -> PlatformPathsDeclarationDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PlatformPathsDeclarationDomain {
    type Error = PlatformPathsDeclarationError;

    fn try_from(value: u8) -> PlatformPathsDeclarationDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PlatformPathsIdentifier {
    /// Complete ordered array of all three closed [`PlatformPathsIdentifier`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 3] = [Self::Linux, Self::Macos, Self::Windows];

    /// Returns the canonical lowercase snake-case spelling for this family member identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Macos => "macos",
            Self::Windows => "windows",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=3_u8`) for this family member identifier.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Linux => 1_u8,
            Self::Macos => 2_u8,
            Self::Windows => 3_u8,
        }
    }

    /// Admits boundary text into [`PlatformPathsIdentifier`].
    pub fn try_from_name(name: &str) -> PlatformPathsIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PlatformPathsDeclarationDomain::PlatformIdentifier,
            name,
        )
    }

    /// Admits a boundary nonzero `u8` wire code into [`PlatformPathsIdentifier`].
    pub fn try_from_wire_code(wire_code: u8) -> PlatformPathsIdentifierAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            PlatformPathsDeclarationDomain::PlatformIdentifier,
            wire_code,
        )
    }
}

impl TryFrom<&str> for PlatformPathsIdentifier {
    type Error = PlatformPathsDeclarationError;

    fn try_from(value: &str) -> PlatformPathsIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PlatformPathsIdentifier {
    type Error = PlatformPathsDeclarationError;

    fn try_from(value: u8) -> PlatformPathsIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl HostArchitectureIdentifier {
    /// Complete ordered array of both closed [`HostArchitectureIdentifier`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::X86_64, Self::Aarch64];

    /// Returns the canonical lowercase snake-case spelling for this host CPU architecture.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=2_u8`) for this host CPU architecture.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::X86_64 => 1_u8,
            Self::Aarch64 => 2_u8,
        }
    }

    /// Admits boundary text into [`HostArchitectureIdentifier`].
    pub fn try_from_name(name: &str) -> HostArchitectureIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PlatformPathsDeclarationDomain::HostArchitecture,
            name,
        )
    }

    /// Admits a boundary nonzero `u8` wire code into [`HostArchitectureIdentifier`].
    pub fn try_from_wire_code(wire_code: u8) -> HostArchitectureIdentifierAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            PlatformPathsDeclarationDomain::HostArchitecture,
            wire_code,
        )
    }
}

impl TryFrom<&str> for HostArchitectureIdentifier {
    type Error = PlatformPathsDeclarationError;

    fn try_from(value: &str) -> HostArchitectureIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for HostArchitectureIdentifier {
    type Error = PlatformPathsDeclarationError;

    fn try_from(value: u8) -> HostArchitectureIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PathSyntaxKind {
    /// Complete ordered array of both closed [`PathSyntaxKind`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::PosixAbsolute, Self::WindowsAbsolute];

    /// Returns the canonical lowercase snake-case spelling for this path syntax kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PosixAbsolute => "posix_absolute",
            Self::WindowsAbsolute => "windows_absolute",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=2_u8`) for this path syntax kind.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PosixAbsolute => 1_u8,
            Self::WindowsAbsolute => 2_u8,
        }
    }

    /// Admits boundary text into [`PathSyntaxKind`].
    pub fn try_from_name(name: &str) -> PathSyntaxKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PlatformPathsDeclarationDomain::PathSyntax,
            name,
        )
    }

    /// Admits a boundary nonzero `u8` wire code into [`PathSyntaxKind`].
    pub fn try_from_wire_code(wire_code: u8) -> PathSyntaxKindAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            PlatformPathsDeclarationDomain::PathSyntax,
            wire_code,
        )
    }
}

impl TryFrom<&str> for PathSyntaxKind {
    type Error = PlatformPathsDeclarationError;

    fn try_from(value: &str) -> PathSyntaxKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PathSyntaxKind {
    type Error = PlatformPathsDeclarationError;

    fn try_from(value: u8) -> PathSyntaxKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl PrincipalPermissionScope {
    /// Complete ordered array of both closed [`PrincipalPermissionScope`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 2] = [Self::HolderUserExclusive, Self::ServicePrincipalExclusive];

    /// Returns the canonical lowercase snake-case spelling for this principal-exclusive permission scope.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::HolderUserExclusive => "holder_user_exclusive",
            Self::ServicePrincipalExclusive => "service_principal_exclusive",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=2_u8`) for this principal-exclusive permission scope.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::HolderUserExclusive => 1_u8,
            Self::ServicePrincipalExclusive => 2_u8,
        }
    }

    /// Admits boundary text into [`PrincipalPermissionScope`].
    pub fn try_from_name(name: &str) -> PrincipalPermissionScopeAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PlatformPathsDeclarationDomain::PrincipalPermissionScope,
            name,
        )
    }

    /// Admits a boundary nonzero `u8` wire code into [`PrincipalPermissionScope`].
    pub fn try_from_wire_code(wire_code: u8) -> PrincipalPermissionScopeAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            PlatformPathsDeclarationDomain::PrincipalPermissionScope,
            wire_code,
        )
    }
}

impl TryFrom<&str> for PrincipalPermissionScope {
    type Error = PlatformPathsDeclarationError;

    fn try_from(value: &str) -> PrincipalPermissionScopeAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for PrincipalPermissionScope {
    type Error = PlatformPathsDeclarationError;

    fn try_from(value: u8) -> PrincipalPermissionScopeAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl StoreRootKind {
    /// Complete ordered array of all six `ST-02` [`StoreRootKind`] variants in strictly ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; ST02_STORE_ROOT_COUNT] = [
        Self::Config,
        Self::PlaintextCas,
        Self::CiphertextStore,
        Self::JobStore,
        Self::LogsAndMetrics,
        Self::Temporary,
    ];

    /// Returns the canonical lowercase snake-case spelling for this store-root kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Config => "config",
            Self::PlaintextCas => "plaintext_cas",
            Self::CiphertextStore => "ciphertext_store",
            Self::JobStore => "job_store",
            Self::LogsAndMetrics => "logs_and_metrics",
            Self::Temporary => "temporary",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=6_u8`) for this store-root kind.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Config => 1_u8,
            Self::PlaintextCas => 2_u8,
            Self::CiphertextStore => 3_u8,
            Self::JobStore => 4_u8,
            Self::LogsAndMetrics => 5_u8,
            Self::Temporary => 6_u8,
        }
    }

    /// Classifies whether this store root survives restarts (`SI-05`) or is ephemeral and repointable (`ST-02`).
    #[must_use]
    pub const fn persistence_class(self) -> StoreRootPersistenceClass {
        match self {
            Self::Config
            | Self::PlaintextCas
            | Self::CiphertextStore
            | Self::JobStore
            | Self::LogsAndMetrics => StoreRootPersistenceClass::DurableAcrossRestart,
            Self::Temporary => StoreRootPersistenceClass::EphemeralRepointable,
        }
    }

    /// Classifies the checkpointed reversible migration and restart requirement for relocating this `ST-02` store root.
    #[must_use]
    pub const fn relocation_mode(self) -> StoreRootRelocationMode {
        match self {
            Self::PlaintextCas | Self::CiphertextStore => {
                StoreRootRelocationMode::RepointableMigrationRequired
            }
            Self::Config | Self::JobStore | Self::LogsAndMetrics | Self::Temporary => {
                StoreRootRelocationMode::RepointableMigrationWithRestart
            }
        }
    }

    /// Admits boundary text into [`StoreRootKind`].
    pub fn try_from_name(name: &str) -> StoreRootKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PlatformPathsDeclarationDomain::StoreRootKind,
            name,
        )
    }

    /// Admits a boundary nonzero `u8` wire code into [`StoreRootKind`].
    pub fn try_from_wire_code(wire_code: u8) -> StoreRootKindAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            PlatformPathsDeclarationDomain::StoreRootKind,
            wire_code,
        )
    }
}

impl TryFrom<&str> for StoreRootKind {
    type Error = PlatformPathsDeclarationError;

    fn try_from(value: &str) -> StoreRootKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for StoreRootKind {
    type Error = PlatformPathsDeclarationError;

    fn try_from(value: u8) -> StoreRootKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
