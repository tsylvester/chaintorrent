//! Closed identifier `ALL` slices, canonical snake-case spellings, nonzero `u8` wire codes, boundary admissions, and predicate classifications for [`super`].

use super::interface::{
    FilesystemDeclarationDomain, FilesystemDeclarationDomainAdmissionReturn,
    FilesystemDeclarationError, FilesystemHolderScope, FilesystemHolderScopeAdmissionReturn,
    FilesystemIdentifier, FilesystemIdentifierAdmissionReturn, FilesystemOperationKind,
    FilesystemOperationKindAdmissionReturn, InternalIdentifierAdmissionReturn,
};

/// Admits boundary `name` into `T` by total comparison across `all`, or fails closed with [`FilesystemDeclarationError::UnknownIdentifierName`].
pub(super) fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: FilesystemDeclarationDomain,
    name: &str,
) -> InternalIdentifierAdmissionReturn<T> {
    for &candidate in all {
        if name_fn(candidate) == name {
            return Ok(candidate);
        }
    }
    Err(FilesystemDeclarationError::UnknownIdentifierName {
        domain,
        unrecognized_name: name.to_owned(),
    })
}

/// Admits boundary `wire_code` into `T` by total comparison across `all`, or fails closed with [`FilesystemDeclarationError::UnknownWireCode`].
pub(super) fn admit_by_wire_code<T: Copy>(
    all: &[T],
    wire_fn: fn(T) -> u8,
    domain: FilesystemDeclarationDomain,
    wire_code: u8,
) -> InternalIdentifierAdmissionReturn<T> {
    for &candidate in all {
        if wire_fn(candidate) == wire_code {
            return Ok(candidate);
        }
    }
    Err(FilesystemDeclarationError::UnknownWireCode { domain, wire_code })
}

impl FilesystemDeclarationDomain {
    /// Complete ordered slice of all thirteen closed [`FilesystemDeclarationDomain`] variants in ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 13] = [
        Self::Domain,
        Self::MemberIdentifier,
        Self::HolderScope,
        Self::OperationKind,
        Self::PathFormKind,
        Self::ContentShardingLayout,
        Self::PrincipalPermissionForm,
        Self::PayloadPersistenceKind,
        Self::TargetReplacementPolicy,
        Self::FinalityMode,
        Self::CrashRepetitionPolicy,
        Self::CompensableActionKind,
        Self::InputSlot,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this declaration domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::MemberIdentifier => "member_identifier",
            Self::HolderScope => "holder_scope",
            Self::OperationKind => "operation_kind",
            Self::PathFormKind => "path_form_kind",
            Self::ContentShardingLayout => "content_sharding_layout",
            Self::PrincipalPermissionForm => "principal_permission_form",
            Self::PayloadPersistenceKind => "payload_persistence_kind",
            Self::TargetReplacementPolicy => "target_replacement_policy",
            Self::FinalityMode => "finality_mode",
            Self::CrashRepetitionPolicy => "crash_repetition_policy",
            Self::CompensableActionKind => "compensable_action_kind",
            Self::InputSlot => "input_slot",
        }
    }

    /// Admits boundary text into [`FilesystemDeclarationDomain`].
    pub fn try_from_name(name: &str) -> FilesystemDeclarationDomainAdmissionReturn {
        admit_by_name(&Self::ALL, Self::name, Self::Domain, name)
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=13_u8`) for this declaration domain.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::MemberIdentifier => 2_u8,
            Self::HolderScope => 3_u8,
            Self::OperationKind => 4_u8,
            Self::PathFormKind => 5_u8,
            Self::ContentShardingLayout => 6_u8,
            Self::PrincipalPermissionForm => 7_u8,
            Self::PayloadPersistenceKind => 8_u8,
            Self::TargetReplacementPolicy => 9_u8,
            Self::FinalityMode => 10_u8,
            Self::CrashRepetitionPolicy => 11_u8,
            Self::CompensableActionKind => 12_u8,
            Self::InputSlot => 13_u8,
        }
    }

    /// Admits a boundary `u8` wire code into [`FilesystemDeclarationDomain`].
    pub fn try_from_wire_code(wire_code: u8) -> FilesystemDeclarationDomainAdmissionReturn {
        admit_by_wire_code(&Self::ALL, Self::wire_code, Self::Domain, wire_code)
    }
}

impl TryFrom<&str> for FilesystemDeclarationDomain {
    type Error = FilesystemDeclarationError;

    fn try_from(value: &str) -> FilesystemDeclarationDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FilesystemDeclarationDomain {
    type Error = FilesystemDeclarationError;

    fn try_from(value: u8) -> FilesystemDeclarationDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl FilesystemIdentifier {
    /// Complete ordered slice of all closed [`FilesystemIdentifier`] variants in ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 1] = [Self::Os];

    /// Returns the total canonical lowercase snake-case spelling for this member identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Os => "os",
        }
    }

    /// Admits boundary text into [`FilesystemIdentifier`].
    pub fn try_from_name(name: &str) -> FilesystemIdentifierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            FilesystemDeclarationDomain::MemberIdentifier,
            name,
        )
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8`) for this member identifier.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Os => 1_u8,
        }
    }

    /// Admits a boundary `u8` wire code into [`FilesystemIdentifier`].
    pub fn try_from_wire_code(wire_code: u8) -> FilesystemIdentifierAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            FilesystemDeclarationDomain::MemberIdentifier,
            wire_code,
        )
    }
}

impl TryFrom<&str> for FilesystemIdentifier {
    type Error = FilesystemDeclarationError;

    fn try_from(value: &str) -> FilesystemIdentifierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FilesystemIdentifier {
    type Error = FilesystemDeclarationError;

    fn try_from(value: u8) -> FilesystemIdentifierAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl FilesystemHolderScope {
    /// Complete ordered slice of all ten closed [`FilesystemHolderScope`] variants in ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 10] = [
        Self::ConfigurationStore,
        Self::JobAndIdempotencyStore,
        Self::PlaintextCasStore,
        Self::CiphertextStore,
        Self::IpcEndpointDirectory,
        Self::LogsAndMetricsStore,
        Self::TemporaryDirectory,
        Self::CustodyKeyringStore,
        Self::ServiceLifecycleStore,
        Self::PackageManagerConfigScope,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this holder scope.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ConfigurationStore => "configuration_store",
            Self::JobAndIdempotencyStore => "job_and_idempotency_store",
            Self::PlaintextCasStore => "plaintext_cas_store",
            Self::CiphertextStore => "ciphertext_store",
            Self::IpcEndpointDirectory => "ipc_endpoint_directory",
            Self::LogsAndMetricsStore => "logs_and_metrics_store",
            Self::TemporaryDirectory => "temporary_directory",
            Self::CustodyKeyringStore => "custody_keyring_store",
            Self::ServiceLifecycleStore => "service_lifecycle_store",
            Self::PackageManagerConfigScope => "package_manager_config_scope",
        }
    }

    /// Admits boundary text into [`FilesystemHolderScope`].
    pub fn try_from_name(name: &str) -> FilesystemHolderScopeAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            FilesystemDeclarationDomain::HolderScope,
            name,
        )
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=10_u8`) for this holder scope.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ConfigurationStore => 1_u8,
            Self::JobAndIdempotencyStore => 2_u8,
            Self::PlaintextCasStore => 3_u8,
            Self::CiphertextStore => 4_u8,
            Self::IpcEndpointDirectory => 5_u8,
            Self::LogsAndMetricsStore => 6_u8,
            Self::TemporaryDirectory => 7_u8,
            Self::CustodyKeyringStore => 8_u8,
            Self::ServiceLifecycleStore => 9_u8,
            Self::PackageManagerConfigScope => 10_u8,
        }
    }

    /// Admits a boundary `u8` wire code into [`FilesystemHolderScope`].
    pub fn try_from_wire_code(wire_code: u8) -> FilesystemHolderScopeAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            FilesystemDeclarationDomain::HolderScope,
            wire_code,
        )
    }

    /// Returns `true` when this scope requires strict intended-principal-only permissions (`SI-05`), and `false` solely for [`Self::PackageManagerConfigScope`].
    #[must_use]
    pub const fn requires_strict_owner_only_principal(self) -> bool {
        match self {
            Self::ConfigurationStore
            | Self::JobAndIdempotencyStore
            | Self::PlaintextCasStore
            | Self::CiphertextStore
            | Self::IpcEndpointDirectory
            | Self::LogsAndMetricsStore
            | Self::TemporaryDirectory
            | Self::CustodyKeyringStore
            | Self::ServiceLifecycleStore => true,
            Self::PackageManagerConfigScope => false,
        }
    }

    /// Returns `true` solely on [`Self::CustodyKeyringStore`] and [`Self::JobAndIdempotencyStore`] where custody-protected secret envelopes may be persisted.
    #[must_use]
    pub const fn allows_custody_protected_secret_envelope(self) -> bool {
        match self {
            Self::CustodyKeyringStore | Self::JobAndIdempotencyStore => true,
            Self::ConfigurationStore
            | Self::PlaintextCasStore
            | Self::CiphertextStore
            | Self::IpcEndpointDirectory
            | Self::LogsAndMetricsStore
            | Self::TemporaryDirectory
            | Self::ServiceLifecycleStore
            | Self::PackageManagerConfigScope => false,
        }
    }
}

impl TryFrom<&str> for FilesystemHolderScope {
    type Error = FilesystemDeclarationError;

    fn try_from(value: &str) -> FilesystemHolderScopeAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FilesystemHolderScope {
    type Error = FilesystemDeclarationError;

    fn try_from(value: u8) -> FilesystemHolderScopeAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl FilesystemOperationKind {
    /// Complete ordered slice of all six closed [`FilesystemOperationKind`] variants in ascending `Ord` and `wire_code` order.
    pub const ALL: [Self; 6] = [
        Self::EnsureScopedDirectory,
        Self::ReadCommittedEntry,
        Self::AtomicTempThenRenameWrite,
        Self::FinalizeProvisionalWrite,
        Self::CompensateProvisionalWrite,
        Self::RemoveScopedEntry,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this filesystem operation kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::EnsureScopedDirectory => "ensure_scoped_directory",
            Self::ReadCommittedEntry => "read_committed_entry",
            Self::AtomicTempThenRenameWrite => "atomic_temp_then_rename_write",
            Self::FinalizeProvisionalWrite => "finalize_provisional_write",
            Self::CompensateProvisionalWrite => "compensate_provisional_write",
            Self::RemoveScopedEntry => "remove_scoped_entry",
        }
    }

    /// Admits boundary text into [`FilesystemOperationKind`].
    pub fn try_from_name(name: &str) -> FilesystemOperationKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            FilesystemDeclarationDomain::OperationKind,
            name,
        )
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=6_u8`) for this filesystem operation kind.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::EnsureScopedDirectory => 1_u8,
            Self::ReadCommittedEntry => 2_u8,
            Self::AtomicTempThenRenameWrite => 3_u8,
            Self::FinalizeProvisionalWrite => 4_u8,
            Self::CompensateProvisionalWrite => 5_u8,
            Self::RemoveScopedEntry => 6_u8,
        }
    }

    /// Admits a boundary `u8` wire code into [`FilesystemOperationKind`].
    pub fn try_from_wire_code(wire_code: u8) -> FilesystemOperationKindAdmissionReturn {
        admit_by_wire_code(
            &Self::ALL,
            Self::wire_code,
            FilesystemDeclarationDomain::OperationKind,
            wire_code,
        )
    }

    /// Returns `false` for [`Self::ReadCommittedEntry`] and `true` for the five durable disk-mutating operations.
    #[must_use]
    pub const fn is_irreversible_mutation(self) -> bool {
        match self {
            Self::ReadCommittedEntry => false,
            Self::EnsureScopedDirectory
            | Self::AtomicTempThenRenameWrite
            | Self::FinalizeProvisionalWrite
            | Self::CompensateProvisionalWrite
            | Self::RemoveScopedEntry => true,
        }
    }
}

impl TryFrom<&str> for FilesystemOperationKind {
    type Error = FilesystemDeclarationError;

    fn try_from(value: &str) -> FilesystemOperationKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FilesystemOperationKind {
    type Error = FilesystemDeclarationError;

    fn try_from(value: u8) -> FilesystemOperationKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
