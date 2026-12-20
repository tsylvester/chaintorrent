//! Closed identifier spelling, wire-code, and boundary admission methods plus secret-free `Debug`, `Display`, and `Error::source` implementations for [`super`].

use std::fmt::{Debug, Formatter};

use super::interface::{
    ContractStagingArtifactObservation, ContractStagingPresenceKind,
    ContractStagingPresenceKindSubstituteAdmissionReturn, FilesystemContractCorruptionKind,
    FilesystemContractCorruptionKindSubstituteAdmissionReturn, FilesystemPortContractCheck,
    FilesystemPortContractCheckSubstituteAdmissionReturn, FilesystemPortContractRunnerDeps,
    FilesystemPortSubstitute, FilesystemPortSubstituteConstructorParams,
    FilesystemSubstituteControlError, FilesystemSubstituteDomain,
    FilesystemSubstituteDomainSubstituteAdmissionReturn, FilesystemSubstituteEntryAnomaly,
    FilesystemSubstituteEntryAnomalySubstituteAdmissionReturn, FilesystemSubstituteState,
    FilesystemSubstituteStateSubstituteAdmissionReturn, FilesystemSubstituteSubjectFactory,
    FilesystemSubstituteSubjectFactoryConstructorParams, PreparedFilesystemContractSubject,
    SubstituteFromSubjectFactoryParams,
};
use super::interface_identifiers_and_errors::InternalSubstituteIdentifierAdmissionReturn;

fn admit_by_name<T: Copy>(
    domain: FilesystemSubstituteDomain,
    all: &[T],
    name_fn: fn(T) -> &'static str,
    candidate: &str,
) -> InternalSubstituteIdentifierAdmissionReturn<T> {
    for &variant in all {
        if name_fn(variant) == candidate {
            return Ok(variant);
        }
    }
    Err(FilesystemSubstituteControlError::UnknownIdentifierName {
        domain,
        unrecognized_name: candidate.to_owned(),
    })
}

fn admit_by_wire_code<T: Copy>(
    domain: FilesystemSubstituteDomain,
    all: &[T],
    code_fn: fn(T) -> u8,
    wire_code: u8,
) -> InternalSubstituteIdentifierAdmissionReturn<T> {
    for &variant in all {
        if code_fn(variant) == wire_code {
            return Ok(variant);
        }
    }
    Err(FilesystemSubstituteControlError::UnknownWireCode { domain, wire_code })
}

impl FilesystemSubstituteDomain {
    /// All closed [`FilesystemSubstituteDomain`] variants in strictly ascending `Ord` and `wire_code` order (`1_u8..=6_u8`).
    pub const ALL: [Self; 6] = [
        Self::Domain,
        Self::ServiceState,
        Self::EntryAnomaly,
        Self::StagingPresence,
        Self::CorruptionKind,
        Self::ContractCheck,
    ];

    /// Total canonical lowercase snake-case identifier spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::ServiceState => "service_state",
            Self::EntryAnomaly => "entry_anomaly",
            Self::StagingPresence => "staging_presence",
            Self::CorruptionKind => "corruption_kind",
            Self::ContractCheck => "contract_check",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=6_u8`, with `0_u8` reserved and refused).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1,
            Self::ServiceState => 2,
            Self::EntryAnomaly => 3,
            Self::StagingPresence => 4,
            Self::CorruptionKind => 5,
            Self::ContractCheck => 6,
        }
    }

    /// Admits a boundary lowercase snake-case identifier spelling fail-closed.
    pub fn try_from_name(name: &str) -> FilesystemSubstituteDomainSubstituteAdmissionReturn {
        admit_by_name(Self::Domain, &Self::ALL, Self::name, name)
    }

    /// Admits a nonzero boundary `u8` wire code fail-closed.
    pub fn try_from_wire_code(
        wire_code: u8,
    ) -> FilesystemSubstituteDomainSubstituteAdmissionReturn {
        admit_by_wire_code(Self::Domain, &Self::ALL, Self::wire_code, wire_code)
    }
}

impl TryFrom<&str> for FilesystemSubstituteDomain {
    type Error = FilesystemSubstituteControlError;

    fn try_from(value: &str) -> FilesystemSubstituteDomainSubstituteAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FilesystemSubstituteDomain {
    type Error = FilesystemSubstituteControlError;

    fn try_from(value: u8) -> FilesystemSubstituteDomainSubstituteAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl FilesystemSubstituteState {
    /// All closed [`FilesystemSubstituteState`] variants in strictly ascending `Ord` and `wire_code` order (`1_u8..=8_u8`).
    pub const ALL: [Self; 8] = [
        Self::Healthy,
        Self::PreEffectIoUnavailable,
        Self::PreEffectPrincipalAccessDenied,
        Self::DeadlineElapsedBeforeEffect,
        Self::CrashAfterStagingBeforeRename,
        Self::CrashAfterPartialStagingWrite,
        Self::AmbiguousCrashAfterRenameBeforeConfirmation,
        Self::SettledPostCommitSyncFailure,
    ];

    /// Total canonical lowercase snake-case identifier spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::PreEffectIoUnavailable => "pre_effect_io_unavailable",
            Self::PreEffectPrincipalAccessDenied => "pre_effect_principal_access_denied",
            Self::DeadlineElapsedBeforeEffect => "deadline_elapsed_before_effect",
            Self::CrashAfterStagingBeforeRename => "crash_after_staging_before_rename",
            Self::CrashAfterPartialStagingWrite => "crash_after_partial_staging_write",
            Self::AmbiguousCrashAfterRenameBeforeConfirmation => {
                "ambiguous_crash_after_rename_before_confirmation"
            }
            Self::SettledPostCommitSyncFailure => "settled_post_commit_sync_failure",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=8_u8`, with `0_u8` reserved and refused).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Healthy => 1,
            Self::PreEffectIoUnavailable => 2,
            Self::PreEffectPrincipalAccessDenied => 3,
            Self::DeadlineElapsedBeforeEffect => 4,
            Self::CrashAfterStagingBeforeRename => 5,
            Self::CrashAfterPartialStagingWrite => 6,
            Self::AmbiguousCrashAfterRenameBeforeConfirmation => 7,
            Self::SettledPostCommitSyncFailure => 8,
        }
    }

    /// Admits a boundary lowercase snake-case identifier spelling fail-closed.
    pub fn try_from_name(name: &str) -> FilesystemSubstituteStateSubstituteAdmissionReturn {
        admit_by_name(
            FilesystemSubstituteDomain::ServiceState,
            &Self::ALL,
            Self::name,
            name,
        )
    }

    /// Admits a nonzero boundary `u8` wire code fail-closed.
    pub fn try_from_wire_code(wire_code: u8) -> FilesystemSubstituteStateSubstituteAdmissionReturn {
        admit_by_wire_code(
            FilesystemSubstituteDomain::ServiceState,
            &Self::ALL,
            Self::wire_code,
            wire_code,
        )
    }
}

impl TryFrom<&str> for FilesystemSubstituteState {
    type Error = FilesystemSubstituteControlError;

    fn try_from(value: &str) -> FilesystemSubstituteStateSubstituteAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FilesystemSubstituteState {
    type Error = FilesystemSubstituteControlError;

    fn try_from(value: u8) -> FilesystemSubstituteStateSubstituteAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl FilesystemSubstituteEntryAnomaly {
    /// All closed [`FilesystemSubstituteEntryAnomaly`] variants in strictly ascending `Ord` and `wire_code` order (`1_u8..=3_u8`).
    pub const ALL: [Self; 3] = [
        Self::ForeignPrincipalOwned,
        Self::OverPermissiveSharedAccess,
        Self::SymbolicLinkOrReparsePoint,
    ];

    /// Total canonical lowercase snake-case identifier spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ForeignPrincipalOwned => "foreign_principal_owned",
            Self::OverPermissiveSharedAccess => "over_permissive_shared_access",
            Self::SymbolicLinkOrReparsePoint => "symbolic_link_or_reparse_point",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`, with `0_u8` reserved and refused).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ForeignPrincipalOwned => 1,
            Self::OverPermissiveSharedAccess => 2,
            Self::SymbolicLinkOrReparsePoint => 3,
        }
    }

    /// Admits a boundary lowercase snake-case identifier spelling fail-closed.
    pub fn try_from_name(name: &str) -> FilesystemSubstituteEntryAnomalySubstituteAdmissionReturn {
        admit_by_name(
            FilesystemSubstituteDomain::EntryAnomaly,
            &Self::ALL,
            Self::name,
            name,
        )
    }

    /// Admits a nonzero boundary `u8` wire code fail-closed.
    pub fn try_from_wire_code(
        wire_code: u8,
    ) -> FilesystemSubstituteEntryAnomalySubstituteAdmissionReturn {
        admit_by_wire_code(
            FilesystemSubstituteDomain::EntryAnomaly,
            &Self::ALL,
            Self::wire_code,
            wire_code,
        )
    }
}

impl TryFrom<&str> for FilesystemSubstituteEntryAnomaly {
    type Error = FilesystemSubstituteControlError;

    fn try_from(value: &str) -> FilesystemSubstituteEntryAnomalySubstituteAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FilesystemSubstituteEntryAnomaly {
    type Error = FilesystemSubstituteControlError;

    fn try_from(value: u8) -> FilesystemSubstituteEntryAnomalySubstituteAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ContractStagingPresenceKind {
    /// All closed [`ContractStagingPresenceKind`] variants in strictly ascending `Ord` and `wire_code` order (`1_u8`, `2_u8`).
    pub const ALL: [Self; 2] = [Self::Absent, Self::Present];

    /// Total canonical lowercase snake-case identifier spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Present => "present",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8`, `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Absent => 1,
            Self::Present => 2,
        }
    }

    /// Admits a boundary lowercase snake-case identifier spelling fail-closed.
    pub fn try_from_name(name: &str) -> ContractStagingPresenceKindSubstituteAdmissionReturn {
        admit_by_name(
            FilesystemSubstituteDomain::StagingPresence,
            &Self::ALL,
            Self::name,
            name,
        )
    }

    /// Admits a nonzero boundary `u8` wire code fail-closed.
    pub fn try_from_wire_code(
        wire_code: u8,
    ) -> ContractStagingPresenceKindSubstituteAdmissionReturn {
        admit_by_wire_code(
            FilesystemSubstituteDomain::StagingPresence,
            &Self::ALL,
            Self::wire_code,
            wire_code,
        )
    }
}

impl TryFrom<&str> for ContractStagingPresenceKind {
    type Error = FilesystemSubstituteControlError;

    fn try_from(value: &str) -> ContractStagingPresenceKindSubstituteAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for ContractStagingPresenceKind {
    type Error = FilesystemSubstituteControlError;

    fn try_from(value: u8) -> ContractStagingPresenceKindSubstituteAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl ContractStagingArtifactObservation {
    /// Projects this observation onto its closed [`ContractStagingPresenceKind`].
    #[must_use]
    pub const fn kind(self) -> ContractStagingPresenceKind {
        match self {
            Self::Absent => ContractStagingPresenceKind::Absent,
            Self::Present { .. } => ContractStagingPresenceKind::Present,
        }
    }
}

impl FilesystemContractCorruptionKind {
    /// All closed [`FilesystemContractCorruptionKind`] variants in strictly ascending `Ord` and `wire_code` order (`1_u8`, `2_u8`).
    pub const ALL: [Self; 2] = [
        Self::TruncateOrInflateCommittedBytes,
        Self::WidenPermissionsBeyondPrincipal,
    ];

    /// Total canonical lowercase snake-case identifier spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::TruncateOrInflateCommittedBytes => "truncate_or_inflate_committed_bytes",
            Self::WidenPermissionsBeyondPrincipal => "widen_permissions_beyond_principal",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8`, `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::TruncateOrInflateCommittedBytes => 1,
            Self::WidenPermissionsBeyondPrincipal => 2,
        }
    }

    /// Admits a boundary lowercase snake-case identifier spelling fail-closed.
    pub fn try_from_name(name: &str) -> FilesystemContractCorruptionKindSubstituteAdmissionReturn {
        admit_by_name(
            FilesystemSubstituteDomain::CorruptionKind,
            &Self::ALL,
            Self::name,
            name,
        )
    }

    /// Admits a nonzero boundary `u8` wire code fail-closed.
    pub fn try_from_wire_code(
        wire_code: u8,
    ) -> FilesystemContractCorruptionKindSubstituteAdmissionReturn {
        admit_by_wire_code(
            FilesystemSubstituteDomain::CorruptionKind,
            &Self::ALL,
            Self::wire_code,
            wire_code,
        )
    }
}

impl TryFrom<&str> for FilesystemContractCorruptionKind {
    type Error = FilesystemSubstituteControlError;

    fn try_from(value: &str) -> FilesystemContractCorruptionKindSubstituteAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FilesystemContractCorruptionKind {
    type Error = FilesystemSubstituteControlError;

    fn try_from(value: u8) -> FilesystemContractCorruptionKindSubstituteAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl FilesystemPortContractCheck {
    /// All ten closed [`FilesystemPortContractCheck`] variants in strictly ascending `Ord` and `wire_code` order (`1_u8..=10_u8`).
    pub const ALL: [Self; 10] = [
        Self::ProducerAndConsumerBaselineConformance,
        Self::HolderScopeIsolationAndConfinement,
        Self::PrincipalPermissionPostureAndWidenedAccessRefusal,
        Self::PlaintextCasMerkleCommitAndImmutableSeal,
        Self::CiphertextSingleTierShardingAndSchemeIsolation,
        Self::CustodyProtectedSecretPersistenceAndMemoryOnlyExclusion,
        Self::ProvisionalBackupSwapFinalizationAndRollback,
        Self::CrashStagedTempPromotionViaReconcile,
        Self::CrashAfterRenameConvergenceAndOrphanedTempCleanup,
        Self::PartialCorruptedStagingRejectionAndNoEffectCustodyRelease,
    ];

    /// Total canonical lowercase snake-case identifier spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ProducerAndConsumerBaselineConformance => {
                "producer_and_consumer_baseline_conformance"
            }
            Self::HolderScopeIsolationAndConfinement => "holder_scope_isolation_and_confinement",
            Self::PrincipalPermissionPostureAndWidenedAccessRefusal => {
                "principal_permission_posture_and_widened_access_refusal"
            }
            Self::PlaintextCasMerkleCommitAndImmutableSeal => {
                "plaintext_cas_merkle_commit_and_immutable_seal"
            }
            Self::CiphertextSingleTierShardingAndSchemeIsolation => {
                "ciphertext_single_tier_sharding_and_scheme_isolation"
            }
            Self::CustodyProtectedSecretPersistenceAndMemoryOnlyExclusion => {
                "custody_protected_secret_persistence_and_memory_only_exclusion"
            }
            Self::ProvisionalBackupSwapFinalizationAndRollback => {
                "provisional_backup_swap_finalization_and_rollback"
            }
            Self::CrashStagedTempPromotionViaReconcile => {
                "crash_staged_temp_promotion_via_reconcile"
            }
            Self::CrashAfterRenameConvergenceAndOrphanedTempCleanup => {
                "crash_after_rename_convergence_and_orphaned_temp_cleanup"
            }
            Self::PartialCorruptedStagingRejectionAndNoEffectCustodyRelease => {
                "partial_corrupted_staging_rejection_and_no_effect_custody_release"
            }
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=10_u8`, with `0_u8` reserved and refused).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ProducerAndConsumerBaselineConformance => 1,
            Self::HolderScopeIsolationAndConfinement => 2,
            Self::PrincipalPermissionPostureAndWidenedAccessRefusal => 3,
            Self::PlaintextCasMerkleCommitAndImmutableSeal => 4,
            Self::CiphertextSingleTierShardingAndSchemeIsolation => 5,
            Self::CustodyProtectedSecretPersistenceAndMemoryOnlyExclusion => 6,
            Self::ProvisionalBackupSwapFinalizationAndRollback => 7,
            Self::CrashStagedTempPromotionViaReconcile => 8,
            Self::CrashAfterRenameConvergenceAndOrphanedTempCleanup => 9,
            Self::PartialCorruptedStagingRejectionAndNoEffectCustodyRelease => 10,
        }
    }

    /// Admits a boundary lowercase snake-case identifier spelling fail-closed.
    pub fn try_from_name(name: &str) -> FilesystemPortContractCheckSubstituteAdmissionReturn {
        admit_by_name(
            FilesystemSubstituteDomain::ContractCheck,
            &Self::ALL,
            Self::name,
            name,
        )
    }

    /// Admits a nonzero boundary `u8` wire code fail-closed.
    pub fn try_from_wire_code(
        wire_code: u8,
    ) -> FilesystemPortContractCheckSubstituteAdmissionReturn {
        admit_by_wire_code(
            FilesystemSubstituteDomain::ContractCheck,
            &Self::ALL,
            Self::wire_code,
            wire_code,
        )
    }
}

impl TryFrom<&str> for FilesystemPortContractCheck {
    type Error = FilesystemSubstituteControlError;

    fn try_from(value: &str) -> FilesystemPortContractCheckSubstituteAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for FilesystemPortContractCheck {
    type Error = FilesystemSubstituteControlError;

    fn try_from(value: u8) -> FilesystemPortContractCheckSubstituteAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl Debug for FilesystemPortSubstituteConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FilesystemPortSubstituteConstructorParams")
            .field("declaration", &self.declaration)
            .field("initial_state", &self.initial_state.name())
            .field("integrity_key_form", &self.integrity_key.form_descriptor())
            .finish()
    }
}

impl Debug for SubstituteFromSubjectFactoryParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SubstituteFromSubjectFactoryParams")
            .field("declaration", &self.declaration)
            .field("initial_state", &self.initial_state.name())
            .field(
                "integrity_key_form",
                &self.factory.integrity_key.form_descriptor(),
            )
            .finish()
    }
}

impl Debug for FilesystemPortSubstitute {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let active_state = self
            .shared_host
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .active_state;
        f.debug_struct("FilesystemPortSubstitute")
            .field("declaration", &self.declaration)
            .field("active_state", &active_state.name())
            .field("integrity_key_form", &self.integrity_key.form_descriptor())
            .finish()
    }
}

impl Debug for FilesystemSubstituteSubjectFactoryConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FilesystemSubstituteSubjectFactoryConstructorParams")
            .field("integrity_key_form", &self.integrity_key.form_descriptor())
            .finish()
    }
}

impl Debug for FilesystemSubstituteSubjectFactory {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let env_count = self
            .host_environments
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len();
        f.debug_struct("FilesystemSubstituteSubjectFactory")
            .field("integrity_key_form", &self.integrity_key.form_descriptor())
            .field("host_environment_count", &env_count)
            .finish()
    }
}

impl Debug for PreparedFilesystemContractSubject {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedFilesystemContractSubject")
            .field("declaration", &self.declaration)
            .field("port", &"SharedFilesystemPort(Arc<dyn IFilesystemPort>)")
            .field(
                "fixture_controller",
                &"SharedFilesystemContractFixtureController(Arc<dyn IFilesystemPortContractFixtureController>)",
            )
            .finish()
    }
}

impl Debug for FilesystemPortContractRunnerDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FilesystemPortContractRunnerDeps")
            .field(
                "subject_factory",
                &"SharedFilesystemPortContractSubjectFactory(Arc<dyn IFilesystemPortContractSubjectFactory>)",
            )
            .finish()
    }
}
