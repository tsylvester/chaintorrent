//! Closed capability, degraded-dependency, compatibility-status, durable-job-state, recovery-action, and record-disposition identifier implementations for [`super`].

use super::interface::{
    DegradedDependencyKind, DegradedDependencyKindAdmissionReturn, EscalatedCapabilityKind,
    EscalatedCapabilityKindAdmissionReturn, EscalatedDurableJobState,
    EscalatedDurableJobStateAdmissionReturn, EscalationCompatibilityStatus,
    EscalationCompatibilityStatusAdmissionReturn, EscalationRecordDisposition,
    EscalationRecordDispositionAdmissionReturn, OperatorEscalationDomain,
    OperatorEscalationIncidentKind, OperatorRecoveryAction, OperatorRecoveryActionAdmissionReturn,
};
use super::interface_error::OperatorEscalationDeclarationError;

macro_rules! impl_diagnostic_identifier_admissions {
    ($ty:ty, $ret:ty, $domain:expr) => {
        impl $ty {
            /// Admits boundary text into its owning closed identifier by scanning [`Self::ALL`].
            pub fn try_from_name(name: &str) -> $ret {
                for candidate in Self::ALL {
                    if candidate.name() == name {
                        return Ok(candidate);
                    }
                }
                Err(OperatorEscalationDeclarationError::UnknownIdentifierName {
                    domain: $domain,
                    unrecognized_name: name.to_owned(),
                })
            }

            /// Admits a boundary `u8` wire code into its owning closed identifier by scanning [`Self::ALL`].
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                for candidate in Self::ALL {
                    if candidate.wire_code() == wire_code {
                        return Ok(candidate);
                    }
                }
                Err(OperatorEscalationDeclarationError::UnknownWireCode {
                    domain: $domain,
                    wire_code,
                })
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = OperatorEscalationDeclarationError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = OperatorEscalationDeclarationError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl EscalatedCapabilityKind {
    /// All closed [`EscalatedCapabilityKind`] variants in canonical ascending `Ord` and `wire_code` (`1_u8..=18_u8`) order.
    pub const ALL: [Self; 18] = [
        Self::FilesystemCommit,
        Self::IdempotencyCustody,
        Self::ServiceLifecycle,
        Self::OsCredentialStore,
        Self::HostFirewall,
        Self::PackageManagerRedirect,
        Self::ContentAddressedCas,
        Self::SeedHostHolding,
        Self::KeyringCustody,
        Self::PaymentLock,
        Self::IntentSubmission,
        Self::DeliveryStage,
        Self::IdentityStage,
        Self::FirstFinderStage,
        Self::ResolutionStage,
        Self::InstallStage,
        Self::PublishStage,
        Self::ClaimStage,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this capability kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::FilesystemCommit => "filesystem_commit",
            Self::IdempotencyCustody => "idempotency_custody",
            Self::ServiceLifecycle => "service_lifecycle",
            Self::OsCredentialStore => "os_credential_store",
            Self::HostFirewall => "host_firewall",
            Self::PackageManagerRedirect => "package_manager_redirect",
            Self::ContentAddressedCas => "content_addressed_cas",
            Self::SeedHostHolding => "seed_host_holding",
            Self::KeyringCustody => "keyring_custody",
            Self::PaymentLock => "payment_lock",
            Self::IntentSubmission => "intent_submission",
            Self::DeliveryStage => "delivery_stage",
            Self::IdentityStage => "identity_stage",
            Self::FirstFinderStage => "first_finder_stage",
            Self::ResolutionStage => "resolution_stage",
            Self::InstallStage => "install_stage",
            Self::PublishStage => "publish_stage",
            Self::ClaimStage => "claim_stage",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=18_u8`) for this capability kind.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::FilesystemCommit => 1_u8,
            Self::IdempotencyCustody => 2_u8,
            Self::ServiceLifecycle => 3_u8,
            Self::OsCredentialStore => 4_u8,
            Self::HostFirewall => 5_u8,
            Self::PackageManagerRedirect => 6_u8,
            Self::ContentAddressedCas => 7_u8,
            Self::SeedHostHolding => 8_u8,
            Self::KeyringCustody => 9_u8,
            Self::PaymentLock => 10_u8,
            Self::IntentSubmission => 11_u8,
            Self::DeliveryStage => 12_u8,
            Self::IdentityStage => 13_u8,
            Self::FirstFinderStage => 14_u8,
            Self::ResolutionStage => 15_u8,
            Self::InstallStage => 16_u8,
            Self::PublishStage => 17_u8,
            Self::ClaimStage => 18_u8,
        }
    }
}

impl_diagnostic_identifier_admissions!(
    EscalatedCapabilityKind,
    EscalatedCapabilityKindAdmissionReturn,
    OperatorEscalationDomain::EscalatedCapability
);

impl DegradedDependencyKind {
    /// All closed [`DegradedDependencyKind`] variants in canonical ascending `Ord` and `wire_code` (`1_u8..=11_u8`) order.
    pub const ALL: [Self; 11] = [
        Self::LocalFilesystem,
        Self::DurableStore,
        Self::OsServiceManager,
        Self::OsKeyring,
        Self::FirewallSubsystem,
        Self::PackageToolchain,
        Self::SwarmSeedPeer,
        Self::ChainRpcQuorum,
        Self::SponsoredRelayer,
        Self::ClaimVerifierService,
        Self::LocalIpcChannel,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this degraded dependency kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::LocalFilesystem => "local_filesystem",
            Self::DurableStore => "durable_store",
            Self::OsServiceManager => "os_service_manager",
            Self::OsKeyring => "os_keyring",
            Self::FirewallSubsystem => "firewall_subsystem",
            Self::PackageToolchain => "package_toolchain",
            Self::SwarmSeedPeer => "swarm_seed_peer",
            Self::ChainRpcQuorum => "chain_rpc_quorum",
            Self::SponsoredRelayer => "sponsored_relayer",
            Self::ClaimVerifierService => "claim_verifier_service",
            Self::LocalIpcChannel => "local_ipc_channel",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=11_u8`) for this degraded dependency kind.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::LocalFilesystem => 1_u8,
            Self::DurableStore => 2_u8,
            Self::OsServiceManager => 3_u8,
            Self::OsKeyring => 4_u8,
            Self::FirewallSubsystem => 5_u8,
            Self::PackageToolchain => 6_u8,
            Self::SwarmSeedPeer => 7_u8,
            Self::ChainRpcQuorum => 8_u8,
            Self::SponsoredRelayer => 9_u8,
            Self::ClaimVerifierService => 10_u8,
            Self::LocalIpcChannel => 11_u8,
        }
    }
}

impl_diagnostic_identifier_admissions!(
    DegradedDependencyKind,
    DegradedDependencyKindAdmissionReturn,
    OperatorEscalationDomain::DegradedDependency
);

impl EscalationCompatibilityStatus {
    /// All closed [`EscalationCompatibilityStatus`] variants in canonical ascending `Ord` and `wire_code` (`1_u8..=4_u8`) order.
    pub const ALL: [Self; 4] = [
        Self::SuiteAdmitted,
        Self::ParameterSetRetired,
        Self::ChainMigrationFrozen,
        Self::SchemaVersionUnsupported,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this compatibility status.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SuiteAdmitted => "suite_admitted",
            Self::ParameterSetRetired => "parameter_set_retired",
            Self::ChainMigrationFrozen => "chain_migration_frozen",
            Self::SchemaVersionUnsupported => "schema_version_unsupported",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=4_u8`) for this compatibility status.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SuiteAdmitted => 1_u8,
            Self::ParameterSetRetired => 2_u8,
            Self::ChainMigrationFrozen => 3_u8,
            Self::SchemaVersionUnsupported => 4_u8,
        }
    }
}

impl_diagnostic_identifier_admissions!(
    EscalationCompatibilityStatus,
    EscalationCompatibilityStatusAdmissionReturn,
    OperatorEscalationDomain::CompatibilityStatus
);

impl EscalatedDurableJobState {
    /// All closed [`EscalatedDurableJobState`] variants in canonical ascending `Ord` and `wire_code` (`1_u8..=5_u8`) order.
    pub const ALL: [Self; 5] = [
        Self::LapsedInFlightUnresolvable,
        Self::SupersededTokenObserved,
        Self::CustodyFingerprintDiverged,
        Self::CompensationHalted,
        Self::FinalizerBlocked,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this durable job state.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::LapsedInFlightUnresolvable => "lapsed_in_flight_unresolvable",
            Self::SupersededTokenObserved => "superseded_token_observed",
            Self::CustodyFingerprintDiverged => "custody_fingerprint_diverged",
            Self::CompensationHalted => "compensation_halted",
            Self::FinalizerBlocked => "finalizer_blocked",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=5_u8`) for this durable job state.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::LapsedInFlightUnresolvable => 1_u8,
            Self::SupersededTokenObserved => 2_u8,
            Self::CustodyFingerprintDiverged => 3_u8,
            Self::CompensationHalted => 4_u8,
            Self::FinalizerBlocked => 5_u8,
        }
    }

    /// Evaluates whether this durable job state is admitted on `incident_kind`.
    #[must_use]
    pub const fn is_admitted_for_incident(
        self,
        incident_kind: OperatorEscalationIncidentKind,
    ) -> bool {
        match (incident_kind, self) {
            (
                OperatorEscalationIncidentKind::UnresolvableLease,
                Self::LapsedInFlightUnresolvable
                | Self::SupersededTokenObserved
                | Self::CustodyFingerprintDiverged
                | Self::FinalizerBlocked,
            )
            | (OperatorEscalationIncidentKind::CompensationFailure, Self::CompensationHalted) => {
                true
            }
            (OperatorEscalationIncidentKind::UnresolvableLease, Self::CompensationHalted)
            | (
                OperatorEscalationIncidentKind::CompensationFailure,
                Self::LapsedInFlightUnresolvable
                | Self::SupersededTokenObserved
                | Self::CustodyFingerprintDiverged
                | Self::FinalizerBlocked,
            ) => false,
        }
    }
}

impl_diagnostic_identifier_admissions!(
    EscalatedDurableJobState,
    EscalatedDurableJobStateAdmissionReturn,
    OperatorEscalationDomain::DurableJobState
);

impl OperatorRecoveryAction {
    /// All closed [`OperatorRecoveryAction`] variants in canonical ascending `Ord` and `wire_code` (`1_u8..=7_u8`) order.
    pub const ALL: [Self; 7] = [
        Self::RunGuidedRepair,
        Self::InspectStoreRootPermissions,
        Self::RestoreQuorumRpcConnectivity,
        Self::VerifyCustodyRootDevice,
        Self::ReconcilePendingChainSettlement,
        Self::RevertPackageRedirectCleanly,
        Self::UpgradeCompatibleRelease,
    ];

    /// Returns the total canonical lowercase snake-case spelling for this non-bypass recovery action.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RunGuidedRepair => "run_guided_repair",
            Self::InspectStoreRootPermissions => "inspect_store_root_permissions",
            Self::RestoreQuorumRpcConnectivity => "restore_quorum_rpc_connectivity",
            Self::VerifyCustodyRootDevice => "verify_custody_root_device",
            Self::ReconcilePendingChainSettlement => "reconcile_pending_chain_settlement",
            Self::RevertPackageRedirectCleanly => "revert_package_redirect_cleanly",
            Self::UpgradeCompatibleRelease => "upgrade_compatible_release",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=7_u8`) for this non-bypass recovery action.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::RunGuidedRepair => 1_u8,
            Self::InspectStoreRootPermissions => 2_u8,
            Self::RestoreQuorumRpcConnectivity => 3_u8,
            Self::VerifyCustodyRootDevice => 4_u8,
            Self::ReconcilePendingChainSettlement => 5_u8,
            Self::RevertPackageRedirectCleanly => 6_u8,
            Self::UpgradeCompatibleRelease => 7_u8,
        }
    }
}

impl_diagnostic_identifier_admissions!(
    OperatorRecoveryAction,
    OperatorRecoveryActionAdmissionReturn,
    OperatorEscalationDomain::RecoveryAction
);

impl EscalationRecordDisposition {
    /// All closed [`EscalationRecordDisposition`] variants in canonical ascending `Ord` and `wire_code` (`1_u8..=2_u8`) order.
    pub const ALL: [Self; 2] = [Self::NewlyRecorded, Self::DeduplicatedReplay];

    /// Returns the total canonical lowercase snake-case spelling for this record disposition.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NewlyRecorded => "newly_recorded",
            Self::DeduplicatedReplay => "deduplicated_replay",
        }
    }

    /// Returns the distinct nonzero `u8` wire code (`1_u8..=2_u8`) for this record disposition.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::NewlyRecorded => 1_u8,
            Self::DeduplicatedReplay => 2_u8,
        }
    }
}

impl_diagnostic_identifier_admissions!(
    EscalationRecordDisposition,
    EscalationRecordDispositionAdmissionReturn,
    OperatorEscalationDomain::RecordDisposition
);
