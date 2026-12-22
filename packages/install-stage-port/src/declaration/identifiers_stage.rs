//! Closed-set identifier `ALL` slices, canonical spellings, nonzero `u8` wire codes, boundary admissions, and semantic projections for stage, health, update, repair, uninstall, finality, and slot identifiers (domains 21–36) in [`super`].

use super::identifiers_core::impl_closed_identifier;
use super::interface::{
    ConfigurableEndpointRole, ConfigurableEndpointRoleAdmissionReturn, HealthProbeBasis,
    HealthProbeBasisAdmissionReturn, IdentityOnboardingMode, IdentityOnboardingModeAdmissionReturn,
    InstallComposedFamilyRole, InstallComposedFamilyRoleAdmissionReturn, InstallHealthState,
    InstallHealthStateAdmissionReturn, InstallStageCrashRepetitionBehavior,
    InstallStageCrashRepetitionBehaviorAdmissionReturn, InstallStageDeclarationDomain,
    InstallStageFinalityMode, InstallStageFinalityModeAdmissionReturn, InstallStageInnerFamilyKind,
    InstallStageInnerFamilyKindAdmissionReturn, InstallStageInputSlot,
    InstallStageInputSlotAdmissionReturn, InstallStageOutputSlot,
    InstallStageOutputSlotAdmissionReturn, InstallStageSlotRelation,
    InstallStageSlotRelationAdmissionReturn, RepairComponentKind,
    RepairComponentKindAdmissionReturn, SubsetCollaboratorFamilyRole,
    SubsetCollaboratorFamilyRoleAdmissionReturn, SwarmClientProvisioningMode,
    SwarmClientProvisioningModeAdmissionReturn, UninstallPreservationPolicy,
    UninstallPreservationPolicyAdmissionReturn, UpdateSchemaTransitionKind,
    UpdateSchemaTransitionKindAdmissionReturn,
};

impl_closed_identifier!(
    SwarmClientProvisioningMode,
    SwarmClientProvisioningModeAdmissionReturn,
    InstallStageDeclarationDomain::SwarmProvisioning,
    2,
    [
        (OwnedDefault, "owned_default", 1_u8),
        (
            OptionalThirdPartyDelegated,
            "optional_third_party_delegated",
            2_u8
        ),
    ]
);

impl_closed_identifier!(
    IdentityOnboardingMode,
    IdentityOnboardingModeAdmissionReturn,
    InstallStageDeclarationDomain::IdentityOnboarding,
    3,
    [
        (DisabledCacheOnly, "disabled_cache_only", 1_u8),
        (CreateNewIdentity, "create_new_identity", 2_u8),
        (ImportExistingIdentity, "import_existing_identity", 3_u8),
    ]
);

impl_closed_identifier!(
    ConfigurableEndpointRole,
    ConfigurableEndpointRoleAdmissionReturn,
    InstallStageDeclarationDomain::EndpointRole,
    4,
    [
        (Chain, "chain", 1_u8),
        (Discovery, "discovery", 2_u8),
        (Relay, "relay", 3_u8),
        (Ingest, "ingest", 4_u8),
    ]
);

impl_closed_identifier!(
    InstallComposedFamilyRole,
    InstallComposedFamilyRoleAdmissionReturn,
    InstallStageDeclarationDomain::ComposedFamily,
    19,
    [
        (PackageHost, "package_host", 1_u8),
        (Ingest, "ingest", 2_u8),
        (Chain, "chain", 3_u8),
        (CredentialKem, "credential_kem", 4_u8),
        (KeyAgreement, "key_agreement", 5_u8),
        (DeliveryProof, "delivery_proof", 6_u8),
        (PayloadCipher, "payload_cipher", 7_u8),
        (Hashing, "hashing", 8_u8),
        (Kdf, "kdf", 9_u8),
        (Signature, "signature", 10_u8),
        (PaymentAsset, "payment_asset", 11_u8),
        (Wallet, "wallet", 12_u8),
        (Identity, "identity", 13_u8),
        (Custody, "custody", 14_u8),
        (Settlement, "settlement", 15_u8),
        (Entitlement, "entitlement", 16_u8),
        (Transport, "transport", 17_u8),
        (Discovery, "discovery", 18_u8),
        (SeedHost, "seed_host", 19_u8),
    ]
);

impl_closed_identifier!(
    SubsetCollaboratorFamilyRole,
    SubsetCollaboratorFamilyRoleAdmissionReturn,
    InstallStageDeclarationDomain::SubsetCollaborator,
    2,
    [
        (HashToScalar, "hash_to_scalar", 1_u8),
        (TargetGroupEncoding, "target_group_encoding", 2_u8),
    ]
);

impl_closed_identifier!(
    InstallHealthState,
    InstallHealthStateAdmissionReturn,
    InstallStageDeclarationDomain::HealthState,
    5,
    [
        (Installed, "installed", 1_u8),
        (Configured, "configured", 2_u8),
        (Degraded, "degraded", 3_u8),
        (Incompatible, "incompatible", 4_u8),
        (Ready, "ready", 5_u8),
    ]
);

impl InstallHealthState {
    /// Returns `true` solely for [`Self::Ready`], gating protected protocol operations (`SI-13`, `IC-08`).
    #[must_use]
    pub const fn admits_protected_operations(self) -> bool {
        match self {
            Self::Ready => true,
            Self::Installed | Self::Configured | Self::Degraded | Self::Incompatible => false,
        }
    }
}

impl_closed_identifier!(
    HealthProbeBasis,
    HealthProbeBasisAdmissionReturn,
    InstallStageDeclarationDomain::HealthProbe,
    1,
    [(ActiveEndToEndProbe, "active_end_to_end_probe", 1_u8)]
);

impl_closed_identifier!(
    UpdateSchemaTransitionKind,
    UpdateSchemaTransitionKindAdmissionReturn,
    InstallStageDeclarationDomain::UpdateTransition,
    3,
    [
        (NoSchemaChange, "no_schema_change", 1_u8),
        (ForwardAdditiveMigration, "forward_additive_migration", 2_u8),
        (RollbackPreviousVersion, "rollback_previous_version", 3_u8),
    ]
);

impl_closed_identifier!(
    RepairComponentKind,
    RepairComponentKindAdmissionReturn,
    InstallStageDeclarationDomain::RepairComponent,
    5,
    [
        (Binaries, "binaries", 1_u8),
        (ServiceRegistration, "service_registration", 2_u8),
        (StorePermissions, "store_permissions", 3_u8),
        (ConfigurationRegistry, "configuration_registry", 4_u8),
        (AdapterComposition, "adapter_composition", 5_u8),
    ]
);

impl_closed_identifier!(
    UninstallPreservationPolicy,
    UninstallPreservationPolicyAdmissionReturn,
    InstallStageDeclarationDomain::UninstallPolicy,
    4,
    [
        (
            PreserveUserStateDefault,
            "preserve_user_state_default",
            1_u8
        ),
        (
            ExplicitRemoveIdentityAndRecovery,
            "explicit_remove_identity_and_recovery",
            2_u8
        ),
        (
            ExplicitRemovePlaintextCas,
            "explicit_remove_plaintext_cas",
            3_u8
        ),
        (
            ExplicitRemoveAllUserState,
            "explicit_remove_all_user_state",
            4_u8
        ),
    ]
);

impl UninstallPreservationPolicy {
    /// Returns `true` when identity and recovery references are preserved during uninstall (`SI-18`).
    #[must_use]
    pub const fn preserves_identity_and_recovery(self) -> bool {
        match self {
            Self::PreserveUserStateDefault | Self::ExplicitRemovePlaintextCas => true,
            Self::ExplicitRemoveIdentityAndRecovery | Self::ExplicitRemoveAllUserState => false,
        }
    }

    /// Returns `true` when the plaintext CAS store is preserved during uninstall (`SI-18`).
    #[must_use]
    pub const fn preserves_plaintext_cas(self) -> bool {
        match self {
            Self::PreserveUserStateDefault | Self::ExplicitRemoveIdentityAndRecovery => true,
            Self::ExplicitRemovePlaintextCas | Self::ExplicitRemoveAllUserState => false,
        }
    }

    /// Returns `true` when removing user state requires explicit confirmation (`SI-18`).
    #[must_use]
    pub const fn requires_explicit_removal_confirmation(self) -> bool {
        match self {
            Self::PreserveUserStateDefault => false,
            Self::ExplicitRemoveIdentityAndRecovery
            | Self::ExplicitRemovePlaintextCas
            | Self::ExplicitRemoveAllUserState => true,
        }
    }
}

impl_closed_identifier!(
    InstallStageInputSlot,
    InstallStageInputSlotAdmissionReturn,
    InstallStageDeclarationDomain::InputSlot,
    10,
    [
        (PlatformContext, "platform_context", 1_u8),
        (ArtifactBundle, "artifact_bundle", 2_u8),
        (StoreRootLayout, "store_root_layout", 3_u8),
        (ConsentRecord, "consent_record", 4_u8),
        (RedirectConfig, "redirect_config", 5_u8),
        (CompositionPlan, "composition_plan", 6_u8),
        (OnboardingSecret, "onboarding_secret", 7_u8),
        (UpdateManifest, "update_manifest", 8_u8),
        (RepairRequest, "repair_request", 9_u8),
        (UninstallRequest, "uninstall_request", 10_u8),
    ]
);

impl_closed_identifier!(
    InstallStageOutputSlot,
    InstallStageOutputSlotAdmissionReturn,
    InstallStageDeclarationDomain::OutputSlot,
    6,
    [
        (InstallReceipt, "install_receipt", 1_u8),
        (StoreMigrationReceipt, "store_migration_receipt", 2_u8),
        (RedirectBackupReceipt, "redirect_backup_receipt", 3_u8),
        (
            CompositionStatementReceipt,
            "composition_statement_receipt",
            4_u8
        ),
        (HealthReport, "health_report", 5_u8),
        (CheckpointLedgerReceipt, "checkpoint_ledger_receipt", 6_u8),
    ]
);

impl_closed_identifier!(
    InstallStageFinalityMode,
    InstallStageFinalityModeAdmissionReturn,
    InstallStageDeclarationDomain::FinalityMode,
    2,
    [
        (Compensable, "compensable", 1_u8),
        (Resumable, "resumable", 2_u8)
    ]
);

impl InstallStageFinalityMode {
    /// Returns `true` for [`Self::Compensable`], requiring both idempotent compensation and finalizer (`SI-08`, `IC-07`).
    #[must_use]
    pub const fn requires_compensation_and_finalizer(self) -> bool {
        match self {
            Self::Compensable => true,
            Self::Resumable => false,
        }
    }
}

impl_closed_identifier!(
    InstallStageCrashRepetitionBehavior,
    InstallStageCrashRepetitionBehaviorAdmissionReturn,
    InstallStageDeclarationDomain::CrashRepetition,
    1,
    [(
        IdempotentLeaseFencedReplay,
        "idempotent_lease_fenced_replay",
        1_u8
    )]
);

impl_closed_identifier!(
    InstallStageInnerFamilyKind,
    InstallStageInnerFamilyKindAdmissionReturn,
    InstallStageDeclarationDomain::InnerFamily,
    32,
    [
        (PlatformPaths, "platform_paths", 1_u8),
        (Ipc, "ipc", 2_u8),
        (ArtifactVerifier, "artifact_verifier", 3_u8),
        (Lifecycle, "lifecycle", 4_u8),
        (CredentialStore, "credential_store", 5_u8),
        (Firewall, "firewall", 6_u8),
        (Redirect, "redirect", 7_u8),
        (Cas, "cas", 8_u8),
        (PackageHost, "package_host", 9_u8),
        (Ingest, "ingest", 10_u8),
        (Custody, "custody", 11_u8),
        (PairingStage, "pairing_stage", 12_u8),
        (Wallet, "wallet", 13_u8),
        (Identity, "identity", 14_u8),
        (Payment, "payment", 15_u8),
        (Submission, "submission", 16_u8),
        (PublisherProof, "publisher_proof", 17_u8),
        (ClaimVerifier, "claim_verifier", 18_u8),
        (Chain, "chain", 19_u8),
        (Storage, "storage", 20_u8),
        (Transport, "transport", 21_u8),
        (Discovery, "discovery", 22_u8),
        (SeedHost, "seed_host", 23_u8),
        (Hashing, "hashing", 24_u8),
        (Kdf, "kdf", 25_u8),
        (Signature, "signature", 26_u8),
        (ChainForms, "chain_forms", 27_u8),
        (Envelope, "envelope", 28_u8),
        (Entropy, "entropy", 29_u8),
        (Filesystem, "filesystem", 30_u8),
        (IdempotencyStore, "idempotency_store", 31_u8),
        (AtRestCipher, "at_rest_cipher", 32_u8),
    ]
);

impl_closed_identifier!(
    InstallStageSlotRelation,
    InstallStageSlotRelationAdmissionReturn,
    InstallStageDeclarationDomain::SlotRelation,
    9,
    [
        (
            PlatformMatchesArtifactVerifierAndService,
            "platform_matches_artifact_verifier_and_service",
            1_u8
        ),
        (
            StoreRootsDistinctAndComplete,
            "store_roots_distinct_and_complete",
            2_u8
        ),
        (
            CacheOnlyForbidsIdentityAndNetworkConsent,
            "cache_only_forbids_identity_and_network_consent",
            3_u8
        ),
        (
            AcceptedRedirectRequiresBackupSnapshot,
            "accepted_redirect_requires_backup_snapshot",
            4_u8
        ),
        (
            CompositionMatchesReleaseCompatibilitySet,
            "composition_matches_release_compatibility_set",
            5_u8
        ),
        (
            ReadyHealthRequiresActiveProbe,
            "ready_health_requires_active_probe",
            6_u8
        ),
        (
            UpdateTransitionMatchesSchemaVersions,
            "update_transition_matches_schema_versions",
            7_u8
        ),
        (
            UninstallPreservesUserStateUnlessExplicitlyConfirmed,
            "uninstall_preserves_user_state_unless_explicitly_confirmed",
            8_u8
        ),
        (
            PostEffectRefusalRequiresCompensableFinality,
            "post_effect_refusal_requires_compensable_finality",
            9_u8
        ),
    ]
);
