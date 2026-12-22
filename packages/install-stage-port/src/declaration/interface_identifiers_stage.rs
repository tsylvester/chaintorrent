//! Stage, composition, health, update, repair, uninstall, finality, and slot closed-set identifier enums (domains 21–36) with boundary admission return aliases for [`super`].

use super::interface_error::InstallStageDeclarationError;

/// Closed swarm client provisioning strategy (`SI-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SwarmClientProvisioningMode {
    /// Default owned bundled swarm client (`"owned_default"`, wire code `1`).
    OwnedDefault,
    /// Optional user-configured third-party delegated swarm client (`"optional_third_party_delegated"`, wire code `2`).
    OptionalThirdPartyDelegated,
}

/// Two-arm boundary admission return type for [`SwarmClientProvisioningMode`].
pub type SwarmClientProvisioningModeAdmissionReturn =
    Result<SwarmClientProvisioningMode, InstallStageDeclarationError>;

/// Closed identity onboarding strategy (`SI-11`, `SI-20`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityOnboardingMode {
    /// Zero-identity cache-only mode (`"disabled_cache_only"`, wire code `1`).
    DisabledCacheOnly,
    /// Generate a fresh identity and custody material (`"create_new_identity"`, wire code `2`).
    CreateNewIdentity,
    /// Import an existing identity into encrypted custody (`"import_existing_identity"`, wire code `3`).
    ImportExistingIdentity,
}

/// Two-arm boundary admission return type for [`IdentityOnboardingMode`].
pub type IdentityOnboardingModeAdmissionReturn =
    Result<IdentityOnboardingMode, InstallStageDeclarationError>;

/// Closed configurable default network endpoint role (`SI-12`, `IC-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConfigurableEndpointRole {
    /// Settlement ledger chain endpoint (`"chain"`, wire code `1`).
    Chain,
    /// Peer discovery bootstrap endpoint (`"discovery"`, wire code `2`).
    Discovery,
    /// Overlay transport relay endpoint (`"relay"`, wire code `3`).
    Relay,
    /// Package ingest service endpoint (`"ingest"`, wire code `4`).
    Ingest,
}

/// Two-arm boundary admission return type for [`ConfigurableEndpointRole`].
pub type ConfigurableEndpointRoleAdmissionReturn =
    Result<ConfigurableEndpointRole, InstallStageDeclarationError>;

/// Closed composed application family role required by `SI-10` and `IC-05` (`1_u8..=19_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InstallComposedFamilyRole {
    /// Package-host integration family (`"package_host"`, wire code `1`).
    PackageHost,
    /// Package ingest family (`"ingest"`, wire code `2`).
    Ingest,
    /// Settlement ledger chain family (`"chain"`, wire code `3`).
    Chain,
    /// Credential-KEM family (`"credential_kem"`, wire code `4`).
    CredentialKem,
    /// Key-agreement / recipient-envelope family (`"key_agreement"`, wire code `5`).
    KeyAgreement,
    /// Verifiable delivery proof family (`"delivery_proof"`, wire code `6`).
    DeliveryProof,
    /// Payload stream cipher family (`"payload_cipher"`, wire code `7`).
    PayloadCipher,
    /// Verified-streaming Merkle hashing family (`"hashing"`, wire code `8`).
    Hashing,
    /// Key-derivation function family (`"kdf"`, wire code `9`).
    Kdf,
    /// Digital signature family (`"signature"`, wire code `10`).
    Signature,
    /// Payment-asset resolution family (`"payment_asset"`, wire code `11`).
    PaymentAsset,
    /// Wallet signing family (`"wallet"`, wire code `12`).
    Wallet,
    /// Identity registry family (`"identity"`, wire code `13`).
    Identity,
    /// Secret custody family (`"custody"`, wire code `14`).
    Custody,
    /// Settlement submission and observation family (`"settlement"`, wire code `15`).
    Settlement,
    /// Entitlement ledger family (`"entitlement"`, wire code `16`).
    Entitlement,
    /// Swarm transport family (`"transport"`, wire code `17`).
    Transport,
    /// Peer discovery family (`"discovery"`, wire code `18`).
    Discovery,
    /// Seed-host persistence and serving family (`"seed_host"`, wire code `19`).
    SeedHost,
}

/// Two-arm boundary admission return type for [`InstallComposedFamilyRole`].
pub type InstallComposedFamilyRoleAdmissionReturn =
    Result<InstallComposedFamilyRole, InstallStageDeclarationError>;

/// Closed `<Family>CollaboratorSet` subset-only pairing collaborator family role (`SI-10`, `IC-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SubsetCollaboratorFamilyRole {
    /// Pairing hash-to-scalar reduction collaborator (`"hash_to_scalar"`, wire code `1`).
    HashToScalar,
    /// Pairing `Fp12` target-group encoding collaborator (`"target_group_encoding"`, wire code `2`).
    TargetGroupEncoding,
}

/// Two-arm boundary admission return type for [`SubsetCollaboratorFamilyRole`].
pub type SubsetCollaboratorFamilyRoleAdmissionReturn =
    Result<SubsetCollaboratorFamilyRole, InstallStageDeclarationError>;

/// Closed installation health state reported identically across all control surfaces (`SI-13`, `IC-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InstallHealthState {
    /// Binaries and store roots present but not yet configured (`"installed"`, wire code `1`).
    Installed,
    /// Configuration present but active readiness probe not yet verified (`"configured"`, wire code `2`).
    Configured,
    /// Partially healthy or recovering installation (`"degraded"`, wire code `3`).
    Degraded,
    /// Active installation fails compatibility or schema admission (`"incompatible"`, wire code `4`).
    Incompatible,
    /// Active end-to-end readiness probe passed; sole state admitting protected operations (`"ready"`, wire code `5`).
    Ready,
}

/// Two-arm boundary admission return type for [`InstallHealthState`].
pub type InstallHealthStateAdmissionReturn =
    Result<InstallHealthState, InstallStageDeclarationError>;

/// Closed health readiness probe basis making passive file-or-process readiness unrepresentable (`SI-13`, `IC-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HealthProbeBasis {
    /// Active end-to-end readiness probe against the live daemon and stores (`"active_end_to_end_probe"`, wire code `1`).
    ActiveEndToEndProbe,
}

/// Two-arm boundary admission return type for [`HealthProbeBasis`].
pub type HealthProbeBasisAdmissionReturn = Result<HealthProbeBasis, InstallStageDeclarationError>;

/// Closed configuration schema transition direction during signed atomic updates (`SI-17`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UpdateSchemaTransitionKind {
    /// Binary update with unchanged configuration schema version (`"no_schema_change"`, wire code `1`).
    NoSchemaChange,
    /// Forward additive configuration schema migration (`"forward_additive_migration"`, wire code `2`).
    ForwardAdditiveMigration,
    /// Reversible rollback to an earlier configuration schema version (`"rollback_previous_version"`, wire code `3`).
    RollbackPreviousVersion,
}

/// Two-arm boundary admission return type for [`UpdateSchemaTransitionKind`].
pub type UpdateSchemaTransitionKindAdmissionReturn =
    Result<UpdateSchemaTransitionKind, InstallStageDeclarationError>;

/// Closed target component identifier for state-preserving installation repair (`SI-16`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RepairComponentKind {
    /// Installed executable binaries (`"binaries"`, wire code `1`).
    Binaries,
    /// Host daemon service or task registration (`"service_registration"`, wire code `2`).
    ServiceRegistration,
    /// Six-store-root and IPC endpoint permissions (`"store_permissions"`, wire code `3`).
    StorePermissions,
    /// Configuration registry schema and entries (`"configuration_registry"`, wire code `4`).
    ConfigurationRegistry,
    /// Active adapter composition wiring (`"adapter_composition"`, wire code `5`).
    AdapterComposition,
}

/// Two-arm boundary admission return type for [`RepairComponentKind`].
pub type RepairComponentKindAdmissionReturn =
    Result<RepairComponentKind, InstallStageDeclarationError>;

/// Closed user-state preservation policy governing uninstall sagas (`SI-18`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UninstallPreservationPolicy {
    /// Default uninstall preserving identity/recovery references and plaintext CAS (`"preserve_user_state_default"`, wire code `1`).
    PreserveUserStateDefault,
    /// Explicitly confirmed removal of identity/recovery references while preserving plaintext CAS (`"explicit_remove_identity_and_recovery"`, wire code `2`).
    ExplicitRemoveIdentityAndRecovery,
    /// Explicitly confirmed removal of plaintext CAS while preserving identity/recovery references (`"explicit_remove_plaintext_cas"`, wire code `3`).
    ExplicitRemovePlaintextCas,
    /// Explicitly confirmed removal of both identity/recovery references and plaintext CAS (`"explicit_remove_all_user_state"`, wire code `4`).
    ExplicitRemoveAllUserState,
}

/// Two-arm boundary admission return type for [`UninstallPreservationPolicy`].
pub type UninstallPreservationPolicyAdmissionReturn =
    Result<UninstallPreservationPolicy, InstallStageDeclarationError>;

/// Closed named input-slot identifier for `install-stage-port` operations (`1_u8..=10_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InstallStageInputSlot {
    /// Target OS, architecture, service facility, and artifact verifier context (`"platform_context"`, wire code `1`).
    PlatformContext,
    /// Signed release artifact bundle (`"artifact_bundle"`, wire code `2`).
    ArtifactBundle,
    /// Six-store-root and IPC permission layout (`"store_root_layout"`, wire code `3`).
    StoreRootLayout,
    /// Explicit user onboarding consent record (`"consent_record"`, wire code `4`).
    ConsentRecord,
    /// Reversible package-manager redirect configuration (`"redirect_config"`, wire code `5`).
    RedirectConfig,
    /// Full composed family plan and compatibility descriptors (`"composition_plan"`, wire code `6`).
    CompositionPlan,
    /// Single-use custody-protected onboarding secret (`"onboarding_secret"`, wire code `7`).
    OnboardingSecret,
    /// Signed atomic update manifest (`"update_manifest"`, wire code `8`).
    UpdateManifest,
    /// State-preserving repair request (`"repair_request"`, wire code `9`).
    RepairRequest,
    /// State-preserving uninstall request (`"uninstall_request"`, wire code `10`).
    UninstallRequest,
}

/// Two-arm boundary admission return type for [`InstallStageInputSlot`].
pub type InstallStageInputSlotAdmissionReturn =
    Result<InstallStageInputSlot, InstallStageDeclarationError>;

/// Closed named output-slot identifier for `install-stage-port` operations (`1_u8..=6_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InstallStageOutputSlot {
    /// Installation completion receipt (`"install_receipt"`, wire code `1`).
    InstallReceipt,
    /// Store-root migration receipt (`"store_migration_receipt"`, wire code `2`).
    StoreMigrationReceipt,
    /// Pre-change redirect backup snapshot receipt (`"redirect_backup_receipt"`, wire code `3`).
    RedirectBackupReceipt,
    /// Admitted composition statement receipt (`"composition_statement_receipt"`, wire code `4`).
    CompositionStatementReceipt,
    /// Active end-to-end health readiness report (`"health_report"`, wire code `5`).
    HealthReport,
    /// Durable checkpoint ledger receipt (`"checkpoint_ledger_receipt"`, wire code `6`).
    CheckpointLedgerReceipt,
}

/// Two-arm boundary admission return type for [`InstallStageOutputSlot`].
pub type InstallStageOutputSlotAdmissionReturn =
    Result<InstallStageOutputSlot, InstallStageDeclarationError>;

/// Closed static saga finality mode for `install-stage-port` (omitting `Terminal` so install, migration, repair, update, and uninstall remain compensable or resumable; `SI-08`, `SI-15`, `IC-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InstallStageFinalityMode {
    /// Provisional effect guarded by both idempotent compensation and idempotent finalizer (`"compensable"`, wire code `1`).
    Compensable,
    /// Idempotent checkpointed continuation across retries (`"resumable"`, wire code `2`).
    Resumable,
}

/// Two-arm boundary admission return type for [`InstallStageFinalityMode`].
pub type InstallStageFinalityModeAdmissionReturn =
    Result<InstallStageFinalityMode, InstallStageDeclarationError>;

/// Closed crash-repetition recovery classification for `install-stage-port` (`SI-15`, `IC-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InstallStageCrashRepetitionBehavior {
    /// Idempotent lease-fenced replay over durable checkpoint custody (`"idempotent_lease_fenced_replay"`, wire code `1`).
    IdempotentLeaseFencedReplay,
}

/// Two-arm boundary admission return type for [`InstallStageCrashRepetitionBehavior`].
pub type InstallStageCrashRepetitionBehaviorAdmissionReturn =
    Result<InstallStageCrashRepetitionBehavior, InstallStageDeclarationError>;

/// Closed inner family dependency identifier for static `install-stage-port` member declarations (`1_u8..=32_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InstallStageInnerFamilyKind {
    /// Platform standard directory paths port (`"platform_paths"`, wire code `1`).
    PlatformPaths,
    /// Local daemon IPC port (`"ipc"`, wire code `2`).
    Ipc,
    /// Release artifact signature verifier port (`"artifact_verifier"`, wire code `3`).
    ArtifactVerifier,
    /// Host service lifecycle port (`"lifecycle"`, wire code `4`).
    Lifecycle,
    /// Host credential store port (`"credential_store"`, wire code `5`).
    CredentialStore,
    /// Host firewall port (`"firewall"`, wire code `6`).
    Firewall,
    /// Package-manager redirect port (`"redirect"`, wire code `7`).
    Redirect,
    /// Plaintext CAS port (`"cas"`, wire code `8`).
    Cas,
    /// Package-host port (`"package_host"`, wire code `9`).
    PackageHost,
    /// Ingest port (`"ingest"`, wire code `10`).
    Ingest,
    /// Secret custody port (`"custody"`, wire code `11`).
    Custody,
    /// Device pairing stage port (`"pairing_stage"`, wire code `12`).
    PairingStage,
    /// Wallet port (`"wallet"`, wire code `13`).
    Wallet,
    /// Identity port (`"identity"`, wire code `14`).
    Identity,
    /// Payment port (`"payment"`, wire code `15`).
    Payment,
    /// Submission port (`"submission"`, wire code `16`).
    Submission,
    /// Publisher proof port (`"publisher_proof"`, wire code `17`).
    PublisherProof,
    /// Claim verifier port (`"claim_verifier"`, wire code `18`).
    ClaimVerifier,
    /// Chain port (`"chain"`, wire code `19`).
    Chain,
    /// Storage port (`"storage"`, wire code `20`).
    Storage,
    /// Transport port (`"transport"`, wire code `21`).
    Transport,
    /// Discovery port (`"discovery"`, wire code `22`).
    Discovery,
    /// Seed-host port (`"seed_host"`, wire code `23`).
    SeedHost,
    /// Hashing port (`"hashing"`, wire code `24`).
    Hashing,
    /// KDF port (`"kdf"`, wire code `25`).
    Kdf,
    /// Signature port (`"signature"`, wire code `26`).
    Signature,
    /// Chain-forms port (`"chain_forms"`, wire code `27`).
    ChainForms,
    /// Envelope port (`"envelope"`, wire code `28`).
    Envelope,
    /// OS entropy port (`"entropy"`, wire code `29`).
    Entropy,
    /// OS filesystem port (`"filesystem"`, wire code `30`).
    Filesystem,
    /// Durable idempotency store port (`"idempotency_store"`, wire code `31`).
    IdempotencyStore,
    /// At-rest authenticated cipher port (`"at_rest_cipher"`, wire code `32`).
    AtRestCipher,
}

/// Two-arm boundary admission return type for [`InstallStageInnerFamilyKind`].
pub type InstallStageInnerFamilyKindAdmissionReturn =
    Result<InstallStageInnerFamilyKind, InstallStageDeclarationError>;

/// Closed cross-slot invariant identifier declared by `install-stage-port` members (`1_u8..=9_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InstallStageSlotRelation {
    /// Platform OS matches both artifact verifier and service facility (`"platform_matches_artifact_verifier_and_service"`, wire code `1`).
    PlatformMatchesArtifactVerifierAndService,
    /// All six store roots are distinct, non-coinciding, and explicitly permissioned (`"store_roots_distinct_and_complete"`, wire code `2`).
    StoreRootsDistinctAndComplete,
    /// Cache-only mode forbids identity onboarding and network consent items (`"cache_only_forbids_identity_and_network_consent"`, wire code `3`).
    CacheOnlyForbidsIdentityAndNetworkConsent,
    /// Accepted package-manager redirect requires a pre-change backup snapshot (`"accepted_redirect_requires_backup_snapshot"`, wire code `4`).
    AcceptedRedirectRequiresBackupSnapshot,
    /// Composed family forms match the declared release compatibility set (`"composition_matches_release_compatibility_set"`, wire code `5`).
    CompositionMatchesReleaseCompatibilitySet,
    /// Ready health state requires an active end-to-end probe (`"ready_health_requires_active_probe"`, wire code `6`).
    ReadyHealthRequiresActiveProbe,
    /// Update schema transition agrees strictly with `from_config_version` and `to_config_version` (`"update_transition_matches_schema_versions"`, wire code `7`).
    UpdateTransitionMatchesSchemaVersions,
    /// Uninstall preserves user state unless explicitly confirmed (`"uninstall_preserves_user_state_unless_explicitly_confirmed"`, wire code `8`).
    UninstallPreservesUserStateUnlessExplicitlyConfirmed,
    /// Any member whose refusal can follow its own effect declares compensable finality (`"post_effect_refusal_requires_compensable_finality"`, wire code `9`).
    PostEffectRefusalRequiresCompensableFinality,
}

/// Two-arm boundary admission return type for [`InstallStageSlotRelation`].
pub type InstallStageSlotRelationAdmissionReturn =
    Result<InstallStageSlotRelation, InstallStageDeclarationError>;
