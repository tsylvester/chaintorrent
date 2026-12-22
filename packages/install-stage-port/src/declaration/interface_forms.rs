//! Bounded form descriptors, validated records, plan parameters, static member declaration, constructor parameters, and return aliases for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseFormDescriptor};
use protocol_products::capsule_and_key_forms::{
    PieceGroupKeyFormDescriptor, SidecarEntryFormDescriptor,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::credential_forms::{
    CredentialForm, IssuanceSecretFormDescriptor, ParameterSetFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor, VerifierForm,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, ContentTermsFormDescriptor, DeploymentIdFormDescriptor,
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, ParameterSetDigestFormDescriptor,
    PaymentAssetIdFormDescriptor, PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor, TlsProfileDescriptorFormDescriptor,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleRootForm};
use protocol_products::piece_geometry::PieceGeometryForm;
use protocol_products::swarm_locators::{CandidatePeerForm, SwarmLocatorForm};

use super::interface_error::InstallStageDeclarationError;
use super::interface_identifiers_core::{
    ArtifactSignatureScheme, FirstRunClosureDisclosure, InstallCheckpointKind, InstallConsentItem,
    InstallControlSurface, InstallOperatingMode, InstallOperationKind,
    InstallStageDeclarationEncodingVersion, InstallStageIdentifier, InstallStoreRootKind,
    OnboardingEntrySurface, RedirectConsentDecision, RedirectScopeKind, ServiceFacilityKind,
    StorePermissionScope, SupportedPackageManager, TargetCpuArchitecture, TargetOperatingSystem,
};
use super::interface_identifiers_stage::{
    ConfigurableEndpointRole, HealthProbeBasis, IdentityOnboardingMode, InstallComposedFamilyRole,
    InstallHealthState, InstallStageCrashRepetitionBehavior, InstallStageFinalityMode,
    InstallStageInnerFamilyKind, InstallStageInputSlot, InstallStageOutputSlot,
    InstallStageSlotRelation, RepairComponentKind, SubsetCollaboratorFamilyRole,
    SwarmClientProvisioningMode, UpdateSchemaTransitionKind,
};

/// Constructor parameters for [`PlatformTargetFormDescriptor::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PlatformTargetFormDescriptorConstructorParams {
    /// Target operating system (`SI-03`, `IC-02`).
    pub operating_system: TargetOperatingSystem,
    /// Target CPU architecture (`SI-03`, `IC-02`).
    pub architecture: TargetCpuArchitecture,
    /// Host service facility matching `operating_system` (`SI-06`, `IC-03`).
    pub service_facility: ServiceFacilityKind,
    /// Artifact signature verification scheme admitting `operating_system` (`SI-04`, `IC-02`).
    pub artifact_verifier: ArtifactSignatureScheme,
}

/// Validated platform, architecture, service-facility, and artifact-verifier form descriptor (`SI-03`, `SI-04`, `SI-06`, `IC-02`, `IC-03`).
///
/// # Examples
///
/// ```
/// // Covers: SI-03, SI-04, SI-06, IC-02, IC-03, BRANCH-PLATFORM-VALID, BRANCH-PLATFORM-INCOMPATIBLE-SERVICE-FACILITY
/// // Contract: PlatformTargetFormDescriptor::try_new admits OS-aligned service facilities and verifiers and refuses OS mismatches.
/// // Arrange: valid Linux/SystemdUser/Sigstore parameters and mismatched Linux/LaunchdUserAgent/Sigstore parameters.
/// // Act: call PlatformTargetFormDescriptor::try_new on both parameter sets.
/// // Assert: aligned parameters return Ok with matching accessors and mismatched service facility returns IncompatibleServiceFacility.
/// use install_stage_port::declaration::{
///     ArtifactSignatureScheme, InstallStageDeclarationError, PlatformTargetFormDescriptor,
///     PlatformTargetFormDescriptorConstructorParams, ServiceFacilityKind, TargetCpuArchitecture,
///     TargetOperatingSystem,
/// };
///
/// // Arrange
/// let valid = PlatformTargetFormDescriptorConstructorParams {
///     operating_system: TargetOperatingSystem::Linux,
///     architecture: TargetCpuArchitecture::X86_64,
///     service_facility: ServiceFacilityKind::SystemdUser,
///     artifact_verifier: ArtifactSignatureScheme::Sigstore,
/// };
/// let mismatched = PlatformTargetFormDescriptorConstructorParams {
///     service_facility: ServiceFacilityKind::LaunchdUserAgent,
///     ..valid
/// };
///
/// // Act
/// let admitted = PlatformTargetFormDescriptor::try_new(valid)?;
/// let refused = PlatformTargetFormDescriptor::try_new(mismatched);
///
/// // Assert
/// assert_eq!(admitted.operating_system(), TargetOperatingSystem::Linux);
/// assert_eq!(admitted.architecture(), TargetCpuArchitecture::X86_64);
/// assert_eq!(admitted.service_facility(), ServiceFacilityKind::SystemdUser);
/// assert_eq!(admitted.artifact_verifier(), ArtifactSignatureScheme::Sigstore);
/// assert_eq!(
///     refused,
///     Err(InstallStageDeclarationError::IncompatibleServiceFacility {
///         operating_system: TargetOperatingSystem::Linux,
///         service_facility: ServiceFacilityKind::LaunchdUserAgent,
///     })
/// );
/// # Ok::<(), InstallStageDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformTargetFormDescriptor {
    pub(super) operating_system: TargetOperatingSystem,
    pub(super) architecture: TargetCpuArchitecture,
    pub(super) service_facility: ServiceFacilityKind,
    pub(super) artifact_verifier: ArtifactSignatureScheme,
}

/// Two-arm return type for [`PlatformTargetFormDescriptor::try_new`].
pub type PlatformTargetFormDescriptorReturn =
    Result<PlatformTargetFormDescriptor, InstallStageDeclarationError>;

/// Constructor parameters for [`StoreRootLayoutFormDescriptor::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct StoreRootLayoutFormDescriptorConstructorParams {
    /// Explicit permission scopes covering every variant in [`InstallStoreRootKind::ALL`].
    pub root_scopes: BTreeMap<InstallStoreRootKind, StorePermissionScope>,
    /// Explicit principal permission scope for the local daemon IPC endpoint.
    pub ipc_endpoint_scope: StorePermissionScope,
}

/// Validated complete six-store-root and IPC permission layout form descriptor (`SI-05`, `SI-14`, `IC-07`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StoreRootLayoutFormDescriptor {
    pub(super) root_scopes: BTreeMap<InstallStoreRootKind, StorePermissionScope>,
    pub(super) ipc_endpoint_scope: StorePermissionScope,
}

/// Two-arm return type for [`StoreRootLayoutFormDescriptor::try_new`].
pub type StoreRootLayoutFormDescriptorReturn =
    Result<StoreRootLayoutFormDescriptor, InstallStageDeclarationError>;

/// Closed reversible package-manager redirect form descriptor making unbacked accepted mutation unrepresentable (`SI-07`, `SI-08`, `IC-06`).
///
/// # Examples
///
/// ```
/// // Covers: SI-07, SI-08, IC-06, BRANCH-REDIRECT-DECLINED, BRANCH-REDIRECT-ACCEPTED-WITH-BACKUP
/// // Contract: RedirectFormDescriptor maps DeclinedNoMutation to Declined/false and AcceptedWithBackup to Accepted/true.
/// // Arrange: both RedirectFormDescriptor variants.
/// // Act: query consent_decision and requires_backup_snapshot on both values.
/// // Assert: DeclinedNoMutation yields (Declined, false) and AcceptedWithBackup yields (Accepted, true).
/// use install_stage_port::declaration::{
///     RedirectConsentDecision, RedirectFormDescriptor, RedirectScopeKind, SupportedPackageManager,
/// };
///
/// // Arrange
/// let declined = RedirectFormDescriptor::DeclinedNoMutation;
/// let accepted = RedirectFormDescriptor::AcceptedWithBackup {
///     package_manager: SupportedPackageManager::Npm,
///     scope: RedirectScopeKind::User,
/// };
///
/// // Act
/// let declined_pair = (declined.consent_decision(), declined.requires_backup_snapshot());
/// let accepted_pair = (accepted.consent_decision(), accepted.requires_backup_snapshot());
///
/// // Assert
/// assert_eq!(declined_pair, (RedirectConsentDecision::Declined, false));
/// assert_eq!(accepted_pair, (RedirectConsentDecision::Accepted, true));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedirectFormDescriptor {
    /// User declined redirect; zero package-manager files are mutated.
    DeclinedNoMutation,
    /// User accepted redirect with mandatory pre-change backup snapshot.
    AcceptedWithBackup {
        /// Target package manager being redirected.
        package_manager: SupportedPackageManager,
        /// Configuration scope targeted by the redirect.
        scope: RedirectScopeKind,
    },
}

/// Constructor parameters for [`InstallConsentFormDescriptor::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct InstallConsentFormDescriptorConstructorParams {
    /// Selected operating mode governing admitted consent prompts and closure disclosure.
    pub operating_mode: InstallOperatingMode,
    /// Explicit per-item user consent dispositions.
    pub item_decisions: BTreeMap<InstallConsentItem, RedirectConsentDecision>,
    /// First-run disk-and-bandwidth doubling disclosure state.
    pub closure_disclosure: FirstRunClosureDisclosure,
}

/// Validated explicit onboarding consent and closure-disclosure form descriptor (`SI-19`, `SI-20`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InstallConsentFormDescriptor {
    pub(super) operating_mode: InstallOperatingMode,
    pub(super) item_decisions: BTreeMap<InstallConsentItem, RedirectConsentDecision>,
    pub(super) closure_disclosure: FirstRunClosureDisclosure,
}

/// Two-arm return type for [`InstallConsentFormDescriptor::try_new`].
pub type InstallConsentFormDescriptorReturn =
    Result<InstallConsentFormDescriptor, InstallStageDeclarationError>;

/// Constructor parameters for [`InstallCompositionFormDescriptor::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct InstallCompositionFormDescriptorConstructorParams {
    /// Declared compatibility statement form descriptor.
    pub compatibility_statement_form: CompatibilityStatementFormDescriptor,
    /// Declared release compatibility set form descriptor.
    pub release_set_form: ReleaseCompatibilitySetFormDescriptor,
    /// Declared deployment hash-card form descriptor.
    pub deployment_hash_card_form: DeploymentHashCardFormDescriptor,
    /// Declared deployment identifier form descriptor.
    pub deployment_id_form: DeploymentIdFormDescriptor,
    /// Declared compatibility suite identifier form descriptor.
    pub compatibility_suite_id_form: CompatibilitySuiteIdFormDescriptor,
    /// Declared parameter-set digest form descriptor.
    pub parameter_set_digest_form: ParameterSetDigestFormDescriptor,
    /// Declared chain principal form descriptor.
    pub principal_form: PrincipalIdFormDescriptor,
    /// Declared chain entitlement identifier form descriptor.
    pub entitlement_id_form: EntitlementIdFormDescriptor,
    /// Declared interval index form descriptor.
    pub interval_index_form: IntervalIndexFormDescriptor,
    /// Declared payment-asset identifier form descriptor.
    pub payment_asset_id_form: PaymentAssetIdFormDescriptor,
    /// Declared content-terms form descriptor.
    pub content_terms_form: ContentTermsFormDescriptor,
    /// Declared settlement finality tier identifier.
    pub settlement_tier: SettlementTierIdentifier,
    /// Declared piece-geometry form descriptor.
    pub piece_geometry_form: PieceGeometryForm,
    /// Declared verified-streaming Merkle commitment scheme identifier.
    pub commitment_scheme_id: CommitmentSchemeId,
    /// Declared Merkle root form descriptor.
    pub merkle_root_form: MerkleRootForm,
    /// Declared handshake key-commitment form descriptor.
    pub handshake_key_commitment_form: HandshakeKeyCommitmentFormDescriptor,
    /// Declared post-quantum key-commitment form descriptor.
    pub pq_key_commitment_form: PqKeyCommitmentFormDescriptor,
    /// Declared DID document anchor form descriptor.
    pub did_document_anchor_form: DidDocumentAnchorFormDescriptor,
    /// Declared TLS profile descriptor form.
    pub tls_profile_descriptor_form: TlsProfileDescriptorFormDescriptor,
    /// Declared swarm locator form descriptor.
    pub swarm_locator_form: SwarmLocatorForm,
    /// Declared candidate peer form descriptor.
    pub candidate_peer_form: CandidatePeerForm,
    /// Declared credential-KEM suite form.
    pub credential_form: CredentialForm,
    /// Declared parameter-set product form descriptor.
    pub parameter_set_form: ParameterSetFormDescriptor,
    /// Declared issuance-secret product form descriptor.
    pub issuance_secret_form: IssuanceSecretFormDescriptor,
    /// Declared piece-group key form descriptor.
    pub piece_group_key_form: PieceGroupKeyFormDescriptor,
    /// Declared sidecar entry form descriptor.
    pub sidecar_entry_form: SidecarEntryFormDescriptor,
    /// Declared recipient envelope algebra identifier.
    pub envelope_algebra: EnvelopeAlgebraIdentifier,
    /// Declared recipient envelope public-key form descriptor.
    pub envelope_public_key_form: EnvelopePublicKeyFormDescriptor,
    /// Declared recipient envelope secret-key form descriptor.
    pub envelope_secret_key_form: EnvelopeSecretKeyFormDescriptor,
    /// Declared proof-of-possession statement form descriptor.
    pub pop_statement_form: PopStatementFormDescriptor,
    /// Declared credential-envelope product form descriptor.
    pub envelope_product_form: EnvelopeProductFormDescriptor,
    /// Declared verifiable-delivery verifier form identifier.
    pub verifier_form: VerifierForm,
    /// Declared delivery-statement form descriptor.
    pub delivery_statement_form: DeliveryStatementFormDescriptor,
    /// Declared delivery-proof form descriptor.
    pub delivery_proof_form: DeliveryProofFormDescriptor,
    /// Declared signed-intent form descriptor.
    pub signed_intent_form: SignedIntentFormDescriptor,
    /// Declared claim-voucher form descriptor.
    pub claim_voucher_form: ClaimVoucherFormDescriptor,
    /// Complete set of composed family roles covering [`InstallComposedFamilyRole::ALL`].
    pub required_families: BTreeSet<InstallComposedFamilyRole>,
    /// Subset-only pairing collaborator family roles matching `compatibility_statement_form.uses_pairing_collaborators()`.
    pub required_subset_collaborators: BTreeSet<SubsetCollaboratorFamilyRole>,
    /// Complete set of configurable endpoint roles covering [`ConfigurableEndpointRole::ALL`].
    pub required_endpoints: BTreeSet<ConfigurableEndpointRole>,
}

/// Validated cross-family composition form descriptor aligning all nineteen composed families, four endpoint roles, subset collaborators, and upstream `protocol_products` forms (`SI-09`, `SI-10`, `SI-12`, `IC-04`, `IC-05`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InstallCompositionFormDescriptor {
    pub(super) compatibility_statement_form: CompatibilityStatementFormDescriptor,
    pub(super) release_set_form: ReleaseCompatibilitySetFormDescriptor,
    pub(super) deployment_hash_card_form: DeploymentHashCardFormDescriptor,
    pub(super) deployment_id_form: DeploymentIdFormDescriptor,
    pub(super) compatibility_suite_id_form: CompatibilitySuiteIdFormDescriptor,
    pub(super) parameter_set_digest_form: ParameterSetDigestFormDescriptor,
    pub(super) principal_form: PrincipalIdFormDescriptor,
    pub(super) entitlement_id_form: EntitlementIdFormDescriptor,
    pub(super) interval_index_form: IntervalIndexFormDescriptor,
    pub(super) payment_asset_id_form: PaymentAssetIdFormDescriptor,
    pub(super) content_terms_form: ContentTermsFormDescriptor,
    pub(super) settlement_tier: SettlementTierIdentifier,
    pub(super) piece_geometry_form: PieceGeometryForm,
    pub(super) commitment_scheme_id: CommitmentSchemeId,
    pub(super) merkle_root_form: MerkleRootForm,
    pub(super) handshake_key_commitment_form: HandshakeKeyCommitmentFormDescriptor,
    pub(super) pq_key_commitment_form: PqKeyCommitmentFormDescriptor,
    pub(super) did_document_anchor_form: DidDocumentAnchorFormDescriptor,
    pub(super) tls_profile_descriptor_form: TlsProfileDescriptorFormDescriptor,
    pub(super) swarm_locator_form: SwarmLocatorForm,
    pub(super) candidate_peer_form: CandidatePeerForm,
    pub(super) credential_form: CredentialForm,
    pub(super) parameter_set_form: ParameterSetFormDescriptor,
    pub(super) issuance_secret_form: IssuanceSecretFormDescriptor,
    pub(super) piece_group_key_form: PieceGroupKeyFormDescriptor,
    pub(super) sidecar_entry_form: SidecarEntryFormDescriptor,
    pub(super) envelope_algebra: EnvelopeAlgebraIdentifier,
    pub(super) envelope_public_key_form: EnvelopePublicKeyFormDescriptor,
    pub(super) envelope_secret_key_form: EnvelopeSecretKeyFormDescriptor,
    pub(super) pop_statement_form: PopStatementFormDescriptor,
    pub(super) envelope_product_form: EnvelopeProductFormDescriptor,
    pub(super) verifier_form: VerifierForm,
    pub(super) delivery_statement_form: DeliveryStatementFormDescriptor,
    pub(super) delivery_proof_form: DeliveryProofFormDescriptor,
    pub(super) signed_intent_form: SignedIntentFormDescriptor,
    pub(super) claim_voucher_form: ClaimVoucherFormDescriptor,
    pub(super) required_families: BTreeSet<InstallComposedFamilyRole>,
    pub(super) required_subset_collaborators: BTreeSet<SubsetCollaboratorFamilyRole>,
    pub(super) required_endpoints: BTreeSet<ConfigurableEndpointRole>,
}

/// Two-arm return type for [`InstallCompositionFormDescriptor::try_new`].
pub type InstallCompositionFormDescriptorReturn =
    Result<InstallCompositionFormDescriptor, InstallStageDeclarationError>;

/// Invariant-free health report form descriptor binding readiness unconditionally to [`HealthProbeBasis::ActiveEndToEndProbe`] across all control surfaces (`SI-13`, `IC-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HealthReportFormDescriptor {
    /// Observed installation health state.
    pub health_state: InstallHealthState,
    /// Mandatory active end-to-end probe basis.
    pub probe_basis: HealthProbeBasis,
    /// Control surface rendering this report.
    pub control_surface: InstallControlSurface,
}

/// Constructor parameters for [`UpdateFormDescriptor::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct UpdateFormDescriptorConstructorParams {
    /// Cryptographic signature scheme authenticating the update artifact.
    pub artifact_verifier: ArtifactSignatureScheme,
    /// Configuration schema transition direction (`SI-17`).
    pub schema_transition: UpdateSchemaTransitionKind,
    /// Current configuration schema version (`>= MIN_CONFIG_SCHEMA_VERSION`).
    pub from_config_version: u32,
    /// Target configuration schema version (`>= MIN_CONFIG_SCHEMA_VERSION`).
    pub to_config_version: u32,
}

/// Validated signed, atomic, reversible update form descriptor (`SI-04`, `SI-17`, `IC-02`, `IC-04`, `IC-07`).
///
/// # Examples
///
/// ```
/// // Covers: SI-04, SI-17, IC-02, IC-04, IC-07, BRANCH-UPDATE-FORM-VALID, BRANCH-UPDATE-INVALID-VERSION-TRANSITION
/// // Contract: UpdateFormDescriptor::try_new enforces nonzero versions matching schema_transition direction.
/// // Arrange: valid ForwardAdditiveMigration (1 -> 2) and invalid ForwardAdditiveMigration (2 -> 2).
/// // Act: call UpdateFormDescriptor::try_new on both parameter sets.
/// // Assert: 1 -> 2 succeeds with matching accessors while 2 -> 2 fails with InvalidUpdateVersionTransition.
/// use install_stage_port::declaration::{
///     ArtifactSignatureScheme, InstallStageDeclarationError, UpdateFormDescriptor,
///     UpdateFormDescriptorConstructorParams, UpdateSchemaTransitionKind,
/// };
///
/// // Arrange
/// let valid = UpdateFormDescriptorConstructorParams {
///     artifact_verifier: ArtifactSignatureScheme::Sigstore,
///     schema_transition: UpdateSchemaTransitionKind::ForwardAdditiveMigration,
///     from_config_version: 1,
///     to_config_version: 2,
/// };
/// let invalid = UpdateFormDescriptorConstructorParams {
///     from_config_version: 2,
///     ..valid
/// };
///
/// // Act
/// let admitted = UpdateFormDescriptor::try_new(valid)?;
/// let refused = UpdateFormDescriptor::try_new(invalid);
///
/// // Assert
/// assert_eq!(admitted.from_config_version(), 1);
/// assert_eq!(admitted.to_config_version(), 2);
/// assert_eq!(
///     refused,
///     Err(InstallStageDeclarationError::InvalidUpdateVersionTransition {
///         transition: UpdateSchemaTransitionKind::ForwardAdditiveMigration,
///         from_version: 2,
///         to_version: 2,
///     })
/// );
/// # Ok::<(), InstallStageDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UpdateFormDescriptor {
    pub(super) artifact_verifier: ArtifactSignatureScheme,
    pub(super) schema_transition: UpdateSchemaTransitionKind,
    pub(super) from_config_version: u32,
    pub(super) to_config_version: u32,
}

/// Two-arm return type for [`UpdateFormDescriptor::try_new`].
pub type UpdateFormDescriptorReturn = Result<UpdateFormDescriptor, InstallStageDeclarationError>;

/// Constructor parameters for [`RepairFormDescriptor::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RepairFormDescriptorConstructorParams {
    /// Non-empty set of installation components targeted for state-preserving repair.
    pub target_components: BTreeSet<RepairComponentKind>,
    /// Control surface invoking repair (`SI-16`).
    pub invoking_surface: InstallControlSurface,
}

/// Validated state-preserving repair form descriptor (`SI-16`, `IC-07`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RepairFormDescriptor {
    pub(super) target_components: BTreeSet<RepairComponentKind>,
    pub(super) invoking_surface: InstallControlSurface,
}

/// Two-arm return type for [`RepairFormDescriptor::try_new`].
pub type RepairFormDescriptorReturn = Result<RepairFormDescriptor, InstallStageDeclarationError>;

/// Constructor parameters for [`OnboardingSecretFormDescriptor::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OnboardingSecretFormDescriptorConstructorParams {
    /// Single-use form descriptor required to be `Secret` with `CustodyProtected` custody class.
    pub single_use_form: SingleUseFormDescriptor,
    /// Single-use commit mode required to be `DurableStoreCustody`.
    pub commit_mode: SingleUseCommitMode,
}

/// Validated custody-protected single-use onboarding secret form descriptor (`SI-11`, `IC-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OnboardingSecretFormDescriptor {
    pub(super) single_use_form: SingleUseFormDescriptor,
    pub(super) commit_mode: SingleUseCommitMode,
}

/// Two-arm return type for [`OnboardingSecretFormDescriptor::try_new`].
pub type OnboardingSecretFormDescriptorReturn =
    Result<OnboardingSecretFormDescriptor, InstallStageDeclarationError>;

/// Invariant-free output-slot inheritance mapping linking an emitted output slot to its source input slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InstallStageOutputInheritance {
    /// Emitted output slot whose form inherits from `inherited_from_input_slot`.
    pub output_slot: InstallStageOutputSlot,
    /// Declared input slot supplying the inherited form property.
    pub inherited_from_input_slot: InstallStageInputSlot,
}

/// Constructor parameters for [`InstallStagePlanParams::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct InstallStagePlanParamsConstructorParams {
    /// Onboarding entry surface (`SI-01`, `SI-02`, `IC-01`).
    pub entry_surface: OnboardingEntrySurface,
    /// Control surface driving the operation (`SI-16`, `IC-04`, `IC-08`).
    pub control_surface: InstallControlSurface,
    /// Installation operation kind (`SI-08`, `SI-14` to `SI-18`, `IC-07`).
    pub operation: InstallOperationKind,
    /// Operating mode (`SI-19`, `SI-20`).
    pub operating_mode: InstallOperatingMode,
    /// Swarm client provisioning mode (`SI-09`).
    pub swarm_provisioning: SwarmClientProvisioningMode,
    /// Identity onboarding mode aligned with `operating_mode` (`SI-11`, `SI-20`).
    pub identity_onboarding: IdentityOnboardingMode,
    /// Stage finality mode satisfying `operation.requires_compensable_finality()` (`SI-08`, `IC-07`).
    pub finality_mode: InstallStageFinalityMode,
    /// Additive settlement outcome record version (`XA-03`).
    pub outcome_record_version: SettlementOutcomeRecordVersion,
    /// Non-`SagaRun` execution idempotency scope (`XA-03`).
    pub idempotency_scope: ExecutionIdempotencyScopeKind,
    /// Bounded active readiness probe timeout in milliseconds (`[MIN_ACTIVE_PROBE_TIMEOUT_MILLIS, MAX_ACTIVE_PROBE_TIMEOUT_MILLIS]`, `SI-13`).
    pub active_probe_timeout_millis: u64,
    /// Bounded durable checkpoint lease TTL in milliseconds (`[MIN_CHECKPOINT_LEASE_TTL_MILLIS, MAX_CHECKPOINT_LEASE_TTL_MILLIS]`, `SI-15`, `IC-07`).
    pub checkpoint_lease_ttl_millis: u64,
}

/// Validated install-stage plan parameters (`SI-01` to `SI-20`, `IC-01` to `IC-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InstallStagePlanParams {
    pub(super) entry_surface: OnboardingEntrySurface,
    pub(super) control_surface: InstallControlSurface,
    pub(super) operation: InstallOperationKind,
    pub(super) operating_mode: InstallOperatingMode,
    pub(super) swarm_provisioning: SwarmClientProvisioningMode,
    pub(super) identity_onboarding: IdentityOnboardingMode,
    pub(super) finality_mode: InstallStageFinalityMode,
    pub(super) outcome_record_version: SettlementOutcomeRecordVersion,
    pub(super) idempotency_scope: ExecutionIdempotencyScopeKind,
    pub(super) active_probe_timeout_millis: u64,
    pub(super) checkpoint_lease_ttl_millis: u64,
}

/// Two-arm return type for [`InstallStagePlanParams::try_new`].
pub type InstallStagePlanParamsReturn =
    Result<InstallStagePlanParams, InstallStageDeclarationError>;

/// Constructor parameters for [`InstallStageMemberDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct InstallStageMemberDeclarationConstructorParams {
    /// Selectable family member identifier (`InstallStageIdentifier::Coordinator`).
    pub member_id: InstallStageIdentifier,
    /// Additive declaration record encoding version (`V1`).
    pub encoding_version: InstallStageDeclarationEncodingVersion,
    /// Non-empty set of declared accepted input slots.
    pub accepted_input_slots: BTreeSet<InstallStageInputSlot>,
    /// Non-empty set of declared emitted output slots.
    pub emitted_output_slots: BTreeSet<InstallStageOutputSlot>,
    /// Output-slot inheritance mappings closed over declared input and output slots.
    pub output_inheritance: BTreeSet<InstallStageOutputInheritance>,
    /// Non-empty set of declared cross-slot invariants.
    pub cross_slot_relations: BTreeSet<InstallStageSlotRelation>,
    /// Non-empty set of declared inner family dependencies (including mandatory custody families).
    pub inner_families: BTreeSet<InstallStageInnerFamilyKind>,
    /// Non-empty set of admitted lifecycle operations.
    pub admitted_operations: BTreeSet<InstallOperationKind>,
    /// Non-empty set of admitted durable recovery checkpoints.
    pub admitted_checkpoints: BTreeSet<InstallCheckpointKind>,
    /// Must be `true` on write-path `install-stage-port`.
    pub performs_irreversible_effect: bool,
    /// Declared finality mode (`Compensable` or `Resumable`).
    pub finality_mode: InstallStageFinalityMode,
    /// Whether an idempotent compensation handler is declared.
    pub declares_idempotent_compensation: bool,
    /// Whether an idempotent finalizer handler is declared.
    pub declares_idempotent_finalizer: bool,
    /// Declared crash-repetition recovery classification.
    pub crash_repetition: InstallStageCrashRepetitionBehavior,
    /// Whether the member can refuse after plan admission.
    pub can_refuse_after_admission: bool,
    /// Whether a post-admission refusal can follow the member's own effect.
    pub refusal_can_follow_own_effect: bool,
}

/// Validated static member declaration for `install-stage-port` (`SI-01` to `SI-20`, `IC-01` to `IC-08`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InstallStageMemberDeclaration {
    pub(super) member_id: InstallStageIdentifier,
    pub(super) encoding_version: InstallStageDeclarationEncodingVersion,
    pub(super) accepted_input_slots: BTreeSet<InstallStageInputSlot>,
    pub(super) emitted_output_slots: BTreeSet<InstallStageOutputSlot>,
    pub(super) output_inheritance: BTreeSet<InstallStageOutputInheritance>,
    pub(super) cross_slot_relations: BTreeSet<InstallStageSlotRelation>,
    pub(super) inner_families: BTreeSet<InstallStageInnerFamilyKind>,
    pub(super) admitted_operations: BTreeSet<InstallOperationKind>,
    pub(super) admitted_checkpoints: BTreeSet<InstallCheckpointKind>,
    pub(super) performs_irreversible_effect: bool,
    pub(super) finality_mode: InstallStageFinalityMode,
    pub(super) declares_idempotent_compensation: bool,
    pub(super) declares_idempotent_finalizer: bool,
    pub(super) crash_repetition: InstallStageCrashRepetitionBehavior,
    pub(super) can_refuse_after_admission: bool,
    pub(super) refusal_can_follow_own_effect: bool,
}

/// Two-arm return type for [`InstallStageMemberDeclaration::try_new`].
pub type InstallStageMemberDeclarationReturn =
    Result<InstallStageMemberDeclaration, InstallStageDeclarationError>;
