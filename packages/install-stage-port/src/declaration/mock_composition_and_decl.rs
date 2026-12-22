//! Reusable `test-support` builders for [`InstallCompositionFormDescriptor`], [`InstallStagePlanParams`], and [`InstallStageMemberDeclaration`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, SettlementOutcomeRecordVersion,
};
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
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};
use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};
use protocol_products::swarm_locators::{CandidatePeerForm, SwarmCodecKind, SwarmLocatorForm};

use super::interface::{
    ConfigurableEndpointRole, IdentityOnboardingMode, InstallCheckpointKind,
    InstallComposedFamilyRole, InstallCompositionFormDescriptor,
    InstallCompositionFormDescriptorConstructorParams, InstallControlSurface, InstallOperatingMode,
    InstallOperationKind, InstallStageCrashRepetitionBehavior,
    InstallStageDeclarationEncodingVersion, InstallStageFinalityMode, InstallStageIdentifier,
    InstallStageInnerFamilyKind, InstallStageInputSlot, InstallStageMemberDeclaration,
    InstallStageMemberDeclarationConstructorParams, InstallStageOutputInheritance,
    InstallStageOutputSlot, InstallStagePlanParams, InstallStagePlanParamsConstructorParams,
    InstallStageSlotRelation, OnboardingEntrySurface, SubsetCollaboratorFamilyRole,
    SwarmClientProvisioningMode,
};
use super::mock::{InstallStageOutputInheritanceOverrides, build_install_stage_output_inheritance};

/// Optional field overrides for [`build_install_composition_form_descriptor_constructor_params`] and [`build_install_composition_form_descriptor`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct InstallCompositionFormDescriptorConstructorParamsOverrides {
    /// Optional replacement compatibility statement form descriptor.
    pub compatibility_statement_form: Option<CompatibilityStatementFormDescriptor>,
    /// Optional replacement release compatibility set form descriptor.
    pub release_set_form: Option<ReleaseCompatibilitySetFormDescriptor>,
    /// Optional replacement deployment hash-card form descriptor.
    pub deployment_hash_card_form: Option<DeploymentHashCardFormDescriptor>,
    /// Optional replacement deployment ID form descriptor.
    pub deployment_id_form: Option<DeploymentIdFormDescriptor>,
    /// Optional replacement compatibility suite ID form descriptor.
    pub compatibility_suite_id_form: Option<CompatibilitySuiteIdFormDescriptor>,
    /// Optional replacement parameter-set digest form descriptor.
    pub parameter_set_digest_form: Option<ParameterSetDigestFormDescriptor>,
    /// Optional replacement chain principal form descriptor.
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement chain entitlement ID form descriptor.
    pub entitlement_id_form: Option<EntitlementIdFormDescriptor>,
    /// Optional replacement interval index form descriptor.
    pub interval_index_form: Option<IntervalIndexFormDescriptor>,
    /// Optional replacement payment-asset ID form descriptor.
    pub payment_asset_id_form: Option<PaymentAssetIdFormDescriptor>,
    /// Optional replacement content-terms form descriptor.
    pub content_terms_form: Option<ContentTermsFormDescriptor>,
    /// Optional replacement settlement finality tier identifier.
    pub settlement_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement piece-geometry form descriptor.
    pub piece_geometry_form: Option<PieceGeometryForm>,
    /// Optional replacement Merkle commitment scheme identifier.
    pub commitment_scheme_id: Option<CommitmentSchemeId>,
    /// Optional replacement Merkle root form descriptor.
    pub merkle_root_form: Option<MerkleRootForm>,
    /// Optional replacement handshake key-commitment form descriptor.
    pub handshake_key_commitment_form: Option<HandshakeKeyCommitmentFormDescriptor>,
    /// Optional replacement post-quantum key-commitment form descriptor.
    pub pq_key_commitment_form: Option<PqKeyCommitmentFormDescriptor>,
    /// Optional replacement DID document anchor form descriptor.
    pub did_document_anchor_form: Option<DidDocumentAnchorFormDescriptor>,
    /// Optional replacement TLS profile descriptor form.
    pub tls_profile_descriptor_form: Option<TlsProfileDescriptorFormDescriptor>,
    /// Optional replacement swarm locator form descriptor.
    pub swarm_locator_form: Option<SwarmLocatorForm>,
    /// Optional replacement candidate peer form descriptor.
    pub candidate_peer_form: Option<CandidatePeerForm>,
    /// Optional replacement credential-KEM form.
    pub credential_form: Option<CredentialForm>,
    /// Optional replacement parameter-set form descriptor.
    pub parameter_set_form: Option<ParameterSetFormDescriptor>,
    /// Optional replacement issuance-secret form descriptor.
    pub issuance_secret_form: Option<IssuanceSecretFormDescriptor>,
    /// Optional replacement piece-group key form descriptor.
    pub piece_group_key_form: Option<PieceGroupKeyFormDescriptor>,
    /// Optional replacement sidecar entry form descriptor.
    pub sidecar_entry_form: Option<SidecarEntryFormDescriptor>,
    /// Optional replacement envelope algebra identifier.
    pub envelope_algebra: Option<EnvelopeAlgebraIdentifier>,
    /// Optional replacement envelope public-key form descriptor.
    pub envelope_public_key_form: Option<EnvelopePublicKeyFormDescriptor>,
    /// Optional replacement envelope secret-key form descriptor.
    pub envelope_secret_key_form: Option<EnvelopeSecretKeyFormDescriptor>,
    /// Optional replacement proof-of-possession statement form descriptor.
    pub pop_statement_form: Option<PopStatementFormDescriptor>,
    /// Optional replacement envelope product form descriptor.
    pub envelope_product_form: Option<EnvelopeProductFormDescriptor>,
    /// Optional replacement verifier form identifier.
    pub verifier_form: Option<VerifierForm>,
    /// Optional replacement delivery-statement form descriptor.
    pub delivery_statement_form: Option<DeliveryStatementFormDescriptor>,
    /// Optional replacement delivery-proof form descriptor.
    pub delivery_proof_form: Option<DeliveryProofFormDescriptor>,
    /// Optional replacement signed-intent form descriptor.
    pub signed_intent_form: Option<SignedIntentFormDescriptor>,
    /// Optional replacement claim-voucher form descriptor.
    pub claim_voucher_form: Option<ClaimVoucherFormDescriptor>,
    /// Optional replacement composed family role set.
    pub required_families: Option<BTreeSet<InstallComposedFamilyRole>>,
    /// Optional replacement subset-collaborator role set.
    pub required_subset_collaborators: Option<BTreeSet<SubsetCollaboratorFamilyRole>>,
    /// Optional replacement configurable endpoint role set.
    pub required_endpoints: Option<BTreeSet<ConfigurableEndpointRole>>,
}

/// Alias for [`InstallCompositionFormDescriptorConstructorParamsOverrides`].
pub type InstallCompositionFormDescriptorOverrides =
    InstallCompositionFormDescriptorConstructorParamsOverrides;

/// Builds a valid pure post-quantum Category 5 [`InstallCompositionFormDescriptorConstructorParams`] covering all 19 composed families and 4 endpoints.
#[must_use]
pub fn build_install_composition_form_descriptor_constructor_params(
    overrides: InstallCompositionFormDescriptorConstructorParamsOverrides,
) -> InstallCompositionFormDescriptorConstructorParams {
    InstallCompositionFormDescriptorConstructorParams {
        compatibility_statement_form: overrides
            .compatibility_statement_form
            .unwrap_or(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
        release_set_form: overrides
            .release_set_form
            .unwrap_or(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
        deployment_hash_card_form: overrides
            .deployment_hash_card_form
            .unwrap_or(DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder),
        deployment_id_form: overrides
            .deployment_id_form
            .unwrap_or(DeploymentIdFormDescriptor::CanonicalBytes64),
        compatibility_suite_id_form: overrides
            .compatibility_suite_id_form
            .unwrap_or(CompatibilitySuiteIdFormDescriptor::CanonicalBytes64),
        parameter_set_digest_form: overrides
            .parameter_set_digest_form
            .unwrap_or(ParameterSetDigestFormDescriptor::CanonicalBytes64),
        principal_form: overrides
            .principal_form
            .unwrap_or(PrincipalIdFormDescriptor::ProtocolBytes64),
        entitlement_id_form: overrides
            .entitlement_id_form
            .unwrap_or(EntitlementIdFormDescriptor::ProtocolBytes64),
        interval_index_form: overrides
            .interval_index_form
            .unwrap_or(IntervalIndexFormDescriptor::GenesisZero),
        payment_asset_id_form: overrides
            .payment_asset_id_form
            .unwrap_or(PaymentAssetIdFormDescriptor::Caip19Native),
        content_terms_form: overrides
            .content_terms_form
            .unwrap_or(ContentTermsFormDescriptor::RightsHolder),
        settlement_tier: overrides
            .settlement_tier
            .unwrap_or(SettlementTierIdentifier::Hard),
        piece_geometry_form: overrides
            .piece_geometry_form
            .unwrap_or(PieceGeometryForm::EvmAbi {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                extent_width: ExtentWireWidth::SixtyFour,
            }),
        commitment_scheme_id: overrides
            .commitment_scheme_id
            .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1),
        merkle_root_form: overrides
            .merkle_root_form
            .unwrap_or(MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::EvmAbi,
            }),
        handshake_key_commitment_form: overrides
            .handshake_key_commitment_form
            .unwrap_or(HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake),
        pq_key_commitment_form: overrides
            .pq_key_commitment_form
            .unwrap_or(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        did_document_anchor_form: overrides
            .did_document_anchor_form
            .unwrap_or(DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile),
        tls_profile_descriptor_form: overrides
            .tls_profile_descriptor_form
            .unwrap_or(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
        swarm_locator_form: overrides.swarm_locator_form.unwrap_or(
            SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::EvmAbi,
            },
        ),
        candidate_peer_form: overrides.candidate_peer_form.unwrap_or(
            CandidatePeerForm::GlobalUnicastAdmitted {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::EvmAbi,
            },
        ),
        credential_form: overrides
            .credential_form
            .unwrap_or(CredentialForm::C12MpCat5Asset),
        parameter_set_form: overrides
            .parameter_set_form
            .unwrap_or(ParameterSetFormDescriptor::C12MpCat5Asset),
        issuance_secret_form: overrides
            .issuance_secret_form
            .unwrap_or(IssuanceSecretFormDescriptor::C12MpCat5Asset),
        piece_group_key_form: overrides
            .piece_group_key_form
            .unwrap_or(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
        sidecar_entry_form: overrides
            .sidecar_entry_form
            .unwrap_or(SidecarEntryFormDescriptor::C12MpCat5AssetKmac256),
        envelope_algebra: overrides
            .envelope_algebra
            .unwrap_or(EnvelopeAlgebraIdentifier::ModuleLweCat5),
        envelope_public_key_form: overrides
            .envelope_public_key_form
            .unwrap_or(EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient),
        envelope_secret_key_form: overrides
            .envelope_secret_key_form
            .unwrap_or(EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient),
        pop_statement_form: overrides
            .pop_statement_form
            .unwrap_or(PopStatementFormDescriptor::MlweCat5T1ShortKeyPop),
        envelope_product_form: overrides
            .envelope_product_form
            .unwrap_or(EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe),
        verifier_form: overrides
            .verifier_form
            .unwrap_or(VerifierForm::Lnp22VeCat5RegimeB),
        delivery_statement_form: overrides
            .delivery_statement_form
            .unwrap_or(DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset),
        delivery_proof_form: overrides
            .delivery_proof_form
            .unwrap_or(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB),
        signed_intent_form: overrides
            .signed_intent_form
            .unwrap_or(SignedIntentFormDescriptor::PqNativeMlDsa87),
        claim_voucher_form: overrides
            .claim_voucher_form
            .unwrap_or(ClaimVoucherFormDescriptor::PqPureMlDsa87),
        required_families: overrides
            .required_families
            .unwrap_or_else(|| InstallComposedFamilyRole::ALL.into_iter().collect()),
        required_subset_collaborators: overrides.required_subset_collaborators.unwrap_or_default(),
        required_endpoints: overrides
            .required_endpoints
            .unwrap_or_else(|| ConfigurableEndpointRole::ALL.into_iter().collect()),
    }
}

/// Builds a valid [`InstallCompositionFormDescriptor`] via [`InstallCompositionFormDescriptor::try_new`].
#[must_use]
pub fn build_install_composition_form_descriptor(
    overrides: InstallCompositionFormDescriptorOverrides,
) -> InstallCompositionFormDescriptor {
    InstallCompositionFormDescriptor::try_new(
        build_install_composition_form_descriptor_constructor_params(overrides),
    )
    .expect("default or caller-overridden InstallCompositionFormDescriptorConstructorParams must be valid")
}

/// Optional field overrides for [`build_install_stage_plan_params_constructor_params`] and [`build_install_stage_plan_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct InstallStagePlanParamsConstructorParamsOverrides {
    /// Optional replacement onboarding entry surface.
    pub entry_surface: Option<OnboardingEntrySurface>,
    /// Optional replacement control surface.
    pub control_surface: Option<InstallControlSurface>,
    /// Optional replacement install operation kind.
    pub operation: Option<InstallOperationKind>,
    /// Optional replacement operating mode.
    pub operating_mode: Option<InstallOperatingMode>,
    /// Optional replacement swarm provisioning mode.
    pub swarm_provisioning: Option<SwarmClientProvisioningMode>,
    /// Optional replacement identity onboarding mode.
    pub identity_onboarding: Option<IdentityOnboardingMode>,
    /// Optional replacement stage finality mode.
    pub finality_mode: Option<InstallStageFinalityMode>,
    /// Optional replacement settlement outcome record version.
    pub outcome_record_version: Option<SettlementOutcomeRecordVersion>,
    /// Optional replacement execution idempotency scope.
    pub idempotency_scope: Option<ExecutionIdempotencyScopeKind>,
    /// Optional replacement active probe timeout in milliseconds.
    pub active_probe_timeout_millis: Option<u64>,
    /// Optional replacement checkpoint lease TTL in milliseconds.
    pub checkpoint_lease_ttl_millis: Option<u64>,
}

/// Alias for [`InstallStagePlanParamsConstructorParamsOverrides`].
pub type InstallStagePlanParamsOverrides = InstallStagePlanParamsConstructorParamsOverrides;

/// Builds a valid [`InstallStagePlanParamsConstructorParams`] (`NpmBootstrap`, `Cli`, `CleanInstall`, `FullNetworked`, `Compensable`, `30_000` ms probe, `60_000` ms lease).
#[must_use]
pub fn build_install_stage_plan_params_constructor_params(
    overrides: InstallStagePlanParamsConstructorParamsOverrides,
) -> InstallStagePlanParamsConstructorParams {
    InstallStagePlanParamsConstructorParams {
        entry_surface: overrides
            .entry_surface
            .unwrap_or(OnboardingEntrySurface::NpmBootstrap),
        control_surface: overrides
            .control_surface
            .unwrap_or(InstallControlSurface::Cli),
        operation: overrides
            .operation
            .unwrap_or(InstallOperationKind::CleanInstall),
        operating_mode: overrides
            .operating_mode
            .unwrap_or(InstallOperatingMode::FullNetworked),
        swarm_provisioning: overrides
            .swarm_provisioning
            .unwrap_or(SwarmClientProvisioningMode::OwnedDefault),
        identity_onboarding: overrides
            .identity_onboarding
            .unwrap_or(IdentityOnboardingMode::CreateNewIdentity),
        finality_mode: overrides
            .finality_mode
            .unwrap_or(InstallStageFinalityMode::Compensable),
        outcome_record_version: overrides
            .outcome_record_version
            .unwrap_or(SettlementOutcomeRecordVersion::V1),
        idempotency_scope: overrides
            .idempotency_scope
            .unwrap_or(ExecutionIdempotencyScopeKind::StageExecution),
        active_probe_timeout_millis: overrides.active_probe_timeout_millis.unwrap_or(30_000_u64),
        checkpoint_lease_ttl_millis: overrides.checkpoint_lease_ttl_millis.unwrap_or(60_000_u64),
    }
}

/// Builds a valid [`InstallStagePlanParams`] via [`InstallStagePlanParams::try_new`].
#[must_use]
pub fn build_install_stage_plan_params(
    overrides: InstallStagePlanParamsOverrides,
) -> InstallStagePlanParams {
    InstallStagePlanParams::try_new(build_install_stage_plan_params_constructor_params(
        overrides,
    ))
    .expect("default or caller-overridden InstallStagePlanParamsConstructorParams must be valid")
}

/// Optional field overrides for [`build_install_stage_member_declaration_constructor_params`] and [`build_install_stage_member_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct InstallStageMemberDeclarationConstructorParamsOverrides {
    /// Optional replacement member identifier.
    pub member_id: Option<InstallStageIdentifier>,
    /// Optional replacement declaration encoding version.
    pub encoding_version: Option<InstallStageDeclarationEncodingVersion>,
    /// Optional replacement accepted input slot set.
    pub accepted_input_slots: Option<BTreeSet<InstallStageInputSlot>>,
    /// Optional replacement emitted output slot set.
    pub emitted_output_slots: Option<BTreeSet<InstallStageOutputSlot>>,
    /// Optional replacement output inheritance set.
    pub output_inheritance: Option<BTreeSet<InstallStageOutputInheritance>>,
    /// Optional replacement cross-slot relation set.
    pub cross_slot_relations: Option<BTreeSet<InstallStageSlotRelation>>,
    /// Optional replacement inner family set.
    pub inner_families: Option<BTreeSet<InstallStageInnerFamilyKind>>,
    /// Optional replacement admitted operation set.
    pub admitted_operations: Option<BTreeSet<InstallOperationKind>>,
    /// Optional replacement admitted checkpoint set.
    pub admitted_checkpoints: Option<BTreeSet<InstallCheckpointKind>>,
    /// Optional replacement irreversibility flag.
    pub performs_irreversible_effect: Option<bool>,
    /// Optional replacement finality mode.
    pub finality_mode: Option<InstallStageFinalityMode>,
    /// Optional replacement idempotent compensation flag.
    pub declares_idempotent_compensation: Option<bool>,
    /// Optional replacement idempotent finalizer flag.
    pub declares_idempotent_finalizer: Option<bool>,
    /// Optional replacement crash-repetition behavior.
    pub crash_repetition: Option<InstallStageCrashRepetitionBehavior>,
    /// Optional replacement post-admission refusal flag.
    pub can_refuse_after_admission: Option<bool>,
    /// Optional replacement post-effect refusal flag.
    pub refusal_can_follow_own_effect: Option<bool>,
}

/// Alias for [`InstallStageMemberDeclarationConstructorParamsOverrides`].
pub type InstallStageMemberDeclarationOverrides =
    InstallStageMemberDeclarationConstructorParamsOverrides;

/// Builds a valid compensable [`InstallStageMemberDeclarationConstructorParams`] for [`InstallStageIdentifier::Coordinator`].
#[must_use]
pub fn build_install_stage_member_declaration_constructor_params(
    overrides: InstallStageMemberDeclarationConstructorParamsOverrides,
) -> InstallStageMemberDeclarationConstructorParams {
    InstallStageMemberDeclarationConstructorParams {
        member_id: overrides
            .member_id
            .unwrap_or(InstallStageIdentifier::Coordinator),
        encoding_version: overrides
            .encoding_version
            .unwrap_or(InstallStageDeclarationEncodingVersion::V1),
        accepted_input_slots: overrides
            .accepted_input_slots
            .unwrap_or_else(|| InstallStageInputSlot::ALL.into_iter().collect()),
        emitted_output_slots: overrides
            .emitted_output_slots
            .unwrap_or_else(|| InstallStageOutputSlot::ALL.into_iter().collect()),
        output_inheritance: overrides.output_inheritance.unwrap_or_else(|| {
            let mut entries = BTreeSet::new();
            entries.insert(build_install_stage_output_inheritance(
                InstallStageOutputInheritanceOverrides::default(),
            ));
            entries.insert(build_install_stage_output_inheritance(
                InstallStageOutputInheritanceOverrides {
                    output_slot: Some(InstallStageOutputSlot::RedirectBackupReceipt),
                    inherited_from_input_slot: Some(InstallStageInputSlot::RedirectConfig),
                },
            ));
            entries
        }),
        cross_slot_relations: overrides
            .cross_slot_relations
            .unwrap_or_else(|| InstallStageSlotRelation::ALL.into_iter().collect()),
        inner_families: overrides
            .inner_families
            .unwrap_or_else(|| InstallStageInnerFamilyKind::ALL.into_iter().collect()),
        admitted_operations: overrides
            .admitted_operations
            .unwrap_or_else(|| InstallOperationKind::ALL.into_iter().collect()),
        admitted_checkpoints: overrides
            .admitted_checkpoints
            .unwrap_or_else(|| InstallCheckpointKind::ALL.into_iter().collect()),
        performs_irreversible_effect: overrides.performs_irreversible_effect.unwrap_or(true),
        finality_mode: overrides
            .finality_mode
            .unwrap_or(InstallStageFinalityMode::Compensable),
        declares_idempotent_compensation: overrides
            .declares_idempotent_compensation
            .unwrap_or(true),
        declares_idempotent_finalizer: overrides.declares_idempotent_finalizer.unwrap_or(true),
        crash_repetition: overrides
            .crash_repetition
            .unwrap_or(InstallStageCrashRepetitionBehavior::IdempotentLeaseFencedReplay),
        can_refuse_after_admission: overrides.can_refuse_after_admission.unwrap_or(true),
        refusal_can_follow_own_effect: overrides.refusal_can_follow_own_effect.unwrap_or(true),
    }
}

/// Builds a valid [`InstallStageMemberDeclaration`] via [`InstallStageMemberDeclaration::try_new`].
#[must_use]
pub fn build_install_stage_member_declaration(
    overrides: InstallStageMemberDeclarationOverrides,
) -> InstallStageMemberDeclaration {
    InstallStageMemberDeclaration::try_new(
        build_install_stage_member_declaration_constructor_params(overrides),
    )
    .expect(
        "default or caller-overridden InstallStageMemberDeclarationConstructorParams must be valid",
    )
}
