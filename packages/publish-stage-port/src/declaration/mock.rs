//! Reusable `test-support` `<Type>Overrides` and `build_<type>` owned-object builders for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor,
    SidecarEntryFormDescriptor, SidecarWrapSuiteIdentifier, WrappedPieceGroupKeyFormDescriptor,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor, SuiteKdfIdentifier, UpstreamAttestationPresence,
};
use protocol_products::credential_forms::{
    CredentialForm, IssuanceSecretFormDescriptor, ParameterSetFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor,
};
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, DeploymentIdFormDescriptor, PaymentAssetIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimProofClassIdentifier, ClaimVoucherFormDescriptor,
    SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, GroupIndexForm, PieceGeometryForm,
};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm};

use super::interface::{
    CatalogPricingTier, DependencyClosureMode, KeyDerivationLineage, PublishKeyHierarchyForm,
    PublishKeyHierarchyFormConstructorParams, PublishStageFinalityMode, PublishStageInputForms,
    PublishStageInputFormsConstructorParams, PublishStageInputSlotRole, PublishStageOperationKind,
    PublishStageOutputForms, PublishStageOutputFormsConstructorParams,
    PublishStageOutputInheritance, PublishStageOutputInheritanceParams, PublishStagePlanParams,
    PublishStagePlanParamsConstructorParams, SupplyIssuancePolicy,
};
pub use super::mock_declarations::{
    PublishStageFinalityDeclarationConstructorParamsOverrides,
    PublishStageFinalityDeclarationOverrides,
    PublishStageMemberDeclarationConstructorParamsOverrides,
    PublishStageMemberDeclarationOverrides, build_publish_stage_finality_declaration,
    build_publish_stage_finality_declaration_constructor_params,
    build_publish_stage_member_declaration,
    build_publish_stage_member_declaration_constructor_params,
};

/// Optional field overrides for [`build_publish_key_hierarchy_form_constructor_params`] and [`build_publish_key_hierarchy_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PublishKeyHierarchyFormConstructorParamsOverrides {
    /// Optional replacement key-derivation lineage.
    pub lineage: Option<KeyDerivationLineage>,
    /// Optional replacement derivation KDF suite.
    pub kdf_suite: Option<SuiteKdfIdentifier>,
    /// Optional replacement sidecar wrapping suite.
    pub sidecar_wrap_suite: Option<SidecarWrapSuiteIdentifier>,
    /// Optional replacement deployment-identifier form descriptor.
    pub deployment_id_form: Option<DeploymentIdFormDescriptor>,
    /// Optional replacement piece-group index form descriptor.
    pub group_index_form: Option<GroupIndexForm>,
    /// Optional replacement piece-group key form descriptor.
    pub piece_group_key_form: Option<PieceGroupKeyFormDescriptor>,
    /// Optional replacement optional publisher derivation seed form descriptor.
    pub publisher_seed_form: Option<Option<SecretFormDescriptor>>,
}

/// Alias for [`PublishKeyHierarchyFormConstructorParamsOverrides`].
pub type PublishKeyHierarchyFormOverrides = PublishKeyHierarchyFormConstructorParamsOverrides;

/// Builds a valid [`PublishKeyHierarchyFormConstructorParams`] (`ExplicitPublisherHierarchy`, `Kmac256`, `Kmac256OptionH1`, `64`-byte `PublisherDerivationSeed`).
#[must_use]
pub fn build_publish_key_hierarchy_form_constructor_params(
    overrides: PublishKeyHierarchyFormConstructorParamsOverrides,
) -> PublishKeyHierarchyFormConstructorParams {
    PublishKeyHierarchyFormConstructorParams {
        lineage: overrides
            .lineage
            .unwrap_or(KeyDerivationLineage::ExplicitPublisherHierarchy),
        kdf_suite: overrides.kdf_suite.unwrap_or(SuiteKdfIdentifier::Kmac256),
        sidecar_wrap_suite: overrides
            .sidecar_wrap_suite
            .unwrap_or(SidecarWrapSuiteIdentifier::Kmac256OptionH1),
        deployment_id_form: overrides
            .deployment_id_form
            .unwrap_or(DeploymentIdFormDescriptor::CanonicalBytes64),
        group_index_form: overrides.group_index_form.unwrap_or(GroupIndexForm::EvmAbi),
        piece_group_key_form: overrides
            .piece_group_key_form
            .unwrap_or(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
        publisher_seed_form: overrides.publisher_seed_form.unwrap_or(Some(
            SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length: 64,
            },
        )),
    }
}

/// Builds a valid [`PublishKeyHierarchyForm`] via [`PublishKeyHierarchyForm::try_new`].
#[must_use]
pub fn build_publish_key_hierarchy_form(
    overrides: PublishKeyHierarchyFormOverrides,
) -> PublishKeyHierarchyForm {
    PublishKeyHierarchyForm::try_new(build_publish_key_hierarchy_form_constructor_params(
        overrides,
    ))
    .expect("default or caller-overridden PublishKeyHierarchyFormConstructorParams must be valid")
}

/// Optional field overrides for [`build_publish_stage_plan_params_constructor_params`] and [`build_publish_stage_plan_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PublishStagePlanParamsConstructorParamsOverrides {
    /// Optional replacement operation kind.
    pub operation: Option<PublishStageOperationKind>,
    /// Optional replacement `CAIP-2` chain namespace.
    pub chain_namespace: Option<Caip2ChainNamespace>,
    /// Optional replacement catalog pricing tier.
    pub catalog_pricing_tier: Option<CatalogPricingTier>,
    /// Optional replacement supply-issuance policy.
    pub supply_policy: Option<SupplyIssuancePolicy>,
    /// Optional replacement key-derivation hierarchy form.
    pub key_hierarchy_form: Option<PublishKeyHierarchyForm>,
    /// Optional replacement content-terms form descriptor.
    pub content_terms_form: Option<ContentTermsFormDescriptor>,
    /// Optional replacement plaintext-root disclosure mode.
    pub plaintext_disclosure_mode: Option<PlaintextRootDisclosureMode>,
    /// Optional replacement compatibility-statement form descriptor.
    pub compatibility_statement_form: Option<CompatibilityStatementFormDescriptor>,
    /// Optional replacement credential-KEM form descriptor.
    pub credential_form: Option<CredentialForm>,
    /// Optional replacement dependency-closure mode.
    pub dependency_closure_mode: Option<DependencyClosureMode>,
    /// Optional replacement declared closure dependency count.
    pub declared_closure_dependency_count: Option<u16>,
    /// Optional replacement static finality mode.
    pub finality_mode: Option<PublishStageFinalityMode>,
    /// Optional replacement crash-repetition admission flag.
    pub admit_crash_repetition: Option<bool>,
    /// Optional replacement Day-1 `Base` `pq_key_commitment` flag.
    pub require_day_one_pq_key_commitment: Option<bool>,
}

/// Alias for [`PublishStagePlanParamsConstructorParamsOverrides`].
pub type PublishStagePlanParamsOverrides = PublishStagePlanParamsConstructorParamsOverrides;

/// Builds a valid [`PublishStagePlanParamsConstructorParams`] (`PublishDeployment` on `ChainPq`, `ExplicitPricedGeneralCatalog`, `C12MpCat5Asset`, `LeafPackageZeroDependencies`).
#[must_use]
pub fn build_publish_stage_plan_params_constructor_params(
    overrides: PublishStagePlanParamsConstructorParamsOverrides,
) -> PublishStagePlanParamsConstructorParams {
    PublishStagePlanParamsConstructorParams {
        operation: overrides
            .operation
            .unwrap_or(PublishStageOperationKind::PublishDeployment),
        chain_namespace: overrides
            .chain_namespace
            .unwrap_or(Caip2ChainNamespace::ChainPq),
        catalog_pricing_tier: overrides
            .catalog_pricing_tier
            .unwrap_or(CatalogPricingTier::ExplicitPricedGeneralCatalog),
        supply_policy: overrides
            .supply_policy
            .unwrap_or(SupplyIssuancePolicy::UnboundedDiscretionary),
        key_hierarchy_form: overrides
            .key_hierarchy_form
            .unwrap_or_else(|| build_publish_key_hierarchy_form(Default::default())),
        content_terms_form: overrides
            .content_terms_form
            .unwrap_or(ContentTermsFormDescriptor::RightsHolder),
        plaintext_disclosure_mode: overrides
            .plaintext_disclosure_mode
            .unwrap_or(PlaintextRootDisclosureMode::Public),
        compatibility_statement_form: overrides
            .compatibility_statement_form
            .unwrap_or(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
        credential_form: overrides
            .credential_form
            .unwrap_or(CredentialForm::C12MpCat5Asset),
        dependency_closure_mode: overrides
            .dependency_closure_mode
            .unwrap_or(DependencyClosureMode::LeafPackageZeroDependencies),
        declared_closure_dependency_count: overrides.declared_closure_dependency_count.unwrap_or(0),
        finality_mode: overrides
            .finality_mode
            .unwrap_or(PublishStageFinalityMode::Compensable),
        admit_crash_repetition: overrides.admit_crash_repetition.unwrap_or(false),
        require_day_one_pq_key_commitment: overrides
            .require_day_one_pq_key_commitment
            .unwrap_or(true),
    }
}

/// Builds a valid [`PublishStagePlanParams`] via [`PublishStagePlanParams::try_new`].
#[must_use]
pub fn build_publish_stage_plan_params(
    overrides: PublishStagePlanParamsOverrides,
) -> PublishStagePlanParams {
    PublishStagePlanParams::try_new(build_publish_stage_plan_params_constructor_params(
        overrides,
    ))
    .expect("default or caller-overridden PublishStagePlanParamsConstructorParams must be valid")
}

/// Optional field overrides for [`build_publish_stage_input_forms_constructor_params`] and [`build_publish_stage_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PublishStageInputFormsConstructorParamsOverrides {
    /// Optional replacement deployment-identifier form descriptor.
    pub deployment_id_form: Option<DeploymentIdFormDescriptor>,
    /// Optional replacement compatibility-statement form descriptor.
    pub compatibility_statement_form: Option<CompatibilityStatementFormDescriptor>,
    /// Optional replacement release compatibility-set form descriptor.
    pub release_set_form: Option<ReleaseCompatibilitySetFormDescriptor>,
    /// Optional replacement piece-geometry form descriptor.
    pub piece_geometry_form: Option<PieceGeometryForm>,
    /// Optional replacement group-index form descriptor.
    pub group_index_form: Option<GroupIndexForm>,
    /// Optional replacement plaintext Merkle root form descriptor.
    pub plaintext_root_form: Option<MerkleRootForm>,
    /// Optional replacement ciphertext Merkle root form descriptor.
    pub ciphertext_root_form: Option<MerkleRootForm>,
    /// Optional replacement sidecar Merkle root form descriptor.
    pub sidecar_root_form: Option<MerkleRootForm>,
    /// Optional replacement content-terms form descriptor.
    pub content_terms_form: Option<ContentTermsFormDescriptor>,
    /// Optional replacement swarm-locator form descriptor.
    pub swarm_locator_form: Option<SwarmLocatorForm>,
    /// Optional replacement optional payment-asset form descriptor.
    pub payment_asset_form: Option<Option<PaymentAssetIdFormDescriptor>>,
    /// Optional replacement upstream attestation presence tag.
    pub upstream_attestation_presence: Option<UpstreamAttestationPresence>,
    /// Optional replacement optional publisher seed form descriptor.
    pub publisher_seed_form: Option<Option<SecretFormDescriptor>>,
    /// Optional replacement parameter-set form descriptor.
    pub parameter_set_form: Option<ParameterSetFormDescriptor>,
    /// Optional replacement issuance-secret form descriptor.
    pub issuance_secret_form: Option<IssuanceSecretFormDescriptor>,
    /// Optional replacement capsule form descriptor.
    pub capsule_form: Option<CapsuleFormDescriptor>,
    /// Optional replacement encapsulated-key form descriptor.
    pub encapsulated_key_form: Option<EncapsulatedKeyFormDescriptor>,
    /// Optional replacement piece-group key form descriptor.
    pub piece_group_key_form: Option<PieceGroupKeyFormDescriptor>,
    /// Optional replacement wrapped piece-group key form descriptor.
    pub wrapped_piece_group_key_form: Option<WrappedPieceGroupKeyFormDescriptor>,
    /// Optional replacement header-sidecar entry form descriptor.
    pub sidecar_entry_form: Option<SidecarEntryFormDescriptor>,
    /// Optional replacement recipient envelope public-key form descriptor.
    pub envelope_public_key_form: Option<EnvelopePublicKeyFormDescriptor>,
    /// Optional replacement envelope product form descriptor.
    pub envelope_product_form: Option<EnvelopeProductFormDescriptor>,
    /// Optional replacement PoP statement form descriptor.
    pub pop_statement_form: Option<PopStatementFormDescriptor>,
    /// Optional replacement delivery-statement form descriptor.
    pub delivery_statement_form: Option<DeliveryStatementFormDescriptor>,
    /// Optional replacement delivery-proof form descriptor.
    pub delivery_proof_form: Option<DeliveryProofFormDescriptor>,
    /// Optional replacement signed-intent form descriptor.
    pub signed_intent_form: Option<SignedIntentFormDescriptor>,
    /// Optional replacement optional publisher authority proof class.
    pub authority_proof_class: Option<Option<ClaimProofClassIdentifier>>,
    /// Optional replacement optional claim-voucher form descriptor.
    pub claim_voucher_form: Option<Option<ClaimVoucherFormDescriptor>>,
    /// Optional replacement post-quantum key-commitment form descriptor.
    pub pq_key_commitment_form: Option<PqKeyCommitmentFormDescriptor>,
    /// Optional replacement DID document anchor form descriptor.
    pub did_document_anchor_form: Option<DidDocumentAnchorFormDescriptor>,
    /// Optional replacement handshake key-commitment form descriptor.
    pub handshake_key_commitment_form: Option<HandshakeKeyCommitmentFormDescriptor>,
}

/// Alias for [`PublishStageInputFormsConstructorParamsOverrides`].
pub type PublishStageInputFormsOverrides = PublishStageInputFormsConstructorParamsOverrides;

/// Builds a valid [`PublishStageInputFormsConstructorParams`] coherent on `C12MpCat5Asset`, `Kmac256OptionH1`, `SixtyFourIvSixtyFour`, and `CtMerkle512_4kV1`.
#[must_use]
pub fn build_publish_stage_input_forms_constructor_params(
    overrides: PublishStageInputFormsConstructorParamsOverrides,
) -> PublishStageInputFormsConstructorParams {
    PublishStageInputFormsConstructorParams {
        deployment_id_form: overrides
            .deployment_id_form
            .unwrap_or(DeploymentIdFormDescriptor::CanonicalBytes64),
        compatibility_statement_form: overrides
            .compatibility_statement_form
            .unwrap_or(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
        release_set_form: overrides
            .release_set_form
            .unwrap_or(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
        piece_geometry_form: overrides
            .piece_geometry_form
            .unwrap_or(PieceGeometryForm::EvmAbi {
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                extent_width: ExtentWireWidth::SixtyFour,
            }),
        group_index_form: overrides.group_index_form.unwrap_or(GroupIndexForm::EvmAbi),
        plaintext_root_form: overrides.plaintext_root_form.unwrap_or(
            MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::EvmAbi,
            },
        ),
        ciphertext_root_form: overrides.ciphertext_root_form.unwrap_or(
            MerkleRootForm::Ciphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::EvmAbi,
            },
        ),
        sidecar_root_form: overrides
            .sidecar_root_form
            .unwrap_or(MerkleRootForm::Sidecar {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::EvmAbi,
            }),
        content_terms_form: overrides
            .content_terms_form
            .unwrap_or(ContentTermsFormDescriptor::RightsHolder),
        swarm_locator_form: overrides.swarm_locator_form.unwrap_or(
            SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::EvmAbi,
            },
        ),
        payment_asset_form: overrides
            .payment_asset_form
            .unwrap_or(Some(PaymentAssetIdFormDescriptor::Caip19Native)),
        upstream_attestation_presence: overrides
            .upstream_attestation_presence
            .unwrap_or(UpstreamAttestationPresence::SignedSourceStatement),
        publisher_seed_form: overrides.publisher_seed_form.unwrap_or(Some(
            SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length: 64,
            },
        )),
        parameter_set_form: overrides
            .parameter_set_form
            .unwrap_or(ParameterSetFormDescriptor::C12MpCat5Asset),
        issuance_secret_form: overrides
            .issuance_secret_form
            .unwrap_or(IssuanceSecretFormDescriptor::C12MpCat5Asset),
        capsule_form: overrides
            .capsule_form
            .unwrap_or(CapsuleFormDescriptor::C12MpCat5Asset),
        encapsulated_key_form: overrides
            .encapsulated_key_form
            .unwrap_or(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
        piece_group_key_form: overrides
            .piece_group_key_form
            .unwrap_or(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
        wrapped_piece_group_key_form: overrides
            .wrapped_piece_group_key_form
            .unwrap_or(WrappedPieceGroupKeyFormDescriptor::Kmac256SixtyFourIvSixtyFour),
        sidecar_entry_form: overrides
            .sidecar_entry_form
            .unwrap_or(SidecarEntryFormDescriptor::C12MpCat5AssetKmac256),
        envelope_public_key_form: overrides
            .envelope_public_key_form
            .unwrap_or(EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient),
        envelope_product_form: overrides
            .envelope_product_form
            .unwrap_or(EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe),
        pop_statement_form: overrides
            .pop_statement_form
            .unwrap_or(PopStatementFormDescriptor::MlweCat5T1ShortKeyPop),
        delivery_statement_form: overrides
            .delivery_statement_form
            .unwrap_or(DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset),
        delivery_proof_form: overrides
            .delivery_proof_form
            .unwrap_or(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB),
        signed_intent_form: overrides
            .signed_intent_form
            .unwrap_or(SignedIntentFormDescriptor::PqNativeMlDsa87),
        authority_proof_class: overrides
            .authority_proof_class
            .unwrap_or(Some(ClaimProofClassIdentifier::Provenance)),
        claim_voucher_form: overrides
            .claim_voucher_form
            .unwrap_or(Some(ClaimVoucherFormDescriptor::PqPureMlDsa87)),
        pq_key_commitment_form: overrides
            .pq_key_commitment_form
            .unwrap_or(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        did_document_anchor_form: overrides
            .did_document_anchor_form
            .unwrap_or(DidDocumentAnchorFormDescriptor::OnChainJcsDigest),
        handshake_key_commitment_form: overrides
            .handshake_key_commitment_form
            .unwrap_or(HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake),
    }
}

/// Builds a valid [`PublishStageInputForms`] via [`PublishStageInputForms::try_new`].
#[must_use]
pub fn build_publish_stage_input_forms(
    overrides: PublishStageInputFormsOverrides,
) -> PublishStageInputForms {
    PublishStageInputForms::try_new(build_publish_stage_input_forms_constructor_params(
        overrides,
    ))
    .expect("default or caller-overridden PublishStageInputFormsConstructorParams must be valid")
}

/// Optional field overrides for [`build_publish_stage_output_inheritance_params`] and [`build_publish_stage_output_inheritance`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PublishStageOutputInheritanceParamsOverrides {
    /// Optional replacement hash-card terms source input slot.
    pub hash_card_terms_source: Option<PublishStageInputSlotRole>,
    /// Optional replacement hash-card statement source input slot.
    pub hash_card_statement_source: Option<PublishStageInputSlotRole>,
    /// Optional replacement hash-card geometry source input slot.
    pub hash_card_geometry_source: Option<PublishStageInputSlotRole>,
    /// Optional replacement hash-card commitments source input slot.
    pub hash_card_commitments_source: Option<PublishStageInputSlotRole>,
    /// Optional replacement hash-card authority source input slot.
    pub hash_card_authority_source: Option<PublishStageInputSlotRole>,
    /// Optional replacement sidecar credential source input slot.
    pub sidecar_credential_source: Option<PublishStageInputSlotRole>,
    /// Optional replacement locator commitment source input slot.
    pub locator_commitment_source: Option<PublishStageInputSlotRole>,
    /// Optional replacement delivery envelope source input slot.
    pub delivery_envelope_source: Option<PublishStageInputSlotRole>,
}

/// Alias for [`PublishStageOutputInheritanceParamsOverrides`].
pub type PublishStageOutputInheritanceOverrides = PublishStageOutputInheritanceParamsOverrides;

/// Builds a valid [`PublishStageOutputInheritanceParams`] mapping every output property to its canonical input slot.
#[must_use]
pub fn build_publish_stage_output_inheritance_params(
    overrides: PublishStageOutputInheritanceParamsOverrides,
) -> PublishStageOutputInheritanceParams {
    PublishStageOutputInheritanceParams {
        hash_card_terms_source: overrides
            .hash_card_terms_source
            .unwrap_or(PublishStageInputSlotRole::ContentTerms),
        hash_card_statement_source: overrides
            .hash_card_statement_source
            .unwrap_or(PublishStageInputSlotRole::CompatibilityStatement),
        hash_card_geometry_source: overrides
            .hash_card_geometry_source
            .unwrap_or(PublishStageInputSlotRole::PieceGeometry),
        hash_card_commitments_source: overrides
            .hash_card_commitments_source
            .unwrap_or(PublishStageInputSlotRole::MerkleCommitments),
        hash_card_authority_source: overrides
            .hash_card_authority_source
            .unwrap_or(PublishStageInputSlotRole::PublisherAuthorityProof),
        sidecar_credential_source: overrides
            .sidecar_credential_source
            .unwrap_or(PublishStageInputSlotRole::CredentialAndSidecar),
        locator_commitment_source: overrides
            .locator_commitment_source
            .unwrap_or(PublishStageInputSlotRole::MerkleCommitments),
        delivery_envelope_source: overrides
            .delivery_envelope_source
            .unwrap_or(PublishStageInputSlotRole::EnvelopeAndDelivery),
    }
}

/// Builds a valid [`PublishStageOutputInheritance`] via [`PublishStageOutputInheritance::from_params`].
#[must_use]
pub fn build_publish_stage_output_inheritance(
    overrides: PublishStageOutputInheritanceOverrides,
) -> PublishStageOutputInheritance {
    PublishStageOutputInheritance::from_params(build_publish_stage_output_inheritance_params(
        overrides,
    ))
}

/// Optional field overrides for [`build_publish_stage_output_forms_constructor_params`] and [`build_publish_stage_output_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PublishStageOutputFormsConstructorParamsOverrides {
    /// Optional replacement emitted hash-card form descriptor.
    pub hash_card_form: Option<DeploymentHashCardFormDescriptor>,
    /// Optional replacement emitted header-sidecar entry form descriptor.
    pub sidecar_entry_form: Option<SidecarEntryFormDescriptor>,
    /// Optional replacement emitted ciphertext swarm-locator form descriptor.
    pub ciphertext_locator_form: Option<SwarmLocatorForm>,
    /// Optional replacement emitted sidecar swarm-locator form descriptor.
    pub sidecar_locator_form: Option<SwarmLocatorForm>,
    /// Optional replacement emitted delivery-statement form descriptor.
    pub delivery_statement_form: Option<DeliveryStatementFormDescriptor>,
    /// Optional replacement emitted delivery-proof form descriptor.
    pub delivery_proof_form: Option<DeliveryProofFormDescriptor>,
    /// Optional replacement settlement outcome-record schema version.
    pub outcome_record_version: Option<SettlementOutcomeRecordVersion>,
    /// Optional replacement settled output-slot custody mode.
    pub output_slot_custody_mode: Option<OutputSlotCustodyMode>,
    /// Optional replacement output-inheritance record.
    pub inheritance: Option<PublishStageOutputInheritance>,
}

/// Alias for [`PublishStageOutputFormsConstructorParamsOverrides`].
pub type PublishStageOutputFormsOverrides = PublishStageOutputFormsConstructorParamsOverrides;

/// Builds a valid [`PublishStageOutputFormsConstructorParams`] coherent on `C12MpCat5Asset` and `DeploymentCiphertext`/`DeploymentSidecar` scopes.
#[must_use]
pub fn build_publish_stage_output_forms_constructor_params(
    overrides: PublishStageOutputFormsConstructorParamsOverrides,
) -> PublishStageOutputFormsConstructorParams {
    PublishStageOutputFormsConstructorParams {
        hash_card_form: overrides
            .hash_card_form
            .unwrap_or(DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder),
        sidecar_entry_form: overrides
            .sidecar_entry_form
            .unwrap_or(SidecarEntryFormDescriptor::C12MpCat5AssetKmac256),
        ciphertext_locator_form: overrides.ciphertext_locator_form.unwrap_or(
            SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::EvmAbi,
            },
        ),
        sidecar_locator_form: overrides.sidecar_locator_form.unwrap_or(
            SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: SwarmCodecKind::EvmAbi,
            },
        ),
        delivery_statement_form: overrides
            .delivery_statement_form
            .unwrap_or(DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset),
        delivery_proof_form: overrides
            .delivery_proof_form
            .unwrap_or(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB),
        outcome_record_version: overrides
            .outcome_record_version
            .unwrap_or(SettlementOutcomeRecordVersion::V1),
        output_slot_custody_mode: overrides
            .output_slot_custody_mode
            .unwrap_or(OutputSlotCustodyMode::PublicMultiUse),
        inheritance: overrides
            .inheritance
            .unwrap_or_else(|| build_publish_stage_output_inheritance(Default::default())),
    }
}

/// Builds a valid [`PublishStageOutputForms`] via [`PublishStageOutputForms::try_new`].
#[must_use]
pub fn build_publish_stage_output_forms(
    overrides: PublishStageOutputFormsOverrides,
) -> PublishStageOutputForms {
    PublishStageOutputForms::try_new(build_publish_stage_output_forms_constructor_params(
        overrides,
    ))
    .expect("default or caller-overridden PublishStageOutputFormsConstructorParams must be valid")
}
