//! Unit tests for valid explicit-publisher and First Finder escrow admission and function-pointer/mock parity in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor, SidecarEntryFormDescriptor,
    SidecarWrapSuiteIdentifier, WrappedPieceGroupKeyFormDescriptor,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor, SuiteKdfIdentifier,
};
use protocol_products::credential_forms::{
    CredentialForm, IssuanceSecretFormDescriptor, ParameterSetFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor,
};
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, PaymentAssetIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimProofClassIdentifier, ClaimVoucherFormDescriptor,
    SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm, PlaintextRootDisclosureMode,
};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm};

use crate::declaration::{
    CatalogPricingTier, DependencyClosureMode, KeyDerivationLineage,
    PublishKeyHierarchyFormOverrides, PublishStageInputFormsOverrides, PublishStageInputSlotRole,
    PublishStageMemberDeclarationOverrides, PublishStageOperationKind,
    PublishStageOutputFormsOverrides, PublishStageOutputInheritanceOverrides,
    PublishStagePlanParamsOverrides, build_publish_key_hierarchy_form,
    build_publish_stage_input_forms, build_publish_stage_member_declaration,
    build_publish_stage_output_forms, build_publish_stage_output_inheritance,
    build_publish_stage_plan_params,
};

use super::{
    AdmitPublishStageCompositionFn, admit_publish_stage_composition,
    mock_admit_publish_stage_composition,
};

/// Covers: IC-05, PC-01, PC-03, LC-03, LI-01, FF-09, R10, BRANCH-ACCEPT-ADMIT-EXPLICIT-PUBLISHER
/// Contract: admit_publish_stage_composition admits valid explicit-publisher plans across DerivePublisherKeys, PublishDeployment, and SetDynamicPricingAndMint, selecting EncryptedSingleUseClaimOnce on DerivePublisherKeys and PublicMultiUse on PublishDeployment and SetDynamicPricingAndMint with PublisherAuthorityProof inheritance and V1 outcome record.
/// Arrange: valid default member declaration, explicit-publisher plans for DerivePublisherKeys, PublishDeployment (with closure bootstrap), and SetDynamicPricingAndMint, plus matching input forms with MerkleStreamRootOnly locator projection and optional absent claim voucher.
/// Act: invoke admit_publish_stage_composition for all three explicit-publisher operations and inspect function-pointer compatibility with mock_admit_publish_stage_composition.
/// Assert: each explicit-publisher call returns Ok with exact expected PublishStageOutputForms (hash card, sidecar, projected ciphertext/sidecar locators, delivery statement/proof, SettlementOutcomeRecordVersion::V1, operation-specific OutputSlotCustodyMode, and PublisherAuthorityProof hash_card_authority_source), both production and mock functions coerce to AdmitPublishStageCompositionFn, and mock_admit_publish_stage_composition returns Ok(build_publish_stage_output_forms(Default::default())).
#[test]
fn admits_explicit_publisher_operations_with_expected_output_forms_and_custody() {
    // Arrange
    let accepted_locators = BTreeSet::from([
        SwarmLocatorForm::MerkleStreamRootOnly {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
        SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
        SwarmLocatorForm::MerkleStreamDeploymentSidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        },
    ]);
    let declaration =
        build_publish_stage_member_declaration(PublishStageMemberDeclarationOverrides {
            accepted_swarm_locator_forms: Some(accepted_locators),
            ..Default::default()
        });
    let derive_plan = build_publish_stage_plan_params(PublishStagePlanParamsOverrides {
        operation: Some(PublishStageOperationKind::DerivePublisherKeys),
        ..Default::default()
    });
    let publish_plan = build_publish_stage_plan_params(PublishStagePlanParamsOverrides {
        operation: Some(PublishStageOperationKind::PublishDeployment),
        dependency_closure_mode: Some(
            DependencyClosureMode::VerifyPresentAndBootstrapAbsentAsEscrow,
        ),
        declared_closure_dependency_count: Some(3),
        ..Default::default()
    });
    let mint_plan = build_publish_stage_plan_params(PublishStagePlanParamsOverrides {
        operation: Some(PublishStageOperationKind::SetDynamicPricingAndMint),
        ..Default::default()
    });
    let inputs = build_publish_stage_input_forms(PublishStageInputFormsOverrides {
        swarm_locator_form: Some(SwarmLocatorForm::MerkleStreamRootOnly {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: SwarmCodecKind::FieldFrame,
        }),
        claim_voucher_form: Some(None),
        ..Default::default()
    });
    let expected_inheritance =
        build_publish_stage_output_inheritance(PublishStageOutputInheritanceOverrides {
            hash_card_authority_source: Some(PublishStageInputSlotRole::PublisherAuthorityProof),
            ..Default::default()
        });
    let expected_ciphertext_locator = SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let expected_sidecar_locator = SwarmLocatorForm::MerkleStreamDeploymentSidecar {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::FieldFrame,
    };
    let expected_derive = build_publish_stage_output_forms(PublishStageOutputFormsOverrides {
        hash_card_form: Some(DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder),
        ciphertext_locator_form: Some(expected_ciphertext_locator),
        sidecar_locator_form: Some(expected_sidecar_locator),
        outcome_record_version: Some(SettlementOutcomeRecordVersion::V1),
        output_slot_custody_mode: Some(OutputSlotCustodyMode::EncryptedSingleUseClaimOnce),
        inheritance: Some(expected_inheritance),
        ..Default::default()
    });
    let expected_public_multi_use =
        build_publish_stage_output_forms(PublishStageOutputFormsOverrides {
            hash_card_form: Some(
                DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
            ),
            ciphertext_locator_form: Some(expected_ciphertext_locator),
            sidecar_locator_form: Some(expected_sidecar_locator),
            outcome_record_version: Some(SettlementOutcomeRecordVersion::V1),
            output_slot_custody_mode: Some(OutputSlotCustodyMode::PublicMultiUse),
            inheritance: Some(expected_inheritance),
            ..Default::default()
        });
    let prod_fn: AdmitPublishStageCompositionFn = admit_publish_stage_composition;
    let mock_fn: AdmitPublishStageCompositionFn = mock_admit_publish_stage_composition;

    // Act
    let derive_out = prod_fn(&declaration, &derive_plan, &inputs);
    let publish_out = prod_fn(&declaration, &publish_plan, &inputs);
    let mint_out = prod_fn(&declaration, &mint_plan, &inputs);
    let mock_out = mock_fn(&declaration, &publish_plan, &inputs);

    // Assert
    assert_eq!(derive_out, Ok(expected_derive));
    assert_eq!(publish_out, Ok(expected_public_multi_use));
    assert_eq!(mint_out, Ok(expected_public_multi_use));
    assert_eq!(
        mock_out,
        Ok(build_publish_stage_output_forms(Default::default()))
    );
} // admits_explicit_publisher_operations_with_expected_output_forms_and_custody

/// Covers: IC-05, PC-01, PC-03, LC-03, LI-01, R10, BRANCH-ACCEPT-ADMIT-EXPLICIT-PUBLISHER
/// Contract: admit_publish_stage_composition admits explicit publishing on Base (Eip155) with classical pairing suite, decoupled PlaintextPublic on Blake3Bao1k, LaunchStageHandshake, BaseDualSigned voucher, and ProjectPackage dogfood pricing tier.
/// Arrange: member declaration accepting Blake3Bao1k BitTorrentV1 locators, Eip155 ExplicitPricedProjectDogfood plan with BonehBoyenBls12_381Asset and Blake3Keyed, and matching Eip155 inputs with PlaintextPublic, Blake3Bao1k ciphertext/sidecar/locator, Caip19ContractAsset, EvmEip712, BaseDualSigned, and LaunchStageHandshake.
/// Act: call admit_publish_stage_composition on the classical Base dogfood explicit-publisher configuration.
/// Assert: returns Ok with ExplicitPublisherPublicProjectPackage hash card, BonehBoyenBls12_381AssetBlake3Keyed sidecar, projected Blake3Bao1k BitTorrentV1 locators, ChainedSchnorrBls12_381AssetMint delivery statement, SchnorrG2DirectMint delivery proof, PublicMultiUse custody, and PublisherAuthorityProof inheritance.
#[test]
fn admits_explicit_publisher_base_classical_dogfood_with_decoupled_public_plaintext_root() {
    // Arrange
    let accepted_locators = BTreeSet::from([
        SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::EvmAbi,
        },
        SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::EvmAbi,
        },
    ]);
    let declaration =
        build_publish_stage_member_declaration(PublishStageMemberDeclarationOverrides {
            accepted_swarm_locator_forms: Some(accepted_locators),
            ..Default::default()
        });
    let key_hierarchy = build_publish_key_hierarchy_form(PublishKeyHierarchyFormOverrides {
        kdf_suite: Some(SuiteKdfIdentifier::Blake3Keyed),
        sidecar_wrap_suite: Some(SidecarWrapSuiteIdentifier::Blake3KeyedClassical),
        ..Default::default()
    });
    let plan = build_publish_stage_plan_params(PublishStagePlanParamsOverrides {
        operation: Some(PublishStageOperationKind::PublishDeployment),
        chain_namespace: Some(Caip2ChainNamespace::Eip155),
        catalog_pricing_tier: Some(CatalogPricingTier::ExplicitPricedProjectDogfood),
        key_hierarchy_form: Some(key_hierarchy),
        content_terms_form: Some(ContentTermsFormDescriptor::ProjectPackage),
        plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Public),
        compatibility_statement_form: Some(
            CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
        ),
        credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
        require_day_one_pq_key_commitment: Some(true),
        ..Default::default()
    });
    let inputs = build_publish_stage_input_forms(PublishStageInputFormsOverrides {
        compatibility_statement_form: Some(
            CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
        ),
        release_set_form: Some(ReleaseCompatibilitySetFormDescriptor::DualStage),
        plaintext_root_form: Some(MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::EvmAbi,
        }),
        ciphertext_root_form: Some(MerkleRootForm::Ciphertext {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: MerkleCodecKind::EvmAbi,
        }),
        sidecar_root_form: Some(MerkleRootForm::Sidecar {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: MerkleCodecKind::EvmAbi,
        }),
        content_terms_form: Some(ContentTermsFormDescriptor::ProjectPackage),
        swarm_locator_form: Some(SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::EvmAbi,
        }),
        payment_asset_form: Some(Some(PaymentAssetIdFormDescriptor::Caip19ContractAsset)),
        parameter_set_form: Some(ParameterSetFormDescriptor::BonehBoyenBls12_381Asset),
        issuance_secret_form: Some(IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset),
        capsule_form: Some(CapsuleFormDescriptor::BonehBoyenBls12_381Asset),
        encapsulated_key_form: Some(EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset),
        wrapped_piece_group_key_form: Some(
            WrappedPieceGroupKeyFormDescriptor::Blake3KeyedSixtyFourIvSixtyFour,
        ),
        sidecar_entry_form: Some(SidecarEntryFormDescriptor::BonehBoyenBls12_381AssetBlake3Keyed),
        envelope_public_key_form: Some(EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient),
        envelope_product_form: Some(EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal),
        pop_statement_form: Some(PopStatementFormDescriptor::SchnorrBls12_381Pop),
        delivery_statement_form: Some(
            DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
        ),
        delivery_proof_form: Some(DeliveryProofFormDescriptor::SchnorrG2DirectMint),
        signed_intent_form: Some(SignedIntentFormDescriptor::EvmEip712),
        authority_proof_class: Some(Some(ClaimProofClassIdentifier::MaintainerOauth)),
        claim_voucher_form: Some(Some(ClaimVoucherFormDescriptor::BaseDualSigned)),
        handshake_key_commitment_form: Some(
            HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
        ),
        ..Default::default()
    });
    let expected = build_publish_stage_output_forms(PublishStageOutputFormsOverrides {
        hash_card_form: Some(
            DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage,
        ),
        sidecar_entry_form: Some(SidecarEntryFormDescriptor::BonehBoyenBls12_381AssetBlake3Keyed),
        ciphertext_locator_form: Some(SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::EvmAbi,
        }),
        sidecar_locator_form: Some(SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: SwarmCodecKind::EvmAbi,
        }),
        delivery_statement_form: Some(
            DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
        ),
        delivery_proof_form: Some(DeliveryProofFormDescriptor::SchnorrG2DirectMint),
        outcome_record_version: Some(SettlementOutcomeRecordVersion::V1),
        output_slot_custody_mode: Some(OutputSlotCustodyMode::PublicMultiUse),
        inheritance: Some(build_publish_stage_output_inheritance(
            PublishStageOutputInheritanceOverrides {
                hash_card_authority_source: Some(
                    PublishStageInputSlotRole::PublisherAuthorityProof,
                ),
                ..Default::default()
            },
        )),
    });

    // Act
    let result = admit_publish_stage_composition(&declaration, &plan, &inputs);

    // Assert
    assert_eq!(result, Ok(expected));
} // admits_explicit_publisher_base_classical_dogfood_with_decoupled_public_plaintext_root

/// Covers: IC-05, PC-02, LC-03, LI-01, FF-09, R10, BRANCH-ACCEPT-ADMIT-ESCROW-CLOSURE
/// Contract: admit_publish_stage_composition admits BootstrapDependencyClosure under FirstFinderEscrow ($0.00 EscrowZeroPricePublic, FirstFinderRandom, zero publisher seed, zero authority proof, zero claim voucher, IdentityScope::Asset) and maps hash_card_authority_source to DeploymentAllocation.
/// Arrange: member declaration containing all required escrow inner families (including Ingest), BootstrapDependencyClosure plan with FirstFinderRandom and EscrowZeroPricePublic, and matching escrow inputs with None publisher seed, None payment asset, None authority proof, and None claim voucher.
/// Act: invoke admit_publish_stage_composition on the First Finder escrow dependency-closure bootstrap inputs.
/// Assert: returns Ok with FirstFinderEscrowPublic hash card, PublicMultiUse custody, SettlementOutcomeRecordVersion::V1, projected BitTorrentV1 locators, and hash_card_authority_source == PublishStageInputSlotRole::DeploymentAllocation.
#[test]
fn admits_first_finder_escrow_closure_with_deployment_allocation_authority_source() {
    // Arrange
    let declaration = build_publish_stage_member_declaration(Default::default());
    let escrow_hierarchy = build_publish_key_hierarchy_form(PublishKeyHierarchyFormOverrides {
        lineage: Some(KeyDerivationLineage::FirstFinderRandom),
        publisher_seed_form: Some(None),
        ..Default::default()
    });
    let plan = build_publish_stage_plan_params(PublishStagePlanParamsOverrides {
        operation: Some(PublishStageOperationKind::BootstrapDependencyClosure),
        catalog_pricing_tier: Some(CatalogPricingTier::EscrowZeroPricePublic),
        key_hierarchy_form: Some(escrow_hierarchy),
        dependency_closure_mode: Some(
            DependencyClosureMode::VerifyPresentAndBootstrapAbsentAsEscrow,
        ),
        declared_closure_dependency_count: Some(4),
        ..Default::default()
    });
    let inputs = build_publish_stage_input_forms(PublishStageInputFormsOverrides {
        payment_asset_form: Some(None),
        publisher_seed_form: Some(None),
        authority_proof_class: Some(None),
        claim_voucher_form: Some(None),
        ..Default::default()
    });
    let expected = build_publish_stage_output_forms(PublishStageOutputFormsOverrides {
        hash_card_form: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
        outcome_record_version: Some(SettlementOutcomeRecordVersion::V1),
        output_slot_custody_mode: Some(OutputSlotCustodyMode::PublicMultiUse),
        inheritance: Some(build_publish_stage_output_inheritance(
            PublishStageOutputInheritanceOverrides {
                hash_card_authority_source: Some(PublishStageInputSlotRole::DeploymentAllocation),
                ..Default::default()
            },
        )),
        ..Default::default()
    });

    // Act
    let result = admit_publish_stage_composition(&declaration, &plan, &inputs);

    // Assert
    assert_eq!(result, Ok(expected));
} // admits_first_finder_escrow_closure_with_deployment_allocation_authority_source
