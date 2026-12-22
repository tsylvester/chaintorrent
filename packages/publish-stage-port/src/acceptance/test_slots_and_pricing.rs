//! Unit tests for statement, release-set, piece-geometry, Merkle commitment, content-terms, swarm-locator, and payment-asset slot checks in [`super`].

use std::collections::BTreeSet;

use protocol_products::capsule_and_key_forms::{
    PieceGroupKeyFormDescriptor, WrappedPieceGroupKeyFormDescriptor,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, PaymentAssetIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, GroupIndexForm, PieceGeometryForm,
};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm};

use crate::declaration::{
    CatalogPricingTier, PublishStageInputFormsOverrides, PublishStageInputSlotRole,
    PublishStageMemberDeclarationOverrides, PublishStageOutputSlotRole,
    PublishStagePlanParamsOverrides, build_publish_stage_input_forms,
    build_publish_stage_member_declaration, build_publish_stage_plan_params,
};

use super::{PublishStageCompositionRefusal, admit_publish_stage_composition};

/// Covers: IC-05, LC-03, BRANCH-ACCEPT-STATEMENT-FORM-MISMATCH, BRANCH-ACCEPT-RELEASE-SET-DISALLOWS-STATEMENT
/// Contract: admit_publish_stage_composition refuses input compatibility-statement forms disagreeing with plan_params and refuses release sets disallowing the planned compatibility-statement form.
/// Arrange: (1) default PurePostQuantumLattice plan paired with HybridDualCombiner input statement; (2) Eip155 ClassicalPairingLaunch plan paired with matching ClassicalPairingLaunch statement inside a PostQuantumOnly release set.
/// Act: call admit_publish_stage_composition on both fixtures.
/// Assert: case (1) returns CompatibilityStatementFormMismatch and case (2) returns ReleaseSetDisallowsStatementForm.
#[test]
fn refuses_statement_form_mismatch_and_disallowed_release_set() {
    // Arrange
    let declaration = build_publish_stage_member_declaration(Default::default());
    let pq_plan = build_publish_stage_plan_params(Default::default());
    let mismatched_statement_inputs =
        build_publish_stage_input_forms(PublishStageInputFormsOverrides {
            compatibility_statement_form: Some(
                CompatibilityStatementFormDescriptor::HybridDualCombiner,
            ),
            ..Default::default()
        });
    let classical_plan = build_publish_stage_plan_params(PublishStagePlanParamsOverrides {
        chain_namespace: Some(Caip2ChainNamespace::Eip155),
        catalog_pricing_tier: Some(CatalogPricingTier::ExplicitZeroPricePublic),
        compatibility_statement_form: Some(
            CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
        ),
        credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
        require_day_one_pq_key_commitment: Some(true),
        ..Default::default()
    });
    let disallowed_release_set_inputs =
        build_publish_stage_input_forms(PublishStageInputFormsOverrides {
            compatibility_statement_form: Some(
                CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            ),
            release_set_form: Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
            ..Default::default()
        });

    // Act
    let statement_mismatch =
        admit_publish_stage_composition(&declaration, &pq_plan, &mismatched_statement_inputs);
    let release_set_refusal = admit_publish_stage_composition(
        &declaration,
        &classical_plan,
        &disallowed_release_set_inputs,
    );

    // Assert
    assert_eq!(
        statement_mismatch,
        Err(
            PublishStageCompositionRefusal::CompatibilityStatementFormMismatch {
                expected_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                actual_form: CompatibilityStatementFormDescriptor::HybridDualCombiner,
            }
        )
    );
    assert_eq!(
        release_set_refusal,
        Err(
            PublishStageCompositionRefusal::ReleaseSetDisallowsStatementForm {
                release_set_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                statement_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            }
        )
    );
} // refuses_statement_form_mismatch_and_disallowed_release_set

/// Covers: IC-05, PC-01, PC-02, BRANCH-ACCEPT-COUNTER-LAYOUT-MISMATCH, BRANCH-ACCEPT-GROUP-INDEX-FORM-MISMATCH
/// Contract: admit_publish_stage_composition refuses input counter-layout and group-index wire-form disagreements with plan_params.key_hierarchy_form().
/// Arrange: default SixtyFourIvSixtyFour/EvmAbi plan paired with (1) NinetySixIvThirtyTwo input geometry and key slots and (2) FieldFrame input group_index_form.
/// Act: call admit_publish_stage_composition on both geometry-mismatched fixtures.
/// Assert: case (1) returns CounterLayoutMismatch and case (2) returns GroupIndexFormMismatch.
#[test]
fn refuses_counter_layout_and_group_index_form_mismatches() {
    // Arrange
    let declaration = build_publish_stage_member_declaration(Default::default());
    let plan = build_publish_stage_plan_params(Default::default());
    let counter_mismatch_inputs =
        build_publish_stage_input_forms(PublishStageInputFormsOverrides {
            piece_geometry_form: Some(PieceGeometryForm::EvmAbi {
                counter_layout: CounterLayout::NinetySixIvThirtyTwo,
                extent_width: ExtentWireWidth::SixtyFour,
            }),
            piece_group_key_form: Some(PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo),
            wrapped_piece_group_key_form: Some(
                WrappedPieceGroupKeyFormDescriptor::Kmac256NinetySixIvThirtyTwo,
            ),
            ..Default::default()
        });
    let group_index_mismatch_inputs =
        build_publish_stage_input_forms(PublishStageInputFormsOverrides {
            group_index_form: Some(GroupIndexForm::FieldFrame),
            ..Default::default()
        });

    // Act
    let counter_err =
        admit_publish_stage_composition(&declaration, &plan, &counter_mismatch_inputs);
    let group_index_err =
        admit_publish_stage_composition(&declaration, &plan, &group_index_mismatch_inputs);

    // Assert
    assert_eq!(
        counter_err,
        Err(PublishStageCompositionRefusal::CounterLayoutMismatch {
            expected_layout: CounterLayout::SixtyFourIvSixtyFour,
            actual_layout: CounterLayout::NinetySixIvThirtyTwo,
        })
    );
    assert_eq!(
        group_index_err,
        Err(PublishStageCompositionRefusal::GroupIndexFormMismatch {
            expected_form: GroupIndexForm::EvmAbi,
            actual_form: GroupIndexForm::FieldFrame,
        })
    );
} // refuses_counter_layout_and_group_index_form_mismatches

/// Covers: IC-05, LC-03, PC-01, PC-02, FF-09, BRANCH-ACCEPT-PLAINTEXT-DISCLOSURE-MISMATCH, BRANCH-ACCEPT-DISALLOWED-COMMITMENT-SCHEME, BRANCH-ACCEPT-COMMITMENT-SCHEME-MISMATCH
/// Contract: admit_publish_stage_composition refuses plaintext-disclosure mismatch, refuses Blake3Bao1k on lattice capabilities, and enforces ciphertext/sidecar/keyed-plaintext/locator commitment-scheme coherence in exact slot order.
/// Arrange: (1) Public plan with PlaintextAbsent input; (2) lattice C12MpCat5Asset plan with Blake3Bao1k ciphertext root; (3) CtMerkle512_4kV1 ciphertext with Blake3Bao1k sidecar root; (4) Keyed plan with CtMerkle512_4kV1 ciphertext/sidecar and Blake3Bao1k PlaintextKeyed root; (5) CtMerkle512_4kV1 roots with Blake3Bao1k swarm locator.
/// Act: invoke admit_publish_stage_composition across all five Merkle-commitment refusal fixtures.
/// Assert: each fixture returns its exact expected refusal variant, slot role (MerkleCommitments vs SignedIntentAndLocators), and expected/actual scheme or mode.
#[test]
fn refuses_plaintext_disclosure_disallowed_scheme_and_cross_slot_scheme_mismatches() {
    // Arrange
    let declaration = build_publish_stage_member_declaration(Default::default());
    let public_plan = build_publish_stage_plan_params(Default::default());
    let keyed_plan = build_publish_stage_plan_params(PublishStagePlanParamsOverrides {
        plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Keyed),
        ..Default::default()
    });
    let disclosure_mismatch_inputs =
        build_publish_stage_input_forms(PublishStageInputFormsOverrides {
            plaintext_root_form: Some(MerkleRootForm::PlaintextAbsent {
                codec_kind: MerkleCodecKind::EvmAbi,
            }),
            ..Default::default()
        });
    let disallowed_scheme_inputs =
        build_publish_stage_input_forms(PublishStageInputFormsOverrides {
            ciphertext_root_form: Some(MerkleRootForm::Ciphertext {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                codec_kind: MerkleCodecKind::EvmAbi,
            }),
            ..Default::default()
        });
    let sidecar_scheme_mismatch_inputs =
        build_publish_stage_input_forms(PublishStageInputFormsOverrides {
            sidecar_root_form: Some(MerkleRootForm::Sidecar {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                codec_kind: MerkleCodecKind::EvmAbi,
            }),
            ..Default::default()
        });
    let keyed_plaintext_mismatch_inputs =
        build_publish_stage_input_forms(PublishStageInputFormsOverrides {
            plaintext_root_form: Some(MerkleRootForm::PlaintextKeyed {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                codec_kind: MerkleCodecKind::EvmAbi,
            }),
            ..Default::default()
        });
    let locator_scheme_mismatch_inputs =
        build_publish_stage_input_forms(PublishStageInputFormsOverrides {
            swarm_locator_form: Some(SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                codec_kind: SwarmCodecKind::EvmAbi,
            }),
            ..Default::default()
        });

    // Act
    let disclosure_err =
        admit_publish_stage_composition(&declaration, &public_plan, &disclosure_mismatch_inputs);
    let disallowed_err =
        admit_publish_stage_composition(&declaration, &public_plan, &disallowed_scheme_inputs);
    let sidecar_err = admit_publish_stage_composition(
        &declaration,
        &public_plan,
        &sidecar_scheme_mismatch_inputs,
    );
    let keyed_plaintext_err = admit_publish_stage_composition(
        &declaration,
        &keyed_plan,
        &keyed_plaintext_mismatch_inputs,
    );
    let locator_err = admit_publish_stage_composition(
        &declaration,
        &public_plan,
        &locator_scheme_mismatch_inputs,
    );

    // Assert
    assert_eq!(
        disclosure_err,
        Err(
            PublishStageCompositionRefusal::PlaintextDisclosureModeMismatch {
                expected_mode: PlaintextRootDisclosureMode::Public,
                actual_mode: PlaintextRootDisclosureMode::Absent,
            }
        )
    );
    assert_eq!(
        disallowed_err,
        Err(
            PublishStageCompositionRefusal::DisallowedCommitmentSchemeForCapability {
                capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
                actual_scheme: CommitmentSchemeId::Blake3Bao1k,
            }
        )
    );
    assert_eq!(
        sidecar_err,
        Err(
            PublishStageCompositionRefusal::CommitmentSchemeSlotMismatch {
                slot: PublishStageInputSlotRole::MerkleCommitments,
                expected_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                actual_scheme: CommitmentSchemeId::Blake3Bao1k,
            }
        )
    );
    assert_eq!(
        keyed_plaintext_err,
        Err(
            PublishStageCompositionRefusal::CommitmentSchemeSlotMismatch {
                slot: PublishStageInputSlotRole::MerkleCommitments,
                expected_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                actual_scheme: CommitmentSchemeId::Blake3Bao1k,
            }
        )
    );
    assert_eq!(
        locator_err,
        Err(
            PublishStageCompositionRefusal::CommitmentSchemeSlotMismatch {
                slot: PublishStageInputSlotRole::SignedIntentAndLocators,
                expected_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                actual_scheme: CommitmentSchemeId::Blake3Bao1k,
            }
        )
    );
} // refuses_plaintext_disclosure_disallowed_scheme_and_cross_slot_scheme_mismatches

/// Covers: IC-05, LI-01, LC-03, PC-01, FF-09, BRANCH-ACCEPT-CONTENT-TERMS-MISMATCH, BRANCH-ACCEPT-SWARM-LOCATOR-NOT-ACCEPTED, BRANCH-ACCEPT-EMITTED-LOCATOR-NOT-ACCEPTED
/// Contract: admit_publish_stage_composition refuses content-terms mismatch, unaccepted input swarm-locator forms, and unaccepted projected ciphertext or sidecar output swarm-locator forms (checking CiphertextLocator before SidecarLocator).
/// Arrange: (1) RightsHolder plan with ProjectPackage input; (2) default declaration rejecting BitTorrentV1RootOnly input; (3) declaration accepting BitTorrentV1RootOnly and BitTorrentV1DeploymentSidecar (omitting DeploymentCiphertext); (4) declaration accepting BitTorrentV1DeploymentCiphertext only (omitting DeploymentSidecar).
/// Act: invoke admit_publish_stage_composition on all four terms and swarm-locator refusal fixtures.
/// Assert: returns ContentTermsFormMismatch, SwarmLocatorFormNotAccepted on SignedIntentAndLocators, EmittedSwarmLocatorFormNotAccepted on CiphertextLocator, and EmittedSwarmLocatorFormNotAccepted on SidecarLocator.
#[test]
fn refuses_content_terms_mismatch_and_unaccepted_input_or_emitted_swarm_locators() {
    // Arrange
    let default_decl = build_publish_stage_member_declaration(Default::default());
    let plan = build_publish_stage_plan_params(Default::default());
    let terms_mismatch_inputs = build_publish_stage_input_forms(PublishStageInputFormsOverrides {
        content_terms_form: Some(ContentTermsFormDescriptor::ProjectPackage),
        ..Default::default()
    });
    let root_only_locator = SwarmLocatorForm::BitTorrentV1RootOnly {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let ciphertext_locator = SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let sidecar_locator = SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let root_only_inputs = build_publish_stage_input_forms(PublishStageInputFormsOverrides {
        swarm_locator_form: Some(root_only_locator),
        ..Default::default()
    });
    let decl_missing_ciphertext =
        build_publish_stage_member_declaration(PublishStageMemberDeclarationOverrides {
            accepted_swarm_locator_forms: Some(BTreeSet::from([
                root_only_locator,
                sidecar_locator,
            ])),
            ..Default::default()
        });
    let decl_missing_sidecar =
        build_publish_stage_member_declaration(PublishStageMemberDeclarationOverrides {
            accepted_swarm_locator_forms: Some(BTreeSet::from([ciphertext_locator])),
            ..Default::default()
        });
    let default_inputs = build_publish_stage_input_forms(Default::default());

    // Act
    let terms_err = admit_publish_stage_composition(&default_decl, &plan, &terms_mismatch_inputs);
    let input_locator_err =
        admit_publish_stage_composition(&default_decl, &plan, &root_only_inputs);
    let emitted_ct_err =
        admit_publish_stage_composition(&decl_missing_ciphertext, &plan, &root_only_inputs);
    let emitted_sc_err =
        admit_publish_stage_composition(&decl_missing_sidecar, &plan, &default_inputs);

    // Assert
    assert_eq!(
        terms_err,
        Err(PublishStageCompositionRefusal::ContentTermsFormMismatch {
            expected_form: ContentTermsFormDescriptor::RightsHolder,
            actual_form: ContentTermsFormDescriptor::ProjectPackage,
        })
    );
    assert_eq!(
        input_locator_err,
        Err(
            PublishStageCompositionRefusal::SwarmLocatorFormNotAccepted {
                slot: PublishStageInputSlotRole::SignedIntentAndLocators,
                form: root_only_locator,
            }
        )
    );
    assert_eq!(
        emitted_ct_err,
        Err(
            PublishStageCompositionRefusal::EmittedSwarmLocatorFormNotAccepted {
                slot: PublishStageOutputSlotRole::CiphertextLocator,
                form: ciphertext_locator,
            }
        )
    );
    assert_eq!(
        emitted_sc_err,
        Err(
            PublishStageCompositionRefusal::EmittedSwarmLocatorFormNotAccepted {
                slot: PublishStageOutputSlotRole::SidecarLocator,
                form: sidecar_locator,
            }
        )
    );
} // refuses_content_terms_mismatch_and_unaccepted_input_or_emitted_swarm_locators

/// Covers: IC-05, LC-03, PC-02, R10, BRANCH-ACCEPT-UNEXPECTED-PAYMENT-ASSET, BRANCH-ACCEPT-MISSING-PAYMENT-ASSET, BRANCH-ACCEPT-NON-CAIP19-PAYMENT-ASSET
/// Contract: admit_publish_stage_composition refuses any payment-asset slot on zero-price tiers, refuses missing payment-asset slots on priced tiers, and refuses Digest-only non-CAIP-19 payment assets on priced tiers.
/// Arrange: (1) ExplicitZeroPricePublic plan with Some(Caip19Native) payment asset; (2) ExplicitPricedGeneralCatalog plan with None payment asset; (3) ExplicitPricedGeneralCatalog plan with Some(PaymentAssetIdFormDescriptor::Digest).
/// Act: invoke admit_publish_stage_composition across all three payment-asset policy fixtures.
/// Assert: returns UnexpectedPaymentAssetForZeroPriceTier, MissingPaymentAssetForPricedTier, and NonCaip19PaymentAssetRefused respectively.
#[test]
fn enforces_zero_price_and_priced_caip19_payment_asset_rules() {
    // Arrange
    let declaration = build_publish_stage_member_declaration(Default::default());
    let zero_price_plan = build_publish_stage_plan_params(PublishStagePlanParamsOverrides {
        catalog_pricing_tier: Some(CatalogPricingTier::ExplicitZeroPricePublic),
        ..Default::default()
    });
    let priced_plan = build_publish_stage_plan_params(Default::default());
    let native_asset_inputs = build_publish_stage_input_forms(Default::default());
    let no_asset_inputs = build_publish_stage_input_forms(PublishStageInputFormsOverrides {
        payment_asset_form: Some(None),
        ..Default::default()
    });
    let digest_asset_inputs = build_publish_stage_input_forms(PublishStageInputFormsOverrides {
        payment_asset_form: Some(Some(PaymentAssetIdFormDescriptor::Digest)),
        ..Default::default()
    });

    // Act
    let unexpected_err =
        admit_publish_stage_composition(&declaration, &zero_price_plan, &native_asset_inputs);
    let missing_err = admit_publish_stage_composition(&declaration, &priced_plan, &no_asset_inputs);
    let non_caip19_err =
        admit_publish_stage_composition(&declaration, &priced_plan, &digest_asset_inputs);

    // Assert
    assert_eq!(
        unexpected_err,
        Err(
            PublishStageCompositionRefusal::UnexpectedPaymentAssetForZeroPriceTier {
                pricing_tier: CatalogPricingTier::ExplicitZeroPricePublic,
                actual_form: PaymentAssetIdFormDescriptor::Caip19Native,
            }
        )
    );
    assert_eq!(
        missing_err,
        Err(
            PublishStageCompositionRefusal::MissingPaymentAssetForPricedTier {
                pricing_tier: CatalogPricingTier::ExplicitPricedGeneralCatalog,
            }
        )
    );
    assert_eq!(
        non_caip19_err,
        Err(
            PublishStageCompositionRefusal::NonCaip19PaymentAssetRefused {
                pricing_tier: CatalogPricingTier::ExplicitPricedGeneralCatalog,
                actual_form: PaymentAssetIdFormDescriptor::Digest,
            }
        )
    );
} // enforces_zero_price_and_priced_caip19_payment_asset_rules
