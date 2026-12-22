//! Unit tests for plan-vs-declaration pre-decapsulation, acquisition, cryptographic, authorization, and single-use form admission in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::capsule_and_key_forms::{
    BYTES64_ENCAPSULATED_KEY_ENCODED_BYTES, SidecarWrapSuiteIdentifier,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleOutboardForm, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, GroupIndexForm, PieceGeometryForm,
};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm};

use crate::declaration::{
    AttemptAuthorizationFormParamsOverrides, ConsumptionInputSlot, ConsumptionOperationKind,
    ConsumptionStageMemberDeclarationConstructorParamsOverrides,
    ConsumptionStagePlanParamsConstructorParamsOverrides,
    PreDecapsulationReceiptFormParamsOverrides, QuorumViewPolicyConstructorParamsOverrides,
    build_attempt_authorization_form_descriptor, build_consumption_stage_member_declaration,
    build_consumption_stage_plan_params, build_pre_decapsulation_receipt_form_descriptor,
    build_quorum_view_policy,
};

use super::{
    AuthorizeAttemptInputFormsOverrides, ConsumptionStageCompositionRefusal,
    ConsumptionStageInputForms, admit_consumption_stage_composition,
    build_authorize_attempt_input_forms,
};

/// Covers: IC-05, EC-01, CR-01, BRANCH-ACCEPT-PLAN-PRE-DECAPSULATION-FORM-NOT-ACCEPTED
/// Contract: admit_consumption_stage_composition refuses unaccepted pre-decapsulation forms in exact order: hash_card, compatibility_statement, release_set, piece_geometry, group_index.
/// Arrange: default AuthorizeAttempt plan and table of declarations omitting each single pre-decapsulation form.
/// Act: invoke admit_consumption_stage_composition for each row.
/// Assert: every row returns the matching pre-decapsulation ConsumptionStageCompositionRefusal variant.
#[test]
fn admit_refuses_unaccepted_plan_pre_decapsulation_forms_in_order() {
    // Arrange
    let plan =
        build_consumption_stage_plan_params(ConsumptionStagePlanParamsConstructorParamsOverrides {
            operation: Some(ConsumptionOperationKind::AuthorizeAttempt),
            ..Default::default()
        });
    let inputs = ConsumptionStageInputForms::AuthorizeAttempt(build_authorize_attempt_input_forms(
        AuthorizeAttemptInputFormsOverrides::default(),
    ));
    let cases = [
        (
            "BRANCH-ACCEPT-PLAN-PRE-DECAPSULATION-FORM-NOT-ACCEPTED: hash_card",
            build_consumption_stage_member_declaration(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    accepted_hash_card_forms: Some(BTreeSet::from([
                        DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                    ])),
                    ..Default::default()
                },
            ),
            ConsumptionStageCompositionRefusal::HashCardFormNotAccepted {
                form: DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
            },
        ),
        (
            "BRANCH-ACCEPT-PLAN-PRE-DECAPSULATION-FORM-NOT-ACCEPTED: compatibility_statement",
            build_consumption_stage_member_declaration(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    accepted_statement_forms: Some(BTreeSet::from([
                        CompatibilityStatementFormDescriptor::HybridDualCombiner,
                    ])),
                    ..Default::default()
                },
            ),
            ConsumptionStageCompositionRefusal::CompatibilityStatementFormNotAccepted {
                form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            },
        ),
        (
            "BRANCH-ACCEPT-PLAN-PRE-DECAPSULATION-FORM-NOT-ACCEPTED: release_set",
            build_consumption_stage_member_declaration(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    accepted_release_set_forms: Some(BTreeSet::from([
                        ReleaseCompatibilitySetFormDescriptor::DualStage,
                    ])),
                    ..Default::default()
                },
            ),
            ConsumptionStageCompositionRefusal::ReleaseSetFormNotAccepted {
                form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            },
        ),
        (
            "BRANCH-ACCEPT-PLAN-PRE-DECAPSULATION-FORM-NOT-ACCEPTED: piece_geometry",
            build_consumption_stage_member_declaration(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    accepted_piece_geometry_forms: Some(BTreeSet::from([
                        PieceGeometryForm::FieldFrame {
                            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                            extent_width: ExtentWireWidth::SixtyFour,
                        },
                    ])),
                    ..Default::default()
                },
            ),
            ConsumptionStageCompositionRefusal::PieceGeometryFormNotAccepted {
                form: PieceGeometryForm::EvmAbi {
                    counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                    extent_width: ExtentWireWidth::SixtyFour,
                },
            },
        ),
        (
            "BRANCH-ACCEPT-PLAN-PRE-DECAPSULATION-FORM-NOT-ACCEPTED: group_index",
            build_consumption_stage_member_declaration(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    accepted_group_index_forms: Some(BTreeSet::from([GroupIndexForm::FieldFrame])),
                    ..Default::default()
                },
            ),
            ConsumptionStageCompositionRefusal::GroupIndexFormNotAccepted {
                form: GroupIndexForm::EvmAbi,
            },
        ),
    ];

    // Act & Assert
    for (label, decl, expected) in cases {
        let result = admit_consumption_stage_composition(&decl, &plan, &inputs);
        assert_eq!(result, Err(expected), "case failed: {label}");
    }
} // admit_refuses_unaccepted_plan_pre_decapsulation_forms_in_order

/// Covers: IC-05, EC-02, EC-07, BRANCH-ACCEPT-PLAN-ACQUISITION-FORM-NOT-ACCEPTED
/// Contract: admit_consumption_stage_composition refuses unaccepted acquisition forms in order: commitment_scheme, disclosure_mode, plaintext_outboard, ciphertext_locator, sidecar_locator.
/// Arrange: default AuthorizeAttempt plan and table of declarations omitting each single acquisition form.
/// Act: invoke admit_consumption_stage_composition for each row.
/// Assert: every row returns the matching acquisition ConsumptionStageCompositionRefusal variant.
#[test]
fn admit_refuses_unaccepted_plan_acquisition_forms_in_order() {
    // Arrange
    let plan =
        build_consumption_stage_plan_params(ConsumptionStagePlanParamsConstructorParamsOverrides {
            operation: Some(ConsumptionOperationKind::AuthorizeAttempt),
            ..Default::default()
        });
    let inputs = ConsumptionStageInputForms::AuthorizeAttempt(build_authorize_attempt_input_forms(
        AuthorizeAttemptInputFormsOverrides::default(),
    ));
    let cases = [
        (
            "BRANCH-ACCEPT-PLAN-ACQUISITION-FORM-NOT-ACCEPTED: commitment_scheme",
            build_consumption_stage_member_declaration(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    accepted_commitment_schemes: Some(BTreeSet::from([
                        CommitmentSchemeId::Blake3Bao1k,
                    ])),
                    accepted_disclosure_modes: Some(BTreeSet::from([
                        PlaintextRootDisclosureMode::Public,
                    ])),
                    accepted_plaintext_outboard_forms: Some(BTreeSet::from([
                        MerkleOutboardForm::PlaintextPublic {
                            codec_kind: MerkleCodecKind::EvmAbi,
                        },
                    ])),
                    ..Default::default()
                },
            ),
            ConsumptionStageCompositionRefusal::CommitmentSchemeNotAccepted {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            },
        ),
        (
            "BRANCH-ACCEPT-PLAN-ACQUISITION-FORM-NOT-ACCEPTED: disclosure_mode",
            build_consumption_stage_member_declaration(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    accepted_disclosure_modes: Some(BTreeSet::from([
                        PlaintextRootDisclosureMode::Absent,
                    ])),
                    accepted_plaintext_outboard_forms: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            ConsumptionStageCompositionRefusal::DisclosureModeNotAccepted {
                disclosure_mode: PlaintextRootDisclosureMode::Public,
            },
        ),
        (
            "BRANCH-ACCEPT-PLAN-ACQUISITION-FORM-NOT-ACCEPTED: plaintext_outboard",
            build_consumption_stage_member_declaration(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    accepted_disclosure_modes: Some(BTreeSet::from([
                        PlaintextRootDisclosureMode::Public,
                    ])),
                    accepted_plaintext_outboard_forms: Some(BTreeSet::from([
                        MerkleOutboardForm::PlaintextPublic {
                            codec_kind: MerkleCodecKind::FieldFrame,
                        },
                    ])),
                    ..Default::default()
                },
            ),
            ConsumptionStageCompositionRefusal::PlaintextOutboardFormNotAccepted {
                form: MerkleOutboardForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
            },
        ),
        (
            "BRANCH-ACCEPT-PLAN-ACQUISITION-FORM-NOT-ACCEPTED: ciphertext_locator",
            build_consumption_stage_member_declaration(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    accepted_swarm_locator_forms: Some(BTreeSet::from([
                        SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                            codec_kind: SwarmCodecKind::EvmAbi,
                        },
                    ])),
                    ..Default::default()
                },
            ),
            ConsumptionStageCompositionRefusal::SwarmLocatorFormNotAccepted {
                slot: ConsumptionInputSlot::SwarmLocator,
                form: SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::EvmAbi,
                },
            },
        ),
        (
            "BRANCH-ACCEPT-PLAN-ACQUISITION-FORM-NOT-ACCEPTED: sidecar_locator",
            build_consumption_stage_member_declaration(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    accepted_swarm_locator_forms: Some(BTreeSet::from([
                        SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                            codec_kind: SwarmCodecKind::EvmAbi,
                        },
                    ])),
                    ..Default::default()
                },
            ),
            ConsumptionStageCompositionRefusal::SwarmLocatorFormNotAccepted {
                slot: ConsumptionInputSlot::SwarmLocator,
                form: SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::EvmAbi,
                },
            },
        ),
    ];

    // Act & Assert
    for (label, decl, expected) in cases {
        let result = admit_consumption_stage_composition(&decl, &plan, &inputs);
        assert_eq!(result, Err(expected), "case failed: {label}");
    }
} // admit_refuses_unaccepted_plan_acquisition_forms_in_order

/// Covers: IC-05, EC-04, EC-06, EC-08, CR-04, CR-08, BRANCH-ACCEPT-PLAN-CRYPTO-OR-AUTHORIZATION-FORM-NOT-ACCEPTED
/// Contract: admit_consumption_stage_composition refuses unaccepted credential, envelope algebra, wrap suite, chain forms, handshake key, device key, and single-use decrypt forms in exact order.
/// Arrange: table of declarations omitting each single cryptographic or authorization form against aligned AuthorizeAttempt plans.
/// Act: invoke admit_consumption_stage_composition for each row.
/// Assert: every row returns the matching ConsumptionStageCompositionRefusal variant.
#[test]
fn admit_refuses_unaccepted_plan_crypto_and_authorization_forms_in_order() {
    // Arrange
    let default_plan =
        build_consumption_stage_plan_params(ConsumptionStagePlanParamsConstructorParamsOverrides {
            operation: Some(ConsumptionOperationKind::AuthorizeAttempt),
            ..Default::default()
        });
    let evm_mixed_keys_plan =
        build_consumption_stage_plan_params(ConsumptionStagePlanParamsConstructorParamsOverrides {
            operation: Some(ConsumptionOperationKind::AuthorizeAttempt),
            pre_decapsulation_form: Some(build_pre_decapsulation_receipt_form_descriptor(
                PreDecapsulationReceiptFormParamsOverrides {
                    chain_forms: Some(SuiteChainFormsIdentifier::Evm),
                    ..Default::default()
                },
            )),
            authorization_form: Some(build_attempt_authorization_form_descriptor(
                AttemptAuthorizationFormParamsOverrides {
                    chain_forms: Some(SuiteChainFormsIdentifier::Evm),
                    handshake_key_form: Some(
                        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                    ),
                    device_key_form: Some(
                        HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                    ),
                    ..Default::default()
                },
            )),
            quorum_policy: Some(build_quorum_view_policy(
                QuorumViewPolicyConstructorParamsOverrides {
                    require_chain_pq_proofs: Some(false),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let inputs = ConsumptionStageInputForms::AuthorizeAttempt(build_authorize_attempt_input_forms(
        AuthorizeAttemptInputFormsOverrides::default(),
    ));
    let other_su_form = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: BYTES64_ENCAPSULATED_KEY_ENCODED_BYTES,
        },
    };
    let cases = [
        (
            "BRANCH-ACCEPT-PLAN-CRYPTO-OR-AUTHORIZATION-FORM-NOT-ACCEPTED: credential_form",
            build_consumption_stage_member_declaration(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    accepted_credential_forms: Some(BTreeSet::from([
                        CredentialForm::C12MpCat3Asset,
                    ])),
                    ..Default::default()
                },
            ),
            &default_plan,
            ConsumptionStageCompositionRefusal::CredentialFormNotAccepted {
                credential_form: CredentialForm::C12MpCat5Asset,
            },
        ),
        (
            "BRANCH-ACCEPT-PLAN-CRYPTO-OR-AUTHORIZATION-FORM-NOT-ACCEPTED: envelope_algebra",
            build_consumption_stage_member_declaration(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    accepted_envelope_algebras: Some(BTreeSet::from([
                        EnvelopeAlgebraIdentifier::ModuleLweCat3,
                    ])),
                    ..Default::default()
                },
            ),
            &default_plan,
            ConsumptionStageCompositionRefusal::EnvelopeAlgebraNotAccepted {
                algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
            },
        ),
        (
            "BRANCH-ACCEPT-PLAN-CRYPTO-OR-AUTHORIZATION-FORM-NOT-ACCEPTED: wrap_suite",
            build_consumption_stage_member_declaration(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    accepted_wrap_suites: Some(BTreeSet::from([
                        SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
                    ])),
                    ..Default::default()
                },
            ),
            &default_plan,
            ConsumptionStageCompositionRefusal::WrapSuiteNotAccepted {
                wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
            },
        ),
        (
            "BRANCH-ACCEPT-PLAN-CRYPTO-OR-AUTHORIZATION-FORM-NOT-ACCEPTED: chain_forms",
            build_consumption_stage_member_declaration(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    accepted_chain_forms: Some(BTreeSet::from([SuiteChainFormsIdentifier::Evm])),
                    ..Default::default()
                },
            ),
            &default_plan,
            ConsumptionStageCompositionRefusal::ChainFormsNotAccepted {
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
            },
        ),
        (
            "BRANCH-ACCEPT-PLAN-CRYPTO-OR-AUTHORIZATION-FORM-NOT-ACCEPTED: handshake_key_form",
            build_consumption_stage_member_declaration(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    accepted_handshake_key_forms: Some(BTreeSet::from([
                        HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                    ])),
                    ..Default::default()
                },
            ),
            &default_plan,
            ConsumptionStageCompositionRefusal::HandshakeKeyFormNotAccepted {
                form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            },
        ),
        (
            "BRANCH-ACCEPT-PLAN-CRYPTO-OR-AUTHORIZATION-FORM-NOT-ACCEPTED: device_key_form",
            build_consumption_stage_member_declaration(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    accepted_handshake_key_forms: Some(BTreeSet::from([
                        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                    ])),
                    ..Default::default()
                },
            ),
            &evm_mixed_keys_plan,
            ConsumptionStageCompositionRefusal::HandshakeKeyFormNotAccepted {
                form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            },
        ),
        (
            "BRANCH-ACCEPT-PLAN-CRYPTO-OR-AUTHORIZATION-FORM-NOT-ACCEPTED: single_use_decrypt_form",
            build_consumption_stage_member_declaration(
                ConsumptionStageMemberDeclarationConstructorParamsOverrides {
                    accepted_single_use_decrypt_forms: Some(BTreeSet::from([other_su_form])),
                    ..Default::default()
                },
            ),
            &default_plan,
            ConsumptionStageCompositionRefusal::SingleUseDecryptFormNotAccepted {
                actual_form: default_plan.decrypt_form().single_use_decrypt_input_form(),
            },
        ),
    ];

    // Act & Assert
    for (label, decl, plan, expected) in cases {
        let result = admit_consumption_stage_composition(&decl, plan, &inputs);
        assert_eq!(result, Err(expected), "case failed: {label}");
    }
} // admit_refuses_unaccepted_plan_crypto_and_authorization_forms_in_order
