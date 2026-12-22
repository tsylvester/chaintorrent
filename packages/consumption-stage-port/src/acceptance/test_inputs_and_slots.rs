//! Unit tests for empty attempt-context form batches, attempt-context form checks, and Option C1 public decoupling in [`super`].

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::DeploymentHashCardFormDescriptor;
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, PrincipalIdFormDescriptor,
    SettlementTierIdentifier,
};
use protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleOutboardForm, MerkleRootForm,
    PlaintextRootDisclosureMode,
};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm};

use crate::declaration::{
    AttemptContextFormSummaryOverrides, ConsumptionOperationKind,
    ConsumptionStageMemberDeclarationConstructorParamsOverrides,
    ConsumptionStagePlanParamsConstructorParamsOverrides,
    PieceAcquisitionReceiptFormParamsOverrides, PreDecapsulationReceiptFormParamsOverrides,
    build_attempt_context_form_summary, build_consumption_stage_member_declaration,
    build_consumption_stage_plan_params, build_piece_acquisition_receipt_form_descriptor,
    build_pre_decapsulation_receipt_form_descriptor,
};

use super::{
    AuthorizeAttemptInputFormsOverrides, ConsumptionStageCompositionRefusal,
    ConsumptionStageInputForms, admit_consumption_stage_composition,
    build_authorize_attempt_input_forms,
};

/// Covers: EC-03, EC-04, EC-05, BRANCH-ACCEPT-EMPTY-ATTEMPT-CONTEXT-FORM-SET
/// Contract: admit_consumption_stage_composition refuses an empty AuthorizeAttemptInputForms::attempt_context_forms set with EmptyAttemptContextFormSet.
/// Arrange: default declaration, AuthorizeAttempt plan params, and AuthorizeAttemptInputForms with an empty BTreeSet.
/// Act: invoke admit_consumption_stage_composition.
/// Assert: returns Err(ConsumptionStageCompositionRefusal::EmptyAttemptContextFormSet).
#[test]
fn admit_refuses_empty_attempt_context_form_set() {
    // Arrange
    let declaration = build_consumption_stage_member_declaration(
        ConsumptionStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let plan_params =
        build_consumption_stage_plan_params(ConsumptionStagePlanParamsConstructorParamsOverrides {
            operation: Some(ConsumptionOperationKind::AuthorizeAttempt),
            ..Default::default()
        });
    let empty_inputs = ConsumptionStageInputForms::AuthorizeAttempt(
        build_authorize_attempt_input_forms(AuthorizeAttemptInputFormsOverrides {
            attempt_context_forms: Some(BTreeSet::new()),
        }),
    );

    // Act
    let result = admit_consumption_stage_composition(&declaration, &plan_params, &empty_inputs);

    // Assert
    assert_eq!(
        result,
        Err(ConsumptionStageCompositionRefusal::EmptyAttemptContextFormSet)
    );
} // admit_refuses_empty_attempt_context_form_set

/// Covers: EC-02, EC-04, EC-07, XA-06, BRANCH-ACCEPT-ATTEMPT-CONTEXT-FORM-MISMATCH, BRANCH-ACCEPT-AUTHORIZE-ATTEMPT-ADMITTED
/// Contract: admit_consumption_stage_composition validates Option C1 Public asset_root decoupling from deployment commitment_scheme, principal/entitlement widths, handshake/device key forms, interval form, and declared minimum settlement tier across all operations and ascending Ord batches.
/// Arrange: default ChainPq declaration plus Blake3Bao1k locator admission, Public/Keyed plans, and a table of mismatched AttemptContextFormSummary overrides alongside a positive Public-decoupled Blake3Bao1k case.
/// Act: invoke admit_consumption_stage_composition for each refusal row and for the positive Public-decoupled Blake3Bao1k case.
/// Assert: each refusal row returns the exact AttemptContext* refusal variant and the Public-decoupled Blake3Bao1k case returns Ok.
#[test]
fn admit_refuses_attempt_context_form_mismatches_and_preserves_option_c1_public_decoupling() {
    // Arrange
    let declaration = build_consumption_stage_member_declaration(
        ConsumptionStageMemberDeclarationConstructorParamsOverrides {
            accepted_swarm_locator_forms: Some(BTreeSet::from([
                SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::EvmAbi,
                },
                SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::EvmAbi,
                },
                SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: SwarmCodecKind::EvmAbi,
                },
                SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: SwarmCodecKind::EvmAbi,
                },
            ])),
            accepted_plaintext_outboard_forms: Some(BTreeSet::from([
                MerkleOutboardForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
                MerkleOutboardForm::PlaintextKeyed {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
                MerkleOutboardForm::PlaintextKeyed {
                    scheme_id: CommitmentSchemeId::Blake3Bao1k,
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
            ])),
            ..Default::default()
        },
    );
    let public_plan =
        build_consumption_stage_plan_params(ConsumptionStagePlanParamsConstructorParamsOverrides {
            operation: Some(ConsumptionOperationKind::AuthorizeAttempt),
            ..Default::default()
        });
    let public_blake3_plan =
        build_consumption_stage_plan_params(ConsumptionStagePlanParamsConstructorParamsOverrides {
            operation: Some(ConsumptionOperationKind::AuthorizeAttempt),
            pre_decapsulation_form: Some(build_pre_decapsulation_receipt_form_descriptor(
                PreDecapsulationReceiptFormParamsOverrides {
                    sidecar_root_form: Some(MerkleRootForm::Sidecar {
                        scheme_id: CommitmentSchemeId::Blake3Bao1k,
                        codec_kind: MerkleCodecKind::EvmAbi,
                    }),
                    ..Default::default()
                },
            )),
            acquisition_form: Some(build_piece_acquisition_receipt_form_descriptor(
                PieceAcquisitionReceiptFormParamsOverrides {
                    commitment_scheme: Some(CommitmentSchemeId::Blake3Bao1k),
                    plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Public),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let keyed_blake3_plan =
        build_consumption_stage_plan_params(ConsumptionStagePlanParamsConstructorParamsOverrides {
            operation: Some(ConsumptionOperationKind::AuthorizeAttempt),
            pre_decapsulation_form: Some(build_pre_decapsulation_receipt_form_descriptor(
                PreDecapsulationReceiptFormParamsOverrides {
                    hash_card_form: Some(
                        DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
                    ),
                    sidecar_root_form: Some(MerkleRootForm::Sidecar {
                        scheme_id: CommitmentSchemeId::Blake3Bao1k,
                        codec_kind: MerkleCodecKind::EvmAbi,
                    }),
                    ..Default::default()
                },
            )),
            acquisition_form: Some(build_piece_acquisition_receipt_form_descriptor(
                PieceAcquisitionReceiptFormParamsOverrides {
                    commitment_scheme: Some(CommitmentSchemeId::Blake3Bao1k),
                    plaintext_disclosure_mode: Some(PlaintextRootDisclosureMode::Keyed),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let public_decoupled_inputs = ConsumptionStageInputForms::AuthorizeAttempt(
        build_authorize_attempt_input_forms(AuthorizeAttemptInputFormsOverrides::default()),
    );
    let cases = [
        (
            "BRANCH-ACCEPT-ATTEMPT-CONTEXT-FORM-MISMATCH: Public rejects Blake3Bao1k asset_root",
            &public_blake3_plan,
            ConsumptionStageInputForms::AuthorizeAttempt(build_authorize_attempt_input_forms(
                AuthorizeAttemptInputFormsOverrides {
                    attempt_context_forms: Some(BTreeSet::from([
                        build_attempt_context_form_summary(AttemptContextFormSummaryOverrides {
                            asset_root_scheme: Some(CommitmentSchemeId::Blake3Bao1k),
                            interval_index_form: Some(
                                IntervalIndexFormDescriptor::UnconstrainedU64,
                            ),
                            ..Default::default()
                        }),
                    ])),
                },
            )),
            ConsumptionStageCompositionRefusal::AttemptContextAssetRootSchemeMismatch {
                expected_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                actual_scheme_id: CommitmentSchemeId::Blake3Bao1k,
            },
        ),
        (
            "BRANCH-ACCEPT-ATTEMPT-CONTEXT-FORM-MISMATCH: Keyed requires deployment commitment_scheme",
            &keyed_blake3_plan,
            ConsumptionStageInputForms::AuthorizeAttempt(build_authorize_attempt_input_forms(
                AuthorizeAttemptInputFormsOverrides::default(),
            )),
            ConsumptionStageCompositionRefusal::AttemptContextAssetRootSchemeMismatch {
                expected_scheme_id: CommitmentSchemeId::Blake3Bao1k,
                actual_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            },
        ),
        (
            "BRANCH-ACCEPT-ATTEMPT-CONTEXT-FORM-MISMATCH: entitlement_contract principal mismatch",
            &public_plan,
            ConsumptionStageInputForms::AuthorizeAttempt(build_authorize_attempt_input_forms(
                AuthorizeAttemptInputFormsOverrides {
                    attempt_context_forms: Some(BTreeSet::from([
                        build_attempt_context_form_summary(AttemptContextFormSummaryOverrides {
                            entitlement_contract_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
                            interval_index_form: Some(
                                IntervalIndexFormDescriptor::UnconstrainedU64,
                            ),
                            ..Default::default()
                        }),
                    ])),
                },
            )),
            ConsumptionStageCompositionRefusal::AttemptContextPrincipalFormMismatch {
                expected_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                actual_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
        ),
        (
            "BRANCH-ACCEPT-ATTEMPT-CONTEXT-FORM-MISMATCH: holder_identity principal mismatch",
            &public_plan,
            ConsumptionStageInputForms::AuthorizeAttempt(build_authorize_attempt_input_forms(
                AuthorizeAttemptInputFormsOverrides {
                    attempt_context_forms: Some(BTreeSet::from([
                        build_attempt_context_form_summary(AttemptContextFormSummaryOverrides {
                            holder_identity_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
                            interval_index_form: Some(
                                IntervalIndexFormDescriptor::UnconstrainedU64,
                            ),
                            ..Default::default()
                        }),
                    ])),
                },
            )),
            ConsumptionStageCompositionRefusal::AttemptContextPrincipalFormMismatch {
                expected_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                actual_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
        ),
        (
            "BRANCH-ACCEPT-ATTEMPT-CONTEXT-FORM-MISMATCH: entitlement_id mismatch",
            &public_plan,
            ConsumptionStageInputForms::AuthorizeAttempt(build_authorize_attempt_input_forms(
                AuthorizeAttemptInputFormsOverrides {
                    attempt_context_forms: Some(BTreeSet::from([
                        build_attempt_context_form_summary(AttemptContextFormSummaryOverrides {
                            entitlement_id_form: Some(EntitlementIdFormDescriptor::EvmUint256),
                            interval_index_form: Some(
                                IntervalIndexFormDescriptor::UnconstrainedU64,
                            ),
                            ..Default::default()
                        }),
                    ])),
                },
            )),
            ConsumptionStageCompositionRefusal::AttemptContextEntitlementFormMismatch {
                expected_form: EntitlementIdFormDescriptor::ProtocolBytes64,
                actual_form: EntitlementIdFormDescriptor::EvmUint256,
            },
        ),
        (
            "BRANCH-ACCEPT-ATTEMPT-CONTEXT-FORM-MISMATCH: bound_handshake_key mismatch",
            &public_plan,
            ConsumptionStageInputForms::AuthorizeAttempt(build_authorize_attempt_input_forms(
                AuthorizeAttemptInputFormsOverrides {
                    attempt_context_forms: Some(BTreeSet::from([
                        build_attempt_context_form_summary(AttemptContextFormSummaryOverrides {
                            bound_handshake_key_form: Some(
                                HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                            ),
                            interval_index_form: Some(
                                IntervalIndexFormDescriptor::UnconstrainedU64,
                            ),
                            ..Default::default()
                        }),
                    ])),
                },
            )),
            ConsumptionStageCompositionRefusal::AttemptContextHandshakeKeyFormMismatch {
                expected_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                actual_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            },
        ),
        (
            "BRANCH-ACCEPT-ATTEMPT-CONTEXT-FORM-MISMATCH: device_key_commitment mismatch",
            &public_plan,
            ConsumptionStageInputForms::AuthorizeAttempt(build_authorize_attempt_input_forms(
                AuthorizeAttemptInputFormsOverrides {
                    attempt_context_forms: Some(BTreeSet::from([
                        build_attempt_context_form_summary(AttemptContextFormSummaryOverrides {
                            device_key_commitment_form: Some(
                                HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                            ),
                            interval_index_form: Some(
                                IntervalIndexFormDescriptor::UnconstrainedU64,
                            ),
                            ..Default::default()
                        }),
                    ])),
                },
            )),
            ConsumptionStageCompositionRefusal::AttemptContextDeviceKeyFormMismatch {
                expected_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                actual_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            },
        ),
        (
            "BRANCH-ACCEPT-ATTEMPT-CONTEXT-FORM-MISMATCH: interval_index mismatch",
            &public_plan,
            ConsumptionStageInputForms::AuthorizeAttempt(build_authorize_attempt_input_forms(
                AuthorizeAttemptInputFormsOverrides {
                    attempt_context_forms: Some(BTreeSet::from([
                        build_attempt_context_form_summary(AttemptContextFormSummaryOverrides {
                            interval_index_form: Some(IntervalIndexFormDescriptor::GenesisZero),
                            ..Default::default()
                        }),
                    ])),
                },
            )),
            ConsumptionStageCompositionRefusal::AttemptContextIntervalFormMismatch {
                expected_form: IntervalIndexFormDescriptor::UnconstrainedU64,
                actual_form: IntervalIndexFormDescriptor::GenesisZero,
            },
        ),
        (
            "BRANCH-ACCEPT-ATTEMPT-CONTEXT-FORM-MISMATCH: declared_tier below minimum",
            &public_plan,
            ConsumptionStageInputForms::AuthorizeAttempt(build_authorize_attempt_input_forms(
                AuthorizeAttemptInputFormsOverrides {
                    attempt_context_forms: Some(BTreeSet::from([
                        build_attempt_context_form_summary(AttemptContextFormSummaryOverrides {
                            interval_index_form: Some(
                                IntervalIndexFormDescriptor::UnconstrainedU64,
                            ),
                            declared_tier: Some(SettlementTierIdentifier::Included),
                            ..Default::default()
                        }),
                    ])),
                },
            )),
            ConsumptionStageCompositionRefusal::AttemptContextTierBelowMinimum {
                declared_tier: SettlementTierIdentifier::Included,
                min_tier: SettlementTierIdentifier::Soft,
            },
        ),
        (
            "BRANCH-ACCEPT-ATTEMPT-CONTEXT-FORM-MISMATCH: multi-context batch reports lowest Ord failure first",
            &public_plan,
            ConsumptionStageInputForms::AuthorizeAttempt(build_authorize_attempt_input_forms(
                AuthorizeAttemptInputFormsOverrides {
                    attempt_context_forms: Some(BTreeSet::from([
                        build_attempt_context_form_summary(AttemptContextFormSummaryOverrides {
                            interval_index_form: Some(
                                IntervalIndexFormDescriptor::UnconstrainedU64,
                            ),
                            declared_tier: Some(SettlementTierIdentifier::Included),
                            ..Default::default()
                        }),
                        build_attempt_context_form_summary(AttemptContextFormSummaryOverrides {
                            entitlement_contract_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
                            interval_index_form: Some(
                                IntervalIndexFormDescriptor::UnconstrainedU64,
                            ),
                            ..Default::default()
                        }),
                    ])),
                },
            )),
            ConsumptionStageCompositionRefusal::AttemptContextPrincipalFormMismatch {
                expected_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                actual_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
        ),
    ];

    // Act & Assert
    for (label, plan, inputs, expected) in cases {
        let result = admit_consumption_stage_composition(&declaration, plan, &inputs);
        assert_eq!(result, Err(expected), "case failed: {label}");
    }
    let decoupled_admitted = admit_consumption_stage_composition(
        &declaration,
        &public_blake3_plan,
        &public_decoupled_inputs,
    );
    assert!(decoupled_admitted.is_ok());
} // admit_refuses_attempt_context_form_mismatches_and_preserves_option_c1_public_decoupling
