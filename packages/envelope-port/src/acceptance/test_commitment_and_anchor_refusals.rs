//! Unit tests for `envelope-port/acceptance` recipient principal, handshake signer key-commitment, and `Q17g` pairwise post-quantum anchor input-slot refusals.

use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};

use crate::declaration::{
    EnvelopeCrossSlotRelation, EnvelopeIdentifier, EnvelopeInputForms, EnvelopeInputSlot,
    EnvelopeMemberDeclarationConstructorParamsOverrides, EnvelopeOperation,
    EnvelopeStagePlanParams, PairwiseGenerateKeysInputFormsOverrides,
    PairwiseUnwrapInputFormsOverrides, PairwiseVerifyPopInputFormsOverrides,
    PairwiseWrapInputFormsOverrides, RecipientGenerateKeysInputFormsOverrides,
    RecipientVerifyPopInputFormsOverrides, RecipientVerifyPopPlanParamsOverrides,
    build_envelope_member_declaration, build_pairwise_generate_keys_input_forms,
    build_pairwise_generate_keys_plan_params, build_pairwise_unwrap_input_forms,
    build_pairwise_unwrap_plan_params, build_pairwise_verify_pop_input_forms,
    build_pairwise_verify_pop_plan_params, build_pairwise_wrap_input_forms,
    build_pairwise_wrap_plan_params, build_recipient_generate_keys_input_forms,
    build_recipient_verify_pop_input_forms, build_recipient_verify_pop_plan_params,
};

use super::{
    EnvelopeAcceptanceParamsOverrides, EnvelopeAcceptancePayloadOverrides,
    EnvelopeCompositionRefusal, accept_envelope, build_envelope_acceptance_deps,
    build_envelope_acceptance_params, build_envelope_acceptance_payload,
};

/// Covers: IC-05, LC-08, BRANCH-REFUSE-PRINCIPAL-FORM-DISAGREEMENT, BRANCH-REFUSE-SIGNER-COMMITMENT-FORM-DISAGREEMENT, BRANCH-REFUSE-NON-INITIAL-PAIRWISE-PQ-ANCHOR
/// Contract: accept_envelope checks RecipientPrincipal ahead of SignerKeyCommitment on recipient GenerateKeys/VerifyPop and checks RootPqAnchor ahead of ReaderPqAnchor on Q17g pairwise stages, refusing rotated PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87 anchors.
/// Arrange: eight-case table covering Evm/ChainPq principal disagreements, signer-commitment disagreements across RecipientGenerateKeys and RecipientVerifyPop, and RotationGuardedMlDsa87 on ReaderPqAnchor (GenerateKeys, VerifyPop, Unwrap) and RootPqAnchor ahead of ReaderPqAnchor (Wrap).
/// Act: evaluate accept_envelope across all eight commitment and anchor slot-refusal cases.
/// Assert: every case returns the exact PrincipalFormDisagreement, SignerKeyCommitmentFormDisagreement, or NonInitialPairwisePqAnchor refusal in EnvelopeInputForms field order.
#[test]
fn accept_envelope_refuses_principal_signer_commitment_and_rotated_pairwise_pq_anchors_in_slot_order()
 {
    // Arrange
    let deps = build_envelope_acceptance_deps(Default::default());
    let cases = [
        (
            "evm_generate_keys_checks_principal_ahead_of_signer_commitment",
            "BRANCH-REFUSE-PRINCIPAL-FORM-DISAGREEMENT",
            build_envelope_acceptance_params(Default::default()),
            build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
                input_forms: Some(EnvelopeInputForms::RecipientGenerateKeys(
                    build_recipient_generate_keys_input_forms(
                        RecipientGenerateKeysInputFormsOverrides {
                            recipient_principal_form: Some(
                                PrincipalIdFormDescriptor::ProtocolBytes64,
                            ),
                            signer_key_commitment_form: Some(
                                HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
                            ),
                            ..Default::default()
                        },
                    ),
                )),
            }),
            EnvelopeCompositionRefusal::PrincipalFormDisagreement {
                member: EnvelopeIdentifier::MlweCat5,
                operation: EnvelopeOperation::GenerateKeys,
                slot: EnvelopeInputSlot::RecipientPrincipal,
                relation: EnvelopeCrossSlotRelation::ChainFormsMatchesPrincipalAndHandshake,
                chain_forms: SuiteChainFormsIdentifier::Evm,
                expected_form: PrincipalIdFormDescriptor::EvmBytes20,
                actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
        ),
        (
            "pq_verify_pop_refuses_evm_bytes20_principal",
            "BRANCH-REFUSE-PRINCIPAL-FORM-DISAGREEMENT",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                plan_params: Some(EnvelopeStagePlanParams::RecipientVerifyPop(
                    build_recipient_verify_pop_plan_params(RecipientVerifyPopPlanParamsOverrides {
                        chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
                        ..Default::default()
                    }),
                )),
                ..Default::default()
            }),
            build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
                input_forms: Some(EnvelopeInputForms::RecipientVerifyPop(
                    build_recipient_verify_pop_input_forms(Default::default()),
                )),
            }),
            EnvelopeCompositionRefusal::PrincipalFormDisagreement {
                member: EnvelopeIdentifier::MlweCat5,
                operation: EnvelopeOperation::VerifyPop,
                slot: EnvelopeInputSlot::RecipientPrincipal,
                relation: EnvelopeCrossSlotRelation::ChainFormsMatchesPrincipalAndHandshake,
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                expected_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                actual_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
        ),
        (
            "generate_keys_refuses_signer_commitment_disagreement",
            "BRANCH-REFUSE-SIGNER-COMMITMENT-FORM-DISAGREEMENT",
            build_envelope_acceptance_params(Default::default()),
            build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
                input_forms: Some(EnvelopeInputForms::RecipientGenerateKeys(
                    build_recipient_generate_keys_input_forms(
                        RecipientGenerateKeysInputFormsOverrides {
                            signer_key_commitment_form: Some(
                                HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                            ),
                            ..Default::default()
                        },
                    ),
                )),
            }),
            EnvelopeCompositionRefusal::SignerKeyCommitmentFormDisagreement {
                member: EnvelopeIdentifier::MlweCat5,
                operation: EnvelopeOperation::GenerateKeys,
                slot: EnvelopeInputSlot::SignerKeyCommitment,
                relation: EnvelopeCrossSlotRelation::ChainFormsMatchesPrincipalAndHandshake,
                expected_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                actual_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            },
        ),
        (
            "verify_pop_refuses_signer_commitment_disagreement",
            "BRANCH-REFUSE-SIGNER-COMMITMENT-FORM-DISAGREEMENT",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                plan_params: Some(EnvelopeStagePlanParams::RecipientVerifyPop(
                    build_recipient_verify_pop_plan_params(Default::default()),
                )),
                ..Default::default()
            }),
            build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
                input_forms: Some(EnvelopeInputForms::RecipientVerifyPop(
                    build_recipient_verify_pop_input_forms(RecipientVerifyPopInputFormsOverrides {
                        signer_key_commitment_form: Some(
                            HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
                        ),
                        ..Default::default()
                    }),
                )),
            }),
            EnvelopeCompositionRefusal::SignerKeyCommitmentFormDisagreement {
                member: EnvelopeIdentifier::MlweCat5,
                operation: EnvelopeOperation::VerifyPop,
                slot: EnvelopeInputSlot::SignerKeyCommitment,
                relation: EnvelopeCrossSlotRelation::ChainFormsMatchesPrincipalAndHandshake,
                expected_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                actual_form: HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
            },
        ),
        (
            "pairwise_generate_keys_refuses_rotated_reader_pq_anchor",
            "BRANCH-REFUSE-NON-INITIAL-PAIRWISE-PQ-ANCHOR",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                declaration: Some(build_envelope_member_declaration(
                    EnvelopeMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(EnvelopeIdentifier::MlKem1024),
                        ..Default::default()
                    },
                )),
                plan_params: Some(EnvelopeStagePlanParams::PairwiseGenerateKeys(
                    build_pairwise_generate_keys_plan_params(Default::default()),
                )),
            }),
            build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
                input_forms: Some(EnvelopeInputForms::PairwiseGenerateKeys(
                    build_pairwise_generate_keys_input_forms(
                        PairwiseGenerateKeysInputFormsOverrides {
                            reader_pq_anchor_form: Some(
                                PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                            ),
                            ..Default::default()
                        },
                    ),
                )),
            }),
            EnvelopeCompositionRefusal::NonInitialPairwisePqAnchor {
                member: EnvelopeIdentifier::MlKem1024,
                operation: EnvelopeOperation::GenerateKeys,
                slot: EnvelopeInputSlot::ReaderPqAnchor,
                relation: EnvelopeCrossSlotRelation::PairwiseAnchorsRequireInitialMlDsa87,
                actual_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
            },
        ),
        (
            "pairwise_verify_pop_refuses_rotated_reader_pq_anchor",
            "BRANCH-REFUSE-NON-INITIAL-PAIRWISE-PQ-ANCHOR",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                declaration: Some(build_envelope_member_declaration(
                    EnvelopeMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(EnvelopeIdentifier::MlKem1024),
                        ..Default::default()
                    },
                )),
                plan_params: Some(EnvelopeStagePlanParams::PairwiseVerifyPop(
                    build_pairwise_verify_pop_plan_params(Default::default()),
                )),
            }),
            build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
                input_forms: Some(EnvelopeInputForms::PairwiseVerifyPop(
                    build_pairwise_verify_pop_input_forms(PairwiseVerifyPopInputFormsOverrides {
                        reader_pq_anchor_form: Some(
                            PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                        ),
                        ..Default::default()
                    }),
                )),
            }),
            EnvelopeCompositionRefusal::NonInitialPairwisePqAnchor {
                member: EnvelopeIdentifier::MlKem1024,
                operation: EnvelopeOperation::VerifyPop,
                slot: EnvelopeInputSlot::ReaderPqAnchor,
                relation: EnvelopeCrossSlotRelation::PairwiseAnchorsRequireInitialMlDsa87,
                actual_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
            },
        ),
        (
            "pairwise_wrap_checks_root_pq_anchor_ahead_of_reader_pq_anchor",
            "BRANCH-REFUSE-NON-INITIAL-PAIRWISE-PQ-ANCHOR",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                declaration: Some(build_envelope_member_declaration(
                    EnvelopeMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(EnvelopeIdentifier::MlKem1024),
                        ..Default::default()
                    },
                )),
                plan_params: Some(EnvelopeStagePlanParams::PairwiseWrap(
                    build_pairwise_wrap_plan_params(Default::default()),
                )),
            }),
            build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
                input_forms: Some(EnvelopeInputForms::PairwiseWrap(
                    build_pairwise_wrap_input_forms(PairwiseWrapInputFormsOverrides {
                        root_pq_anchor_form: Some(
                            PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                        ),
                        reader_pq_anchor_form: Some(
                            PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                        ),
                        ..Default::default()
                    }),
                )),
            }),
            EnvelopeCompositionRefusal::NonInitialPairwisePqAnchor {
                member: EnvelopeIdentifier::MlKem1024,
                operation: EnvelopeOperation::Wrap,
                slot: EnvelopeInputSlot::RootPqAnchor,
                relation: EnvelopeCrossSlotRelation::PairwiseAnchorsRequireInitialMlDsa87,
                actual_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
            },
        ),
        (
            "pairwise_unwrap_refuses_rotated_reader_pq_anchor_when_root_is_initial",
            "BRANCH-REFUSE-NON-INITIAL-PAIRWISE-PQ-ANCHOR",
            build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
                declaration: Some(build_envelope_member_declaration(
                    EnvelopeMemberDeclarationConstructorParamsOverrides {
                        identifier: Some(EnvelopeIdentifier::MlKem1024),
                        ..Default::default()
                    },
                )),
                plan_params: Some(EnvelopeStagePlanParams::PairwiseUnwrap(
                    build_pairwise_unwrap_plan_params(Default::default()),
                )),
            }),
            build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
                input_forms: Some(EnvelopeInputForms::PairwiseUnwrap(
                    build_pairwise_unwrap_input_forms(PairwiseUnwrapInputFormsOverrides {
                        reader_pq_anchor_form: Some(
                            PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                        ),
                        ..Default::default()
                    }),
                )),
            }),
            EnvelopeCompositionRefusal::NonInitialPairwisePqAnchor {
                member: EnvelopeIdentifier::MlKem1024,
                operation: EnvelopeOperation::Unwrap,
                slot: EnvelopeInputSlot::ReaderPqAnchor,
                relation: EnvelopeCrossSlotRelation::PairwiseAnchorsRequireInitialMlDsa87,
                actual_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
            },
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(case_name, branch_tag, params, payload, expected)| {
            (
                case_name,
                branch_tag,
                accept_envelope(&deps, params, payload),
                expected,
            )
        })
        .collect();

    // Assert
    for (case_name, branch_tag, outcome, expected) in results {
        assert_eq!(outcome, Err(expected), "{case_name} ({branch_tag})");
    }
} // accept_envelope_refuses_principal_signer_commitment_and_rotated_pairwise_pq_anchors_in_slot_order
