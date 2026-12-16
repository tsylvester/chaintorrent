//! Unit tests for `envelope-port/acceptance` recipient chain-forms and post-quantum signer commitment stage plan-parameter refusals.

use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor;

use crate::declaration::{
    EnvelopeCrossSlotRelation, EnvelopeIdentifier, EnvelopeInputForms,
    EnvelopeMemberDeclarationConstructorParamsOverrides, EnvelopeOperation, EnvelopeOutputForms,
    EnvelopeStagePlanParams, RecipientGenerateKeysInputFormsOverrides,
    RecipientGenerateKeysPlanParamsOverrides, RecipientVerifyPopInputFormsOverrides,
    RecipientVerifyPopOutputForms, RecipientVerifyPopPlanParamsOverrides,
    VerifiedPopFormDescriptor, build_envelope_member_declaration,
    build_recipient_generate_keys_input_forms, build_recipient_generate_keys_plan_params,
    build_recipient_verify_pop_input_forms, build_recipient_verify_pop_plan_params,
};

use super::{
    EnvelopeAcceptanceParamsOverrides, EnvelopeAcceptancePayloadOverrides,
    EnvelopeCompositionRefusal, accept_envelope, build_envelope_acceptance_deps,
    build_envelope_acceptance_params, build_envelope_acceptance_payload,
};

/// Covers: IC-05, LC-08, BRANCH-REFUSE-DISALLOWED-CHAIN-FORMS
/// Contract: accept_envelope refuses RecipientGenerateKeys and RecipientVerifyPop on SuiteChainFormsIdentifier::ChainPq for classical ElGamal recipient members while admitting Evm on classical ElGamal and ChainPq on post-quantum MlweCat5.
/// Arrange: ElgamalBls12_381Arkworks RecipientGenerateKeys on ChainPq, ElgamalBn254Halo2curves RecipientVerifyPop on ChainPq, ElgamalBls12_381Arkworks RecipientGenerateKeys on Evm, and MlweCat5 RecipientGenerateKeys on ChainPq.
/// Act: evaluate accept_envelope on both disallowed ChainPq stages and both admitted controls.
/// Assert: both classical ChainPq stages return Err(EnvelopeCompositionRefusal::DisallowedChainForms), while classical Evm and MlweCat5 ChainPq return Ok.
#[test]
fn accept_envelope_refuses_disallowed_chain_forms_for_classical_elgamal_on_pq_chain() {
    // Arrange
    let deps = build_envelope_acceptance_deps(Default::default());
    let pq_gen_payload = build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
        input_forms: Some(EnvelopeInputForms::RecipientGenerateKeys(
            build_recipient_generate_keys_input_forms(RecipientGenerateKeysInputFormsOverrides {
                recipient_principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                ..Default::default()
            }),
        )),
    });
    let bls_pq_gen_params = build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
        declaration: Some(build_envelope_member_declaration(
            EnvelopeMemberDeclarationConstructorParamsOverrides {
                identifier: Some(EnvelopeIdentifier::ElgamalBls12_381Arkworks),
                ..Default::default()
            },
        )),
        plan_params: Some(EnvelopeStagePlanParams::RecipientGenerateKeys(
            build_recipient_generate_keys_plan_params(RecipientGenerateKeysPlanParamsOverrides {
                chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
                ..Default::default()
            }),
        )),
    });
    let bn254_pq_verify_params =
        build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
            declaration: Some(build_envelope_member_declaration(
                EnvelopeMemberDeclarationConstructorParamsOverrides {
                    identifier: Some(EnvelopeIdentifier::ElgamalBn254Halo2curves),
                    ..Default::default()
                },
            )),
            plan_params: Some(EnvelopeStagePlanParams::RecipientVerifyPop(
                build_recipient_verify_pop_plan_params(RecipientVerifyPopPlanParamsOverrides {
                    chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
                    ..Default::default()
                }),
            )),
        });
    let bn254_pq_verify_payload =
        build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
            input_forms: Some(EnvelopeInputForms::RecipientVerifyPop(
                build_recipient_verify_pop_input_forms(RecipientVerifyPopInputFormsOverrides {
                    recipient_public_key_form: Some(
                        EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient,
                    ),
                    pop_statement_form: Some(PopStatementFormDescriptor::SchnorrBn254Pop),
                    recipient_principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                    ..Default::default()
                }),
            )),
        });
    let bls_evm_gen_params = build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
        declaration: Some(build_envelope_member_declaration(
            EnvelopeMemberDeclarationConstructorParamsOverrides {
                identifier: Some(EnvelopeIdentifier::ElgamalBls12_381Arkworks),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let cat5_pq_gen_params = build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
        plan_params: Some(EnvelopeStagePlanParams::RecipientGenerateKeys(
            build_recipient_generate_keys_plan_params(RecipientGenerateKeysPlanParamsOverrides {
                chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });

    // Act
    let bls_pq_gen = accept_envelope(&deps, bls_pq_gen_params, pq_gen_payload);
    let bn254_pq_verify = accept_envelope(&deps, bn254_pq_verify_params, bn254_pq_verify_payload);
    let bls_evm_gen = accept_envelope(
        &deps,
        bls_evm_gen_params,
        build_envelope_acceptance_payload(Default::default()),
    );
    let cat5_pq_gen = accept_envelope(&deps, cat5_pq_gen_params, pq_gen_payload);

    // Assert
    assert_eq!(
        bls_pq_gen,
        Err(EnvelopeCompositionRefusal::DisallowedChainForms {
            member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
            operation: EnvelopeOperation::GenerateKeys,
            attempted_chain_forms: SuiteChainFormsIdentifier::ChainPq,
        })
    );
    assert_eq!(
        bn254_pq_verify,
        Err(EnvelopeCompositionRefusal::DisallowedChainForms {
            member: EnvelopeIdentifier::ElgamalBn254Halo2curves,
            operation: EnvelopeOperation::VerifyPop,
            attempted_chain_forms: SuiteChainFormsIdentifier::ChainPq,
        })
    );
    assert!(bls_evm_gen.is_ok());
    assert!(cat5_pq_gen.is_ok());
} // accept_envelope_refuses_disallowed_chain_forms_for_classical_elgamal_on_pq_chain

/// Covers: IC-05, LC-08, BRANCH-REFUSE-CLASSICAL-SIGNER-ON-PQ-CHAIN
/// Contract: accept_envelope refuses LaunchStageHandshake and AnySchemeSigner handshake commitment forms on ChainPq across RecipientGenerateKeys and RecipientVerifyPop while admitting LaunchStageHandshake on Evm.
/// Arrange: MlweCat5 RecipientGenerateKeys on ChainPq with LaunchStageHandshake, DualMlweElgamalBls12_381 RecipientVerifyPop on ChainPq with AnySchemeSigner, and MlweCat5 RecipientVerifyPop on Evm with LaunchStageHandshake.
/// Act: evaluate accept_envelope on both ChainPq classical-inclusive signer stages and the Evm control.
/// Assert: both ChainPq stages return Err(EnvelopeCompositionRefusal::ClassicalSignerCommitmentOnPostQuantumChain), while the Evm control returns Ok(RecipientVerifyPop).
#[test]
fn accept_envelope_refuses_classical_signer_commitment_forms_on_post_quantum_chain() {
    // Arrange
    let deps = build_envelope_acceptance_deps(Default::default());
    let launch_pq_gen_params =
        build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
            plan_params: Some(EnvelopeStagePlanParams::RecipientGenerateKeys(
                build_recipient_generate_keys_plan_params(
                    RecipientGenerateKeysPlanParamsOverrides {
                        chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
                        signer_commitment_form: Some(
                            HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                        ),
                    },
                ),
            )),
            ..Default::default()
        });
    let launch_pq_gen_payload =
        build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
            input_forms: Some(EnvelopeInputForms::RecipientGenerateKeys(
                build_recipient_generate_keys_input_forms(
                    RecipientGenerateKeysInputFormsOverrides {
                        recipient_principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                        signer_key_commitment_form: Some(
                            HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                        ),
                        ..Default::default()
                    },
                ),
            )),
        });
    let any_pq_verify_params =
        build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
            declaration: Some(build_envelope_member_declaration(
                EnvelopeMemberDeclarationConstructorParamsOverrides {
                    identifier: Some(EnvelopeIdentifier::DualMlweElgamalBls12_381),
                    ..Default::default()
                },
            )),
            plan_params: Some(EnvelopeStagePlanParams::RecipientVerifyPop(
                build_recipient_verify_pop_plan_params(RecipientVerifyPopPlanParamsOverrides {
                    chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
                    signer_commitment_form: Some(
                        HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
                    ),
                }),
            )),
        });
    let any_pq_verify_payload =
        build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
            input_forms: Some(EnvelopeInputForms::RecipientVerifyPop(
                build_recipient_verify_pop_input_forms(RecipientVerifyPopInputFormsOverrides {
                    recipient_public_key_form: Some(
                        EnvelopePublicKeyFormDescriptor::AlternativeDDualRecipient,
                    ),
                    pop_statement_form: Some(PopStatementFormDescriptor::AlternativeDDualPop),
                    recipient_principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                    signer_key_commitment_form: Some(
                        HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
                    ),
                    ..Default::default()
                }),
            )),
        });
    let evm_launch_verify_params =
        build_envelope_acceptance_params(EnvelopeAcceptanceParamsOverrides {
            plan_params: Some(EnvelopeStagePlanParams::RecipientVerifyPop(
                build_recipient_verify_pop_plan_params(RecipientVerifyPopPlanParamsOverrides {
                    signer_commitment_form: Some(
                        HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                    ),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        });
    let evm_launch_verify_payload =
        build_envelope_acceptance_payload(EnvelopeAcceptancePayloadOverrides {
            input_forms: Some(EnvelopeInputForms::RecipientVerifyPop(
                build_recipient_verify_pop_input_forms(RecipientVerifyPopInputFormsOverrides {
                    signer_key_commitment_form: Some(
                        HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                    ),
                    ..Default::default()
                }),
            )),
        });

    // Act
    let launch_pq_gen = accept_envelope(&deps, launch_pq_gen_params, launch_pq_gen_payload);
    let any_pq_verify = accept_envelope(&deps, any_pq_verify_params, any_pq_verify_payload);
    let evm_launch_verify =
        accept_envelope(&deps, evm_launch_verify_params, evm_launch_verify_payload);

    // Assert
    assert_eq!(
        launch_pq_gen,
        Err(
            EnvelopeCompositionRefusal::ClassicalSignerCommitmentOnPostQuantumChain {
                member: EnvelopeIdentifier::MlweCat5,
                operation: EnvelopeOperation::GenerateKeys,
                relation: EnvelopeCrossSlotRelation::ChainFormsMatchesPrincipalAndHandshake,
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                attempted_signer_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            }
        )
    );
    assert_eq!(
        any_pq_verify,
        Err(
            EnvelopeCompositionRefusal::ClassicalSignerCommitmentOnPostQuantumChain {
                member: EnvelopeIdentifier::DualMlweElgamalBls12_381,
                operation: EnvelopeOperation::VerifyPop,
                relation: EnvelopeCrossSlotRelation::ChainFormsMatchesPrincipalAndHandshake,
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                attempted_signer_form: HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
            }
        )
    );
    assert_eq!(
        evm_launch_verify,
        Ok(EnvelopeOutputForms::RecipientVerifyPop(
            RecipientVerifyPopOutputForms {
                verified_pop_form: VerifiedPopFormDescriptor::RecipientRegistration {
                    algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
                    principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                    signer_commitment_form:
                        HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                },
            }
        ))
    );
} // accept_envelope_refuses_classical_signer_commitment_forms_on_post_quantum_chain
