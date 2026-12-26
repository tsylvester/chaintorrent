//! Unit tests covering `IEnvelopePort::verify_pop` success, `ResumeByKey`, unaccepted forms, and malformed input receipts for [`super::ElgamalBls12_381ArkworksConcrete`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use envelope_port::declaration::{
    EnvelopeCrossSlotRelation, EnvelopeInputSlot, EnvelopeOperation, RecipientVerifyPopPlanParams,
    VerifiedPopFormDescriptor,
};
use envelope_port::error::{
    EnvelopeError, EnvelopeInfallibleErrorCause, EnvelopeInfallibleErrorParams,
    EnvelopeReceiptRefusalReason, EnvelopeSlotFormMismatch, EnvelopeUnconsumedSingleUseInputs,
};
use envelope_port::port::{
    EnvelopeVerifyPopInput, EnvelopeVerifyPopInvocation, EnvelopeVerifyPopOutput,
    EnvelopeVerifyPopParams, EnvelopeVerifyPopPayload, EnvelopeVerifyPopPlanParams, IEnvelopePort,
    RecipientVerifyPopInput, RecipientVerifyPopOutput,
};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdConstructorParamsOverrides,
    CompatibilitySuiteIdViewOverrides, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, arb_malformed_compatibility_suite_id, arb_malformed_principal_id,
    build_compatibility_suite_id, build_compatibility_suite_id_view, build_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
    PopStatementProductConstructorParamsOverrides, arb_malformed_envelope_public_key_product,
    build_pop_statement_product,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
    arb_malformed_handshake_key_commitment, build_handshake_key_commitment,
};

use crate::error::ElgamalBls12_381RefusalDetail;

use super::test_harness::{
    assert_member_concrete_refusal, draw_seeded_sample, generate_keypair_bundle,
    poll_future_bounded, wire_healthy_entropy_deps, wire_real_hashing_deps,
};
use super::{
    ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides,
    build_elgamal_bls12_381_arkworks_concrete,
};

// Covers: CR-04@v2, LC-08@v2, E93@v2, BRANCH-VERIFY-POP-SUCCESS@v2, BRANCH-VERIFY-POP-REFUSE-RESUME-BY-KEY@v2, BRANCH-VERIFY-POP-REFUSE-UNACCEPTED-FORM@v2
// Contract: verify_pop accepts a freshly generated Schnorr PoP without calling entropy-port, refuses ResumeByKey, and refuses unaccepted PoP statement descriptors ahead of receipt decoding.
// Arrange: healthy concrete with generated RecipientVerifyPopInput, a ResumeByKey payload, and an unaccepted SchnorrBn254Pop statement form.
// Act: invoke verify_pop on valid input, ResumeByKey, and wrong-algebra PoP form.
// Assert: valid input returns bound RecipientVerifyPopOutput with zero additional entropy draws, and both negative cases equal their exact expected ReceiptFormRefusal EnvelopeErrors.
#[test]
fn verify_pop_succeeds_and_refuses_resume_and_unaccepted_forms() {
    // Arrange
    let (entropy_deps, entropy_sub) = wire_healthy_entropy_deps(201);
    let concrete = build_elgamal_bls12_381_arkworks_concrete(
        entropy_deps,
        wire_real_hashing_deps(),
        ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides::default(),
    );
    let suite = build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides {
        view: Some(build_compatibility_suite_id_view(
            CompatibilitySuiteIdViewOverrides {
                bytes: Some([0x11_u8; BYTES64_IDENTIFIER_BYTES]),
            },
        )),
        ..CompatibilitySuiteIdConstructorParamsOverrides::default()
    });
    let principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        ..PrincipalIdConstructorParamsOverrides::default()
    });
    let signer = build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
        form_descriptor: Some(HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake),
        ..HandshakeKeyCommitmentConstructorParamsOverrides::default()
    });
    let keypair = generate_keypair_bundle(&concrete, 0x51, 0x11);
    let valid_input = RecipientVerifyPopInput {
        recipient_public_key: keypair.generated_public_key,
        pop_statement: keypair.registration_pop,
        compatibility_suite: suite,
        recipient_principal: principal,
        signer_key_commitment: signer,
    };
    let draws_before = entropy_sub.snapshot().expect("snapshot").emitted_draw_count;
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let params = EnvelopeVerifyPopParams {
        plan_params: EnvelopeVerifyPopPlanParams::RecipientDelivery(RecipientVerifyPopPlanParams {
            chain_forms: SuiteChainFormsIdentifier::Evm,
            signer_commitment_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
        }),
    };

    // Act
    let ok = poll_future_bounded(concrete.verify_pop(
        params,
        EnvelopeVerifyPopPayload {
            idempotency_key: key,
            invocation: EnvelopeVerifyPopInvocation::Fresh(
                EnvelopeVerifyPopInput::RecipientDelivery(valid_input.clone()),
            ),
        },
    ))
    .expect("verify_pop must succeed");
    let draws_after = entropy_sub.snapshot().expect("snapshot").emitted_draw_count;
    let resume_err = poll_future_bounded(concrete.verify_pop(
        params,
        EnvelopeVerifyPopPayload {
            idempotency_key: key,
            invocation: EnvelopeVerifyPopInvocation::ResumeByKey,
        },
    ))
    .expect_err("ResumeByKey must fail");
    let bn254_pop = build_pop_statement_product(PopStatementProductConstructorParamsOverrides {
        form_descriptor: Some(PopStatementFormDescriptor::SchnorrBn254Pop),
        ..PopStatementProductConstructorParamsOverrides::default()
    });
    let unaccepted_err = poll_future_bounded(concrete.verify_pop(
        params,
        EnvelopeVerifyPopPayload {
            idempotency_key: key,
            invocation: EnvelopeVerifyPopInvocation::Fresh(
                EnvelopeVerifyPopInput::RecipientDelivery(RecipientVerifyPopInput {
                    pop_statement: bn254_pop,
                    ..valid_input.clone()
                }),
            ),
        },
    ))
    .expect_err("BN254 PoP form must fail acceptance");

    // Assert
    assert_eq!(draws_before, draws_after);
    assert_eq!(
        ok,
        EnvelopeVerifyPopOutput::RecipientDelivery(RecipientVerifyPopOutput {
            verified_pop_form: VerifiedPopFormDescriptor::RecipientRegistration {
                algebra: EnvelopeAlgebraIdentifier::ElGamalBls12_381,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                signer_commitment_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            },
            recipient_public_key: valid_input.recipient_public_key,
            compatibility_suite: valid_input.compatibility_suite,
            recipient_principal: valid_input.recipient_principal,
            signer_key_commitment: valid_input.signer_key_commitment,
        })
    );
    assert_eq!(
        resume_err,
        EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal {
            cause: EnvelopeInfallibleErrorCause::ReceiptFormRefusal {
                reason: EnvelopeReceiptRefusalReason::UnsupportedKeyOnlyResume {
                    operation: EnvelopeOperation::VerifyPop,
                },
            },
            unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
        })
    );
    assert_eq!(
        unaccepted_err,
        EnvelopeError::new(EnvelopeInfallibleErrorParams::ValueRefusal {
            cause: EnvelopeInfallibleErrorCause::ReceiptFormRefusal {
                reason: EnvelopeReceiptRefusalReason::SlotFormMismatch {
                    mismatch: EnvelopeSlotFormMismatch::PopStatement(
                        PopStatementFormDescriptor::SchnorrBn254Pop,
                    ),
                    violated_relation: Some(
                        EnvelopeCrossSlotRelation::PopMatchesPublicKeyAndCommitments
                    ),
                },
            },
            unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
        })
    );
} // verify_pop_succeeds_and_refuses_resume_and_unaccepted_forms

// Covers: CR-04@v2, LC-08@v2, BRANCH-VERIFY-POP-REFUSE-INPUT-RECEIPT@v2
// Contract: verify_pop refuses malformed input receipts across compatibility_suite, recipient_principal, signer_key_commitment, and recipient_public_key with whole outer EnvelopeError and downcast ElgamalBls12_381ArkworksError InputReceiptDecode { slot } equality.
// Arrange: healthy concrete with valid verify_pop input and seeded malformed receipts for each slot.
// Act: invoke verify_pop on each malformed input slot.
// Assert: every failure matches whole outer EnvelopeError and downcast ElgamalBls12_381ArkworksError InputReceiptDecode { slot } equality.
#[test]
fn verify_pop_refuses_malformed_input_receipts() {
    // Arrange
    let (entropy_deps, _sub) = wire_healthy_entropy_deps(202);
    let concrete = build_elgamal_bls12_381_arkworks_concrete(
        entropy_deps,
        wire_real_hashing_deps(),
        ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides::default(),
    );
    let suite = build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides {
        view: Some(build_compatibility_suite_id_view(
            CompatibilitySuiteIdViewOverrides {
                bytes: Some([0x11_u8; BYTES64_IDENTIFIER_BYTES]),
            },
        )),
        ..CompatibilitySuiteIdConstructorParamsOverrides::default()
    });
    let principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        ..PrincipalIdConstructorParamsOverrides::default()
    });
    let signer = build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
        form_descriptor: Some(HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake),
        ..HandshakeKeyCommitmentConstructorParamsOverrides::default()
    });
    let keypair = generate_keypair_bundle(&concrete, 0x52, 0x11);
    let valid = RecipientVerifyPopInput {
        recipient_public_key: keypair.generated_public_key,
        pop_statement: keypair.registration_pop,
        compatibility_suite: suite,
        recipient_principal: principal,
        signer_key_commitment: signer,
    };
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let params = EnvelopeVerifyPopParams {
        plan_params: EnvelopeVerifyPopPlanParams::RecipientDelivery(RecipientVerifyPopPlanParams {
            chain_forms: SuiteChainFormsIdentifier::Evm,
            signer_commitment_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
        }),
    };
    let malformed_cases = [
        (
            EnvelopeInputSlot::CompatibilitySuite,
            RecipientVerifyPopInput {
                compatibility_suite: draw_seeded_sample(
                    arb_malformed_compatibility_suite_id(
                        valid.compatibility_suite.form_descriptor(),
                    ),
                    0x21,
                ),
                ..valid.clone()
            },
        ),
        (
            EnvelopeInputSlot::RecipientPrincipal,
            RecipientVerifyPopInput {
                recipient_principal: draw_seeded_sample(
                    arb_malformed_principal_id(PrincipalIdFormDescriptor::EvmBytes20),
                    0x22,
                ),
                ..valid.clone()
            },
        ),
        (
            EnvelopeInputSlot::SignerKeyCommitment,
            RecipientVerifyPopInput {
                signer_key_commitment: draw_seeded_sample(
                    arb_malformed_handshake_key_commitment(
                        HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                    ),
                    0x23,
                ),
                ..valid.clone()
            },
        ),
        (
            EnvelopeInputSlot::RecipientPublicKey,
            RecipientVerifyPopInput {
                recipient_public_key: draw_seeded_sample(
                    arb_malformed_envelope_public_key_product(
                        EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
                    ),
                    0x24,
                ),
                ..valid
            },
        ),
    ];

    // Act
    let results: Vec<(EnvelopeInputSlot, EnvelopeError)> = malformed_cases
        .into_iter()
        .map(|(slot, input)| {
            let err = poll_future_bounded(concrete.verify_pop(
                params,
                EnvelopeVerifyPopPayload {
                    idempotency_key: key,
                    invocation: EnvelopeVerifyPopInvocation::Fresh(
                        EnvelopeVerifyPopInput::RecipientDelivery(input),
                    ),
                },
            ))
            .expect_err("malformed verify_pop receipt must fail");
            (slot, err)
        })
        .collect();

    // Assert
    for (slot, err) in results {
        assert_member_concrete_refusal(
            &err,
            EnvelopeOperation::VerifyPop,
            ElgamalBls12_381RefusalDetail::InputReceiptDecode { slot },
            None,
        );
    }
} // verify_pop_refuses_malformed_input_receipts
