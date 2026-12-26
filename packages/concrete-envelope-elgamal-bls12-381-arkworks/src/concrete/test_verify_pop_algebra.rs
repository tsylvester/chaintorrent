//! Unit tests covering `IEnvelopePort::verify_pop` registration-binding swaps, inner-hashing faults, off-curve/identity group element refusals, mutated Schnorr responses, and `ScalarHash` mapping for [`super::ElgamalBls12_381ArkworksConcrete`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use envelope_port::declaration::{
    EnvelopeInputSlot, EnvelopeOperation, RecipientVerifyPopPlanParams,
};
use envelope_port::error::{EnvelopeError, EnvelopeUnconsumedSingleUseInputs};
use envelope_port::port::{
    EnvelopeVerifyPopInput, EnvelopeVerifyPopInvocation, EnvelopeVerifyPopParams,
    EnvelopeVerifyPopPayload, EnvelopeVerifyPopPlanParams, IEnvelopePort, RecipientVerifyPopInput,
};
use hash_to_scalar_capability::scalar_hash_trait::ScalarHashError;
use hashing_port::error::{
    HashingError, HashingErrorConstructorParams, HashingErrorOrigin, HashingRecoverableDisposition,
    HashingRecoverableRefusalDetail,
};
use pairing_capability::pairing_trait::PairingGroupIdentifier;
use pairing_protocol_capability::elgamal_envelope::ElGamalEnvelopeError;
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdConstructorParamsOverrides,
    CompatibilitySuiteIdViewOverrides, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    build_compatibility_suite_id, build_compatibility_suite_id_view, build_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    ElGamalBls12_381PublicKeyView, EnvelopePublicKeyFormDescriptor,
    EnvelopePublicKeyProductConstructorParamsOverrides, EnvelopePublicKeyView,
    PopStatementFormDescriptor, PopStatementProductConstructorParamsOverrides,
    PopStatementProductReceiptParams, PopStatementView, SchnorrBls12_381PopStatementView,
    build_envelope_public_key_product, build_pop_statement_product,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
    HandshakeKeyCommitmentViewOverrides, build_handshake_key_commitment,
    build_handshake_key_commitment_view,
};

use crate::error::{
    ElgamalBls12_381ArkworksError, ElgamalBls12_381ArkworksErrorCause,
    ElgamalBls12_381ArkworksErrorConstructorParams, ElgamalBls12_381RefusalDetail,
};

use super::test_harness::{
    StubHashingBehavior, assert_member_concrete_refusal, generate_keypair_bundle,
    off_curve_g1_bytes, off_curve_g2_bytes, poll_future_bounded, wire_healthy_entropy_deps,
    wire_real_hashing_deps, wire_stub_hashing_deps,
};
use super::{
    ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides,
    build_elgamal_bls12_381_arkworks_concrete,
};

// Covers: CR-04@v2, LC-08@v2, BRANCH-VERIFY-POP-REFUSE-REGISTRATION-BINDING-MISMATCH@v2, BRANCH-VERIFY-POP-INNER-HASHING-FAILURE@v2, BRANCH-VERIFY-POP-REFUSE-GROUP-ELEMENT-OR-IDENTITY@v2, BRANCH-VERIFY-POP-REFUSE-INVALID-SCHNORR-OR-HASH-TO-SCALAR@v2
// Contract: verify_pop refuses swapped suite/principal/signer bindings with InvalidSchnorrPop, propagates inner HashingError unchanged, refuses off-curve public-key and PoP points with MalformedGroupElement { slot }, refuses mutated Schnorr responses and digest mismatches with InvalidSchnorrPop, and maps IdentityGroupElement and ScalarHash cleanly.
// Arrange: healthy concrete with valid verify_pop bundle, swapped suite/principal/signer values, failing-hashing concrete, off-curve public key and PoP commitment, mutated s1 and public_key_digest, and direct error-mapper calls.
// Act: invoke verify_pop across each refusal case and invoke private verify_pop error mappers on identity and ScalarHash errors.
// Assert: every failure equals its exact expected outer EnvelopeError and downcast ElgamalBls12_381ArkworksError (including nested HashingError).
#[test]
fn verify_pop_refuses_binding_swaps_hashing_faults_off_curve_and_invalid_schnorr() {
    // Arrange
    let (entropy_deps, _sub) = wire_healthy_entropy_deps(204);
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
    let keypair = generate_keypair_bundle(&concrete, 0x53, 0x11);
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
    let PopStatementView::SchnorrBls12_381Pop(valid_pop_view) = valid
        .pop_statement
        .decode_receipt(PopStatementProductReceiptParams {
            accepted_form: PopStatementFormDescriptor::SchnorrBls12_381Pop,
        })
        .expect("decode valid PoP")
    else {
        panic!("expected SchnorrBls12_381Pop");
    };

    let alt_suite = build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides {
        view: Some(build_compatibility_suite_id_view(
            CompatibilitySuiteIdViewOverrides {
                bytes: Some([0x99_u8; BYTES64_IDENTIFIER_BYTES]),
            },
        )),
        ..CompatibilitySuiteIdConstructorParamsOverrides::default()
    });
    let alt_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0x88_u8; EVM_PRINCIPAL_ID_BYTES],
        })),
    });
    let alt_signer =
        build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake),
            view: Some(build_handshake_key_commitment_view(
                HandshakeKeyCommitmentViewOverrides {
                    commitment: Some([0x77_u8; BYTES64_IDENTIFIER_BYTES]),
                    ..HandshakeKeyCommitmentViewOverrides::default()
                },
            )),
        });
    let swapped_inputs = [
        RecipientVerifyPopInput {
            compatibility_suite: alt_suite,
            ..valid.clone()
        },
        RecipientVerifyPopInput {
            recipient_principal: alt_principal,
            ..valid.clone()
        },
        RecipientVerifyPopInput {
            signer_key_commitment: alt_signer,
            ..valid.clone()
        },
    ];
    let (e_deps, _) = wire_healthy_entropy_deps(205);
    let fail_hash_concrete = build_elgamal_bls12_381_arkworks_concrete(
        e_deps,
        wire_stub_hashing_deps(StubHashingBehavior::FailAllWithLeaseConflict),
        ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides::default(),
    );
    let off_curve_pk =
        build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient),
            view: Some(EnvelopePublicKeyView::ElGamalBls12_381Recipient(
                ElGamalBls12_381PublicKeyView {
                    suite_id: valid.compatibility_suite.clone(),
                    pk1_g1: off_curve_g1_bytes(),
                    pk2_g2: off_curve_g2_bytes(),
                },
            )),
        });
    let off_curve_pop =
        build_pop_statement_product(PopStatementProductConstructorParamsOverrides {
            form_descriptor: Some(PopStatementFormDescriptor::SchnorrBls12_381Pop),
            view: Some(PopStatementView::SchnorrBls12_381Pop(
                SchnorrBls12_381PopStatementView {
                    commitment_r1_g1: off_curve_g1_bytes(),
                    ..valid_pop_view.clone()
                },
            )),
        });
    let mut bad_s1 = valid_pop_view.response_s1;
    bad_s1[31] ^= 0x01;
    let mutated_s1_pop =
        build_pop_statement_product(PopStatementProductConstructorParamsOverrides {
            form_descriptor: Some(PopStatementFormDescriptor::SchnorrBls12_381Pop),
            view: Some(PopStatementView::SchnorrBls12_381Pop(
                SchnorrBls12_381PopStatementView {
                    response_s1: bad_s1,
                    ..valid_pop_view.clone()
                },
            )),
        });
    let mut bad_digest = valid_pop_view.public_key_digest;
    bad_digest[0] ^= 0xFF;
    let mutated_digest_pop =
        build_pop_statement_product(PopStatementProductConstructorParamsOverrides {
            form_descriptor: Some(PopStatementFormDescriptor::SchnorrBls12_381Pop),
            view: Some(PopStatementView::SchnorrBls12_381Pop(
                SchnorrBls12_381PopStatementView {
                    public_key_digest: bad_digest,
                    ..valid_pop_view
                },
            )),
        });

    // Act
    let swapped_errs: Vec<EnvelopeError> = swapped_inputs
        .into_iter()
        .map(|swapped| {
            poll_future_bounded(concrete.verify_pop(
                params,
                EnvelopeVerifyPopPayload {
                    idempotency_key: key,
                    invocation: EnvelopeVerifyPopInvocation::Fresh(
                        EnvelopeVerifyPopInput::RecipientDelivery(swapped),
                    ),
                },
            ))
            .expect_err("swapped registration binding must fail")
        })
        .collect();
    let hash_err = poll_future_bounded(fail_hash_concrete.verify_pop(
        params,
        EnvelopeVerifyPopPayload {
            idempotency_key: key,
            invocation: EnvelopeVerifyPopInvocation::Fresh(
                EnvelopeVerifyPopInput::RecipientDelivery(valid.clone()),
            ),
        },
    ))
    .expect_err("inner hashing failure must propagate");
    let pk_err = poll_future_bounded(concrete.verify_pop(
        params,
        EnvelopeVerifyPopPayload {
            idempotency_key: key,
            invocation: EnvelopeVerifyPopInvocation::Fresh(
                EnvelopeVerifyPopInput::RecipientDelivery(RecipientVerifyPopInput {
                    recipient_public_key: off_curve_pk,
                    ..valid.clone()
                }),
            ),
        },
    ))
    .expect_err("off-curve public key must fail");
    let pop_group_err = poll_future_bounded(concrete.verify_pop(
        params,
        EnvelopeVerifyPopPayload {
            idempotency_key: key,
            invocation: EnvelopeVerifyPopInvocation::Fresh(
                EnvelopeVerifyPopInput::RecipientDelivery(RecipientVerifyPopInput {
                    pop_statement: off_curve_pop,
                    ..valid.clone()
                }),
            ),
        },
    ))
    .expect_err("off-curve PoP commitment must fail");
    let mutated_errs: Vec<EnvelopeError> = [mutated_s1_pop, mutated_digest_pop]
        .into_iter()
        .map(|mutated_pop| {
            poll_future_bounded(concrete.verify_pop(
                params,
                EnvelopeVerifyPopPayload {
                    idempotency_key: key,
                    invocation: EnvelopeVerifyPopInvocation::Fresh(
                        EnvelopeVerifyPopInput::RecipientDelivery(RecipientVerifyPopInput {
                            pop_statement: mutated_pop,
                            ..valid.clone()
                        }),
                    ),
                },
            ))
            .expect_err("mutated Schnorr PoP must fail")
        })
        .collect();
    let id_pk_detail = super::op_verify_pop::map_decode_pk_error(
        &ElGamalEnvelopeError::IdentityPublicKeyElement {
            group: PairingGroupIdentifier::G1,
        },
    );
    let id_pop_detail = super::op_verify_pop::map_decode_pop_error(
        &ElGamalEnvelopeError::IdentityPopCommitmentElement {
            group: PairingGroupIdentifier::G2,
        },
    );
    let scalar_hash_detail =
        super::op_verify_pop::map_verify_pop_error(&ElGamalEnvelopeError::ScalarHash(
            ScalarHashError::UnknownAlgorithmWireCode { wire_code: 0 },
        ));

    // Assert
    for err in &swapped_errs {
        assert_member_concrete_refusal(
            err,
            EnvelopeOperation::VerifyPop,
            ElgamalBls12_381RefusalDetail::InvalidSchnorrPop,
            None,
        );
    }
    let make_expected_hash = || {
        HashingError::new(HashingErrorConstructorParams {
            origin: HashingErrorOrigin::PreEffectRefusal {
                disposition: HashingRecoverableDisposition::ValueRefusal,
                detail: HashingRecoverableRefusalDetail::LiveLeaseConflict,
                unconsumed_single_use_inputs: Vec::new(),
            },
        })
    };
    let expected_member_hash =
        ElgamalBls12_381ArkworksError::new(ElgamalBls12_381ArkworksErrorConstructorParams {
            operation: EnvelopeOperation::VerifyPop,
            cause: ElgamalBls12_381ArkworksErrorCause::Hashing(make_expected_hash()),
            unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
        });
    let expected_hash_outer =
        ElgamalBls12_381ArkworksError::new(ElgamalBls12_381ArkworksErrorConstructorParams {
            operation: EnvelopeOperation::VerifyPop,
            cause: ElgamalBls12_381ArkworksErrorCause::Hashing(make_expected_hash()),
            unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
        })
        .into_envelope_error();
    assert_eq!(hash_err, expected_hash_outer);
    assert_eq!(
        hash_err.downcast_member_source_ref::<ElgamalBls12_381ArkworksError>(),
        Some(&expected_member_hash)
    );
    assert_member_concrete_refusal(
        &pk_err,
        EnvelopeOperation::VerifyPop,
        ElgamalBls12_381RefusalDetail::MalformedGroupElement {
            slot: EnvelopeInputSlot::RecipientPublicKey,
        },
        None,
    );
    assert_member_concrete_refusal(
        &pop_group_err,
        EnvelopeOperation::VerifyPop,
        ElgamalBls12_381RefusalDetail::MalformedGroupElement {
            slot: EnvelopeInputSlot::PopStatement,
        },
        None,
    );
    for err in &mutated_errs {
        assert_member_concrete_refusal(
            err,
            EnvelopeOperation::VerifyPop,
            ElgamalBls12_381RefusalDetail::InvalidSchnorrPop,
            None,
        );
    }
    assert_eq!(
        id_pk_detail,
        ElgamalBls12_381RefusalDetail::IdentityGroupElement {
            slot: EnvelopeInputSlot::RecipientPublicKey,
        }
    );
    assert_eq!(
        id_pop_detail,
        ElgamalBls12_381RefusalDetail::IdentityGroupElement {
            slot: EnvelopeInputSlot::PopStatement,
        }
    );
    assert_eq!(
        scalar_hash_detail,
        ElgamalBls12_381RefusalDetail::HashToScalarFailed
    );
} // verify_pop_refuses_binding_swaps_hashing_faults_off_curve_and_invalid_schnorr
