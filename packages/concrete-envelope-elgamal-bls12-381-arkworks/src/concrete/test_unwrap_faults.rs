//! Unit tests covering `IEnvelopePort::unwrap` keypair/suite/digest mismatches, inner-hashing faults, trivial recovered credentials, degenerate secret keys, and output-encoding failures for [`super::ElgamalBls12_381ArkworksConcrete`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use envelope_port::declaration::{
    EnvelopeInputSlot, EnvelopeOperation, EnvelopeOutputSlot, RecipientUnwrapPlanParams,
    RecipientWrapPlanParams,
};
use envelope_port::error::{EnvelopeError, EnvelopeUnconsumedSingleUseInputs};
use envelope_port::port::{
    EnvelopeUnwrapInput, EnvelopeUnwrapInvocation, EnvelopeUnwrapParams, EnvelopeUnwrapPayload,
    EnvelopeUnwrapPlanParams, EnvelopeWrapInput, EnvelopeWrapInvocation, EnvelopeWrapOutput,
    EnvelopeWrapParams, EnvelopeWrapPayload, EnvelopeWrapPlanParams, IEnvelopePort,
    RecipientUnwrapInput, RecipientWrapInput,
};
use hashing_port::error::{
    HashingError, HashingErrorConstructorParams, HashingErrorOrigin, HashingRecoverableDisposition,
    HashingRecoverableRefusalDetail,
};
use pairing_capability::bls12_381_arkworks::{
    Bls12_381ArkworksCapability, Bls12_381ArkworksConstructorParams,
};
use pairing_capability::pairing_trait::{
    DecodePointParams, DecodeScalarParams, DecodeScalarPayload, EncodePointParams,
    EncodedPointPayload, GroupConstantParams, GroupConstantPayload, GroupInspectPayload,
    GroupScalarMulParams, GroupScalarMulPayload, IPairingCapability, IdentityPointPolicy,
    PairingGroupIdentifier, ScalarZeroPolicy, SourceGroupEncodingFormat,
};
use pairing_protocol_capability::elgamal_envelope::ElGamalEnvelopeError;
use protocol_products::credential_forms::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES, CredentialForm, PAIRING_SCALAR_BYTES,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ParameterSetDigestConstructorParamsOverrides,
    ParameterSetDigestViewOverrides, build_parameter_set_digest, build_parameter_set_digest_view,
};
use protocol_products::envelope_and_pop_forms::{
    ElGamalBls12_381EnvelopeView, ElGamalRecipientSecretKeyView,
    EnvelopeProductConstructorParamsOverrides, EnvelopeProductFormDescriptor,
    EnvelopeProductReceiptParams, EnvelopePublicKeyFormDescriptor,
    EnvelopePublicKeyProductReceiptParams, EnvelopePublicKeyView, EnvelopeSecretKeyFormDescriptor,
    EnvelopeSecretKeyProductConstructorParamsOverrides, EnvelopeSecretKeyProductReceiptParams,
    EnvelopeSecretKeyView, EnvelopeView, build_envelope_product, build_envelope_secret_key_product,
};

use crate::error::{
    ElgamalBls12_381ArkworksError, ElgamalBls12_381ArkworksErrorCause,
    ElgamalBls12_381ArkworksErrorConstructorParams, ElgamalBls12_381RefusalDetail,
};

use super::test_harness::{
    StubHashingBehavior, assert_member_concrete_refusal, generate_keypair_bundle,
    make_bls12_381_wrap_coins, make_valid_bls12_381_credential, poll_future_bounded,
    wire_healthy_entropy_deps, wire_real_hashing_deps, wire_stub_hashing_deps,
};
use super::{
    ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides,
    build_elgamal_bls12_381_arkworks_concrete,
};

// Covers: CR-04@v2, CR-07@v2, LC-08@v2, BRANCH-UNWRAP-REFUSE-KEYPAIR-OR-CIPHERTEXT-BINDING@v2, BRANCH-UNWRAP-INNER-HASHING-FAILURE@v2, BRANCH-UNWRAP-REFUSE-GROUP-ELEMENT-OR-KEY-ALGEBRA@v2, BRANCH-UNWRAP-REFUSE-TRIVIAL-CREDENTIAL-OR-CIPHERTEXT@v2, BRANCH-UNWRAP-OUTPUT-ENCODE-FAILURE@v2
// Contract: unwrap refuses suite/recipient-digest/keypair mismatches with KeyPairMismatch, mismatched parameter_set_digest with MalformedCiphertext, propagates inner HashingError unchanged, refuses trivial recovered credential A == O with TrivialTargetElement, refuses non-canonical secret scalars with DegenerateKeyMaterial, and maps output-encode and identity-ciphertext failures cleanly.
// Arrange: healthy concrete with two distinct keypairs, wrapped envelope, swapped secret key / suite / digest, trivial ciphertext C2 == pk1^rho, non-canonical secret key, failing hashing concrete, and direct output-encode and error-mapper checks.
// Act: invoke unwrap across every fault path and invoke private unwrap helpers.
// Assert: every failure equals its exact expected outer EnvelopeError and downcast ElgamalBls12_381ArkworksError (including nested HashingError).
#[test]
fn unwrap_refuses_binding_keypair_hashing_trivial_credential_degenerate_key_and_encode() {
    // Arrange
    let (entropy_deps, _sub) = wire_healthy_entropy_deps(402);
    let concrete = build_elgamal_bls12_381_arkworks_concrete(
        entropy_deps,
        wire_real_hashing_deps(),
        ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides::default(),
    );
    let keypair_a = generate_keypair_bundle(&concrete, 0x72, 0x22);
    let keypair_b = generate_keypair_bundle(&concrete, 0x73, 0x22);
    let keypair_other_suite = generate_keypair_bundle(&concrete, 0x72, 0x99);
    let digest =
        build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default());
    let alt_digest = build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides {
        view: Some(build_parameter_set_digest_view(
            ParameterSetDigestViewOverrides {
                bytes: Some([0xCC_u8; BYTES64_IDENTIFIER_BYTES]),
            },
        )),
        ..ParameterSetDigestConstructorParamsOverrides::default()
    });
    let cred = make_valid_bls12_381_credential(
        CredentialForm::BonehBoyenBls12_381Asset,
        digest.clone(),
        3,
        5,
    );
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let EnvelopeWrapOutput::RecipientDelivery(wrap_out) = poll_future_bounded(concrete.wrap(
        EnvelopeWrapParams {
            plan_params: EnvelopeWrapPlanParams::RecipientDelivery(RecipientWrapPlanParams {
                credential_form: CredentialForm::BonehBoyenBls12_381Asset,
                commit_mode: SingleUseCommitMode::OutputEmission,
            }),
        },
        EnvelopeWrapPayload {
            idempotency_key: key,
            invocation: EnvelopeWrapInvocation::Fresh(Box::new(
                EnvelopeWrapInput::RecipientDelivery(RecipientWrapInput {
                    recipient_public_key: keypair_a.generated_public_key.clone(),
                    parameter_set_digest: digest.clone(),
                    credential_payload: cred,
                    wrap_coins: make_bls12_381_wrap_coins(
                        CredentialForm::BonehBoyenBls12_381Asset,
                        digest.clone(),
                        13,
                        17,
                    ),
                }),
            )),
        },
    ))
    .expect("wrap succeeds") else {
        panic!("expected RecipientDelivery");
    };
    let env_a = wrap_out.wrapped_envelope;
    let params = EnvelopeUnwrapParams {
        plan_params: EnvelopeUnwrapPlanParams::RecipientDelivery(RecipientUnwrapPlanParams {
            credential_form: CredentialForm::BonehBoyenBls12_381Asset,
        }),
    };

    let mismatch_inputs = [
        RecipientUnwrapInput {
            recipient_secret_key: keypair_other_suite.generated_secret_key,
            recipient_public_key: keypair_a.generated_public_key.clone(),
            parameter_set_digest: digest.clone(),
            wrapped_envelope: env_a.clone(),
        },
        RecipientUnwrapInput {
            recipient_secret_key: keypair_b.generated_secret_key.clone(),
            recipient_public_key: keypair_b.generated_public_key,
            parameter_set_digest: digest.clone(),
            wrapped_envelope: env_a.clone(),
        },
        RecipientUnwrapInput {
            recipient_secret_key: keypair_b.generated_secret_key,
            recipient_public_key: keypair_a.generated_public_key.clone(),
            parameter_set_digest: digest.clone(),
            wrapped_envelope: env_a.clone(),
        },
    ];
    let (e_deps, _) = wire_healthy_entropy_deps(403);
    let fail_hash_concrete = build_elgamal_bls12_381_arkworks_concrete(
        e_deps,
        wire_stub_hashing_deps(StubHashingBehavior::FailAllWithLeaseConflict),
        ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides::default(),
    );
    let pairing = Bls12_381ArkworksCapability::try_new(Bls12_381ArkworksConstructorParams)
        .expect("pairing init");
    let EnvelopePublicKeyView::ElGamalBls12_381Recipient(pk_view) = keypair_a
        .generated_public_key
        .decode_receipt(EnvelopePublicKeyProductReceiptParams {
            accepted_form: EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
        })
        .expect("decode pk")
    else {
        panic!("expected ElGamalBls12_381Recipient");
    };
    let EnvelopeView::BonehBoyenBls12_381AssetElGamal(env_view) = env_a
        .decode_receipt(EnvelopeProductReceiptParams {
            accepted_form: EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal,
        })
        .expect("decode env")
    else {
        panic!("expected BonehBoyenBls12_381AssetElGamal");
    };
    let pk1 = pairing
        .decode_g1(
            DecodePointParams {
                format: SourceGroupEncodingFormat::EvmPrecompile,
                identity_policy: IdentityPointPolicy::Reject,
            },
            EncodedPointPayload {
                bytes: &pk_view.pk1_g1,
            },
        )
        .expect("decode pk1");
    let g1 = pairing.g1_generator(GroupConstantParams, GroupConstantPayload);
    let mut rho_bytes = [0_u8; PAIRING_SCALAR_BYTES];
    rho_bytes[PAIRING_SCALAR_BYTES.saturating_sub(1)] = 19;
    let rho = pairing
        .decode_scalar(
            DecodeScalarParams {
                zero_policy: ScalarZeroPolicy::Reject,
            },
            DecodeScalarPayload { bytes: &rho_bytes },
        )
        .expect("rho");
    let c1_bytes: [u8; BLS12_381_EIP2537_G1_BYTES] = pairing
        .encode_g1(
            EncodePointParams {
                format: SourceGroupEncodingFormat::EvmPrecompile,
            },
            GroupInspectPayload {
                element: &pairing.g1_mul(
                    GroupScalarMulParams,
                    GroupScalarMulPayload {
                        element: &g1,
                        scalar: &rho,
                    },
                ),
            },
        )
        .bytes
        .try_into()
        .expect("128-byte G1");
    let c2_bytes: [u8; BLS12_381_EIP2537_G1_BYTES] = pairing
        .encode_g1(
            EncodePointParams {
                format: SourceGroupEncodingFormat::EvmPrecompile,
            },
            GroupInspectPayload {
                element: &pairing.g1_mul(
                    GroupScalarMulParams,
                    GroupScalarMulPayload {
                        element: &pk1,
                        scalar: &rho,
                    },
                ),
            },
        )
        .bytes
        .try_into()
        .expect("128-byte G1");
    let trivial_env = build_envelope_product(EnvelopeProductConstructorParamsOverrides {
        form_descriptor: Some(EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal),
        view: Some(EnvelopeView::BonehBoyenBls12_381AssetElGamal(
            ElGamalBls12_381EnvelopeView {
                c1_g1: c1_bytes,
                c2_g1: c2_bytes,
                ..env_view
            },
        )),
    });
    let EnvelopeSecretKeyView::ElGamalBls12_381Recipient(sk_view) = keypair_a
        .generated_secret_key
        .decode_receipt(EnvelopeSecretKeyProductReceiptParams {
            accepted_form: EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient,
        })
        .expect("decode sk")
    else {
        panic!("expected ElGamalBls12_381Recipient");
    };
    let non_canonical_sk =
        build_envelope_secret_key_product(EnvelopeSecretKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient),
            view: Some(EnvelopeSecretKeyView::ElGamalBls12_381Recipient(
                ElGamalRecipientSecretKeyView {
                    suite_id: sk_view.suite_id,
                    scalar_x: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SecretFormDescriptor::RecipientEnvelopeSecret {
                            declared_byte_length: PAIRING_SCALAR_BYTES,
                        }),
                        secret_bytes: Some(vec![0xFF_u8; PAIRING_SCALAR_BYTES]),
                    }),
                    scalar_y: sk_view.scalar_y,
                },
            )),
        });

    // Act
    let mismatch_errs: Vec<EnvelopeError> = mismatch_inputs
        .into_iter()
        .map(|mismatch_input| {
            poll_future_bounded(concrete.unwrap(
                params,
                EnvelopeUnwrapPayload {
                    idempotency_key: key,
                    invocation: EnvelopeUnwrapInvocation::Fresh(
                        EnvelopeUnwrapInput::RecipientDelivery(mismatch_input),
                    ),
                },
            ))
            .expect_err("keypair or recipient digest mismatch must fail")
        })
        .collect();
    let digest_mismatch_err = poll_future_bounded(concrete.unwrap(
        params,
        EnvelopeUnwrapPayload {
            idempotency_key: key,
            invocation: EnvelopeUnwrapInvocation::Fresh(EnvelopeUnwrapInput::RecipientDelivery(
                RecipientUnwrapInput {
                    recipient_secret_key: keypair_a.generated_secret_key.clone(),
                    recipient_public_key: keypair_a.generated_public_key.clone(),
                    parameter_set_digest: alt_digest,
                    wrapped_envelope: env_a.clone(),
                },
            )),
        },
    ))
    .expect_err("mismatched parameter_set_digest must fail");
    let hash_err = poll_future_bounded(fail_hash_concrete.unwrap(
        params,
        EnvelopeUnwrapPayload {
            idempotency_key: key,
            invocation: EnvelopeUnwrapInvocation::Fresh(EnvelopeUnwrapInput::RecipientDelivery(
                RecipientUnwrapInput {
                    recipient_secret_key: keypair_a.generated_secret_key.clone(),
                    recipient_public_key: keypair_a.generated_public_key.clone(),
                    parameter_set_digest: digest.clone(),
                    wrapped_envelope: env_a.clone(),
                },
            )),
        },
    ))
    .expect_err("inner hashing failure must propagate");
    let trivial_err = poll_future_bounded(concrete.unwrap(
        params,
        EnvelopeUnwrapPayload {
            idempotency_key: key,
            invocation: EnvelopeUnwrapInvocation::Fresh(EnvelopeUnwrapInput::RecipientDelivery(
                RecipientUnwrapInput {
                    recipient_secret_key: keypair_a.generated_secret_key,
                    recipient_public_key: keypair_a.generated_public_key.clone(),
                    parameter_set_digest: digest.clone(),
                    wrapped_envelope: trivial_env,
                },
            )),
        },
    ))
    .expect_err("A == O must fail as TrivialTargetElement");
    let degen_sk_err = poll_future_bounded(concrete.unwrap(
        params,
        EnvelopeUnwrapPayload {
            idempotency_key: key,
            invocation: EnvelopeUnwrapInvocation::Fresh(EnvelopeUnwrapInput::RecipientDelivery(
                RecipientUnwrapInput {
                    recipient_secret_key: non_canonical_sk,
                    recipient_public_key: keypair_a.generated_public_key,
                    parameter_set_digest: digest.clone(),
                    wrapped_envelope: env_a,
                },
            )),
        },
    ))
    .expect_err("non-canonical secret scalar must fail as DegenerateKeyMaterial");
    let bad_encode = super::op_unwrap::encode_unwrapped_credential(
        CredentialForm::BonehBoyenBls12_381Asset,
        digest,
        build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: BLS12_381_EIP2537_G1_BYTES,
            }),
            secret_bytes: Some(vec![0_u8; BLS12_381_EIP2537_G1_BYTES]),
        }),
        build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: BLS12_381_EIP2537_G2_BYTES,
            }),
            secret_bytes: Some(vec![0_u8; BLS12_381_EIP2537_G2_BYTES]),
        }),
    )
    .expect_err("all-zero credential points must fail OutputProductEncode");
    let identity_env_detail = super::op_unwrap::map_decode_envelope_error(
        &ElGamalEnvelopeError::IdentityEnvelopeCiphertextElement {
            group: PairingGroupIdentifier::G2,
        },
    );

    // Assert
    for err in &mismatch_errs {
        assert_member_concrete_refusal(
            err,
            EnvelopeOperation::Unwrap,
            ElgamalBls12_381RefusalDetail::KeyPairMismatch,
            None,
        );
    }
    assert_member_concrete_refusal(
        &digest_mismatch_err,
        EnvelopeOperation::Unwrap,
        ElgamalBls12_381RefusalDetail::MalformedCiphertext,
        None,
    );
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
            operation: EnvelopeOperation::Unwrap,
            cause: ElgamalBls12_381ArkworksErrorCause::Hashing(make_expected_hash()),
            unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
        });
    let expected_hash_outer =
        ElgamalBls12_381ArkworksError::new(ElgamalBls12_381ArkworksErrorConstructorParams {
            operation: EnvelopeOperation::Unwrap,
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
        &trivial_err,
        EnvelopeOperation::Unwrap,
        ElgamalBls12_381RefusalDetail::TrivialTargetElement,
        None,
    );
    assert_member_concrete_refusal(
        &degen_sk_err,
        EnvelopeOperation::Unwrap,
        ElgamalBls12_381RefusalDetail::DegenerateKeyMaterial,
        None,
    );
    assert_eq!(
        bad_encode,
        ElgamalBls12_381ArkworksError::new(ElgamalBls12_381ArkworksErrorConstructorParams {
            operation: EnvelopeOperation::Unwrap,
            cause: ElgamalBls12_381ArkworksErrorCause::ConcreteRefusal(
                ElgamalBls12_381RefusalDetail::OutputProductEncode {
                    slot: EnvelopeOutputSlot::DecryptedCredential,
                },
            ),
            unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
        })
    );
    assert_eq!(
        identity_env_detail,
        ElgamalBls12_381RefusalDetail::IdentityGroupElement {
            slot: EnvelopeInputSlot::WrappedEnvelope,
        }
    );
} // unwrap_refuses_binding_keypair_hashing_trivial_credential_degenerate_key_and_encode
