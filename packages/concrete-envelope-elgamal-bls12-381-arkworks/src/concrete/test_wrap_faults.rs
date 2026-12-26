//! Unit tests covering `IEnvelopePort::wrap` algebraic group/coin refusals, trivial target `C2 == O`, inner hashing faults, zero digest, and output-encode/commit failures recovering `WrapCoinsProduct` by move for [`super::ElgamalBls12_381ArkworksConcrete`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseScope};
use envelope_port::declaration::{
    EnvelopeInputSlot, EnvelopeOperation, EnvelopeOutputSlot, RecipientWrapPlanParams,
};
use envelope_port::error::EnvelopeUnconsumedSingleUseInputs;
use envelope_port::port::{
    EnvelopeWrapInput, EnvelopeWrapInvocation, EnvelopeWrapParams, EnvelopeWrapPayload,
    EnvelopeWrapPlanParams, IEnvelopePort, RecipientWrapInput,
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
    GroupScalarMulParams, GroupScalarMulPayload, GroupUnaryParams, GroupUnaryPayload,
    IPairingCapability, IdentityPointPolicy, PairingGroupIdentifier, ScalarZeroPolicy,
    SourceGroupEncodingFormat,
};
use pairing_protocol_capability::elgamal_envelope::ElGamalEnvelopeError;
use protocol_products::credential_forms::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES,
    BonehBoyenBls12_381CredentialMaterialView, CredentialForm,
    CredentialProductConstructorParamsOverrides, CredentialProductFormDescriptor, CredentialView,
    PAIRING_SCALAR_BYTES, build_credential_product,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdConstructorParamsOverrides,
    ParameterSetDigestConstructorParamsOverrides, build_compatibility_suite_id,
    build_parameter_set_digest,
};
use protocol_products::envelope_and_pop_forms::{
    ElGamalBls12_381PublicKeyView, EnvelopePublicKeyFormDescriptor,
    EnvelopePublicKeyProductConstructorParamsOverrides, EnvelopePublicKeyProductReceiptParams,
    EnvelopePublicKeyView, WrapCoinsFormDescriptor, build_envelope_public_key_product,
};

use crate::error::{
    ElgamalBls12_381ArkworksError, ElgamalBls12_381ArkworksErrorCause,
    ElgamalBls12_381ArkworksErrorConstructorParams, ElgamalBls12_381RefusalDetail,
};

use super::op_wrap_and_unwrap::EncodeWrappedEnvelopeInput;
use super::test_harness::{
    StubHashingBehavior, assert_member_concrete_refusal, assert_recovers_committable_coins,
    generate_keypair_bundle, make_bls12_381_wrap_coins, make_valid_bls12_381_credential,
    off_curve_g1_bytes, off_curve_g2_bytes, poll_future_bounded, wire_healthy_entropy_deps,
    wire_real_hashing_deps, wire_stub_hashing_deps,
};
use super::{
    ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides,
    build_elgamal_bls12_381_arkworks_concrete,
};

// Covers: CR-04@v2, CR-07@v2, LC-08@v2, BRANCH-WRAP-REFUSE-GROUP-OR-COIN-ALGEBRA-RECOVER-COINS@v2, BRANCH-WRAP-REFUSE-TRIVIAL-TARGET-RECOVER-COINS@v2, BRANCH-WRAP-INNER-HASHING-FAILURE-RECOVER-COINS@v2, BRANCH-WRAP-OUTPUT-ENCODE-OR-COMMIT-FAILURE-RECOVER-COINS@v2
// Contract: wrap returns unconsumed WrapCoinsProduct intact with whole outer EnvelopeError and downcast ElgamalBls12_381ArkworksError equality across off-curve group elements, trivial target C2 == O, inner hashing failures, all-zero recipient_public_key_digest, and output-encode/commit failures.
// Arrange: healthy concrete with generated keypair, off-curve public key, credential A = -pk1^rho canceling C2 to O, failing/zero hashing concretes, and direct output-encode/commit failure calls.
// Act: invoke wrap across each fault path and recover WrapCoinsProduct by move from each EnvelopeError.
// Assert: every failure equals its exact expected outer EnvelopeError and downcast ElgamalBls12_381ArkworksError (including nested HashingError) and returns an intact committable WrapCoinsProduct.
#[test]
fn wrap_recovers_coins_on_group_trivial_target_hashing_and_encode_commit_failures() {
    // Arrange
    let (entropy_deps, _sub) = wire_healthy_entropy_deps(302);
    let concrete = build_elgamal_bls12_381_arkworks_concrete(
        entropy_deps,
        wire_real_hashing_deps(),
        ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides::default(),
    );
    let pk = generate_keypair_bundle(&concrete, 0x62, 0x11).generated_public_key;
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let digest =
        build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default());
    let cred = make_valid_bls12_381_credential(
        CredentialForm::BonehBoyenBls12_381Asset,
        digest.clone(),
        3,
        5,
    );
    let params = EnvelopeWrapParams {
        plan_params: EnvelopeWrapPlanParams::RecipientDelivery(RecipientWrapPlanParams {
            credential_form: CredentialForm::BonehBoyenBls12_381Asset,
            commit_mode: SingleUseCommitMode::OutputEmission,
        }),
    };

    let bad_pk =
        build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient),
            view: Some(EnvelopePublicKeyView::ElGamalBls12_381Recipient(
                ElGamalBls12_381PublicKeyView {
                    suite_id: build_compatibility_suite_id(
                        CompatibilitySuiteIdConstructorParamsOverrides::default(),
                    ),
                    pk1_g1: off_curve_g1_bytes(),
                    pk2_g2: off_curve_g2_bytes(),
                },
            )),
        });
    let pairing = Bls12_381ArkworksCapability::try_new(Bls12_381ArkworksConstructorParams)
        .expect("pairing init");
    let EnvelopePublicKeyView::ElGamalBls12_381Recipient(pk_view) = pk
        .decode_receipt(EnvelopePublicKeyProductReceiptParams {
            accepted_form: EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
        })
        .expect("decode pk")
    else {
        panic!("expected ElGamalBls12_381Recipient");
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
    let mut rho_bytes = [0_u8; PAIRING_SCALAR_BYTES];
    rho_bytes[PAIRING_SCALAR_BYTES.saturating_sub(1)] = 15;
    let rho_scalar = pairing
        .decode_scalar(
            DecodeScalarParams {
                zero_policy: ScalarZeroPolicy::Reject,
            },
            DecodeScalarPayload { bytes: &rho_bytes },
        )
        .expect("rho scalar");
    let pk1_rho = pairing.g1_mul(
        GroupScalarMulParams,
        GroupScalarMulPayload {
            element: &pk1,
            scalar: &rho_scalar,
        },
    );
    let neg_pk1_rho = pairing.g1_neg(GroupUnaryParams, GroupUnaryPayload { element: &pk1_rho });
    let g2_gen = pairing.g2_generator(GroupConstantParams, GroupConstantPayload);
    let canceling_cred = build_credential_product(CredentialProductConstructorParamsOverrides {
        form_descriptor: Some(CredentialProductFormDescriptor::BonehBoyenBls12_381Asset),
        view: Some(CredentialView::BonehBoyenBls12_381Asset(
            BonehBoyenBls12_381CredentialMaterialView {
                parameter_set_digest: digest.clone(),
                point_a_g1: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::DecryptedCredential {
                        declared_byte_length: BLS12_381_EIP2537_G1_BYTES,
                    }),
                    secret_bytes: Some(
                        pairing
                            .encode_g1(
                                EncodePointParams {
                                    format: SourceGroupEncodingFormat::EvmPrecompile,
                                },
                                GroupInspectPayload {
                                    element: &neg_pk1_rho,
                                },
                            )
                            .bytes,
                    ),
                }),
                point_b_g2: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::DecryptedCredential {
                        declared_byte_length: BLS12_381_EIP2537_G2_BYTES,
                    }),
                    secret_bytes: Some(
                        pairing
                            .encode_g2(
                                EncodePointParams {
                                    format: SourceGroupEncodingFormat::EvmPrecompile,
                                },
                                GroupInspectPayload { element: &g2_gen },
                            )
                            .bytes,
                    ),
                }),
            },
        )),
    });
    let (e_deps, _) = wire_healthy_entropy_deps(303);
    let fail_hash_concrete = build_elgamal_bls12_381_arkworks_concrete(
        e_deps,
        wire_stub_hashing_deps(StubHashingBehavior::FailAllWithLeaseConflict),
        ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides::default(),
    );
    let (e_deps_zero, _) = wire_healthy_entropy_deps(304);
    let zero_hash_concrete = build_elgamal_bls12_381_arkworks_concrete(
        e_deps_zero,
        wire_stub_hashing_deps(StubHashingBehavior::EmitZeroDigest),
        ElgamalBls12_381ArkworksConcreteConstructorParamsOverrides::default(),
    );

    // Act
    let bad_pk_err = poll_future_bounded(concrete.wrap(
        params,
        EnvelopeWrapPayload {
            idempotency_key: key,
            invocation: EnvelopeWrapInvocation::Fresh(Box::new(
                EnvelopeWrapInput::RecipientDelivery(RecipientWrapInput {
                    recipient_public_key: bad_pk,
                    parameter_set_digest: digest.clone(),
                    credential_payload: cred.clone(),
                    wrap_coins: make_bls12_381_wrap_coins(
                        CredentialForm::BonehBoyenBls12_381Asset,
                        digest.clone(),
                        11,
                        13,
                    ),
                }),
            )),
        },
    ))
    .expect_err("off-curve public key must fail");
    let trivial_err = poll_future_bounded(concrete.wrap(
        params,
        EnvelopeWrapPayload {
            idempotency_key: key,
            invocation: EnvelopeWrapInvocation::Fresh(Box::new(
                EnvelopeWrapInput::RecipientDelivery(RecipientWrapInput {
                    recipient_public_key: pk.clone(),
                    parameter_set_digest: digest.clone(),
                    credential_payload: canceling_cred,
                    wrap_coins: make_bls12_381_wrap_coins(
                        CredentialForm::BonehBoyenBls12_381Asset,
                        digest.clone(),
                        15,
                        21,
                    ),
                }),
            )),
        },
    ))
    .expect_err("C2 == O must fail as TrivialTargetElement");
    let hash_err = poll_future_bounded(fail_hash_concrete.wrap(
        params,
        EnvelopeWrapPayload {
            idempotency_key: key,
            invocation: EnvelopeWrapInvocation::Fresh(Box::new(
                EnvelopeWrapInput::RecipientDelivery(RecipientWrapInput {
                    recipient_public_key: pk.clone(),
                    parameter_set_digest: digest.clone(),
                    credential_payload: cred.clone(),
                    wrap_coins: make_bls12_381_wrap_coins(
                        CredentialForm::BonehBoyenBls12_381Asset,
                        digest.clone(),
                        25,
                        27,
                    ),
                }),
            )),
        },
    ))
    .expect_err("inner hashing failure must propagate and recover coins");
    let zero_digest_err = poll_future_bounded(zero_hash_concrete.wrap(
        params,
        EnvelopeWrapPayload {
            idempotency_key: key,
            invocation: EnvelopeWrapInvocation::Fresh(Box::new(
                EnvelopeWrapInput::RecipientDelivery(RecipientWrapInput {
                    recipient_public_key: pk,
                    parameter_set_digest: digest.clone(),
                    credential_payload: cred,
                    wrap_coins: make_bls12_381_wrap_coins(
                        CredentialForm::BonehBoyenBls12_381Asset,
                        digest.clone(),
                        31,
                        33,
                    ),
                }),
            )),
        },
    ))
    .expect_err("all-zero recipient_public_key_digest must fail");
    let encode_err = *super::op_wrap_and_unwrap::encode_wrapped_envelope(
        EncodeWrappedEnvelopeInput {
            credential_form: CredentialForm::BonehBoyenBls12_381Asset,
            parameter_set_digest: digest.clone(),
            recipient_public_key_digest: [0xAA_u8; BYTES64_IDENTIFIER_BYTES],
            c1_slice: &[0_u8; 4],
            c2_slice: &[0_u8; 4],
            d1_slice: &[0_u8; 4],
            d2_slice: &[0_u8; 4],
        },
        make_bls12_381_wrap_coins(
            CredentialForm::BonehBoyenBls12_381Asset,
            digest.clone(),
            43,
            45,
        ),
    )
    .expect_err("truncated ciphertext must fail output encode");
    let commit_err = *super::op_wrap_and_unwrap::commit_wrap_coins(
        make_bls12_381_wrap_coins(
            CredentialForm::BonehBoyenBls12_381Entitlement,
            digest.clone(),
            47,
            51,
        ),
        SingleUseCommitMode::HolderAssistedGrantEmission,
    )
    .expect_err("Entitlement commit under HolderAssistedGrantEmission must fail and recover coins");
    let identity_cred_detail = super::op_wrap_and_unwrap::map_decode_credential_error(
        &ElGamalEnvelopeError::IdentityCredentialElement {
            group: PairingGroupIdentifier::G1,
        },
    );

    // Assert
    assert_member_concrete_refusal(
        &bad_pk_err,
        EnvelopeOperation::Wrap,
        ElgamalBls12_381RefusalDetail::MalformedGroupElement {
            slot: EnvelopeInputSlot::RecipientPublicKey,
        },
        Some(make_bls12_381_wrap_coins(
            CredentialForm::BonehBoyenBls12_381Asset,
            digest.clone(),
            11,
            13,
        )),
    );
    assert_recovers_committable_coins(
        bad_pk_err,
        make_bls12_381_wrap_coins(
            CredentialForm::BonehBoyenBls12_381Asset,
            digest.clone(),
            11,
            13,
        ),
        WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal,
        SingleUseScope::AssetScope,
    );
    assert_member_concrete_refusal(
        &trivial_err,
        EnvelopeOperation::Wrap,
        ElgamalBls12_381RefusalDetail::TrivialTargetElement,
        Some(make_bls12_381_wrap_coins(
            CredentialForm::BonehBoyenBls12_381Asset,
            digest.clone(),
            15,
            21,
        )),
    );
    assert_recovers_committable_coins(
        trivial_err,
        make_bls12_381_wrap_coins(
            CredentialForm::BonehBoyenBls12_381Asset,
            digest.clone(),
            15,
            21,
        ),
        WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal,
        SingleUseScope::AssetScope,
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
            operation: EnvelopeOperation::Wrap,
            cause: ElgamalBls12_381ArkworksErrorCause::Hashing(make_expected_hash()),
            unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::empty(),
        });
    let expected_hash_outer =
        ElgamalBls12_381ArkworksError::new(ElgamalBls12_381ArkworksErrorConstructorParams {
            operation: EnvelopeOperation::Wrap,
            cause: ElgamalBls12_381ArkworksErrorCause::Hashing(make_expected_hash()),
            unconsumed_single_use_inputs: EnvelopeUnconsumedSingleUseInputs::from_wrap_coins(
                make_bls12_381_wrap_coins(
                    CredentialForm::BonehBoyenBls12_381Asset,
                    digest.clone(),
                    25,
                    27,
                ),
            ),
        })
        .into_envelope_error();
    assert_eq!(hash_err, expected_hash_outer);
    assert_eq!(
        hash_err.downcast_member_source_ref::<ElgamalBls12_381ArkworksError>(),
        Some(&expected_member_hash)
    );
    assert_recovers_committable_coins(
        hash_err,
        make_bls12_381_wrap_coins(
            CredentialForm::BonehBoyenBls12_381Asset,
            digest.clone(),
            25,
            27,
        ),
        WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal,
        SingleUseScope::AssetScope,
    );
    assert_member_concrete_refusal(
        &zero_digest_err,
        EnvelopeOperation::Wrap,
        ElgamalBls12_381RefusalDetail::TrivialTargetElement,
        Some(make_bls12_381_wrap_coins(
            CredentialForm::BonehBoyenBls12_381Asset,
            digest.clone(),
            31,
            33,
        )),
    );
    assert_recovers_committable_coins(
        zero_digest_err,
        make_bls12_381_wrap_coins(
            CredentialForm::BonehBoyenBls12_381Asset,
            digest.clone(),
            31,
            33,
        ),
        WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal,
        SingleUseScope::AssetScope,
    );
    assert_member_concrete_refusal(
        &encode_err,
        EnvelopeOperation::Wrap,
        ElgamalBls12_381RefusalDetail::OutputProductEncode {
            slot: EnvelopeOutputSlot::WrappedEnvelope,
        },
        Some(make_bls12_381_wrap_coins(
            CredentialForm::BonehBoyenBls12_381Asset,
            digest.clone(),
            43,
            45,
        )),
    );
    assert_recovers_committable_coins(
        encode_err,
        make_bls12_381_wrap_coins(
            CredentialForm::BonehBoyenBls12_381Asset,
            digest.clone(),
            43,
            45,
        ),
        WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal,
        SingleUseScope::AssetScope,
    );
    assert_member_concrete_refusal(
        &commit_err,
        EnvelopeOperation::Wrap,
        ElgamalBls12_381RefusalDetail::DegenerateWrapCoins,
        Some(make_bls12_381_wrap_coins(
            CredentialForm::BonehBoyenBls12_381Entitlement,
            digest.clone(),
            47,
            51,
        )),
    );
    assert_recovers_committable_coins(
        commit_err,
        make_bls12_381_wrap_coins(
            CredentialForm::BonehBoyenBls12_381Entitlement,
            digest,
            47,
            51,
        ),
        WrapCoinsFormDescriptor::BonehBoyenBls12_381EntitlementElGamal,
        SingleUseScope::EntitlementScope,
    );
    assert_eq!(
        identity_cred_detail,
        ElgamalBls12_381RefusalDetail::IdentityGroupElement {
            slot: EnvelopeInputSlot::CredentialPayload,
        }
    );
} // wrap_recovers_coins_on_group_trivial_target_hashing_and_encode_commit_failures
