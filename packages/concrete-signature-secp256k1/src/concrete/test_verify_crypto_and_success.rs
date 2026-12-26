//! Unit tests covering cryptographic `<Secp256k1Concrete as ISignaturePort>::verify` branches (invalid signature encoding, high-`s` malleability refusal, cryptographic rejection, verification-product construction failure, and multi-width / multi-form / `65`-byte trailer success) (`CR-03`, `IW-07`, `LC-13`, `X33`).

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::intent_and_voucher_forms::{
    IntentNonceConstructorParamsOverrides, VoucherNonceConstructorParamsOverrides,
    build_intent_nonce, build_voucher_nonce,
};
use signature_port::declaration::{
    DigitalSignatureConstructorParamsOverrides, DigitalSignatureFormDescriptor,
    DigitalSignatureReceiptParams, DigitalSignatureViewOverrides, SignatureContextPolicy,
    SignatureDeclarationError, SignatureLayerRole, SignatureMessageConstructorParamsOverrides,
    SignatureMessageFormDescriptor, SignatureMessageViewOverrides, SignatureOperationKind,
    SignatureReplayBinding, SignatureStagePlanParamsInputOverrides,
    SignatureVerificationConstructorParamsOverrides, SignatureVerificationReceiptParams,
    SignatureVerificationViewOverrides, SigningKeyConstructorParamsOverrides,
    SigningKeyViewOverrides, SigningMaterialSlot, VerifyingKeyConstructorParamsOverrides,
    VerifyingKeyViewOverrides, build_digital_signature_product, build_digital_signature_view,
    build_signature_message_product, build_signature_message_view,
    build_signature_stage_plan_params, build_signature_verification_constructor_params,
    build_signature_verification_view, build_signing_key_product, build_signing_key_view,
    build_verifying_key_product, build_verifying_key_view,
};
use signature_port::error::{
    SignatureDisposition, SignatureError, SignatureErrorClassification,
    SignatureErrorParamsOverrides, SignatureVerifyCause, build_signature_error_params,
};
use signature_port::port::{
    ISignaturePort, SignatureSignInputOverrides, SignatureSignParamsOverrides,
    SignatureSignPayloadOverrides, SignatureVerifyInputOverrides, SignatureVerifyParamsOverrides,
    SignatureVerifyPayloadOverrides, build_signature_sign_input, build_signature_sign_params,
    build_signature_sign_payload, build_signature_verify_input, build_signature_verify_params,
    build_signature_verify_payload,
};

use crate::concrete::test::{Secp256k1TestKeypair, negate_s_mod_n, poll_ready};
use crate::concrete::{
    SECP256K1_ADMITTED_SIGNATURE_TRAILER_BYTES, Secp256k1Concrete, Secp256k1ConcreteOverrides,
    build_secp256k1_concrete,
};
use crate::declaration::{
    SECP256K1_EMITTED_VERIFICATION_FORM, SECP256K1_MEMBER_IDENTIFIER, SECP256K1_SCHEME_ID,
    SECP256K1_SIGNATURE_BYTE_MAX, SECP256K1_SIGNATURE_BYTE_MIN,
};
use crate::error::{
    Secp256k1Error, Secp256k1ErrorClassification, Secp256k1ErrorOverrides, Secp256k1VerifyReason,
    build_secp256k1_error,
};

/// Covers: CR-03@v2, X33, BRANCH-VERIFY-INVALID-SIGNATURE-HIGH-S-OR-CRYPTO-REJECTED@v2
/// Contract: verify refuses zero/out-of-range r/s and non-admitted 65-byte trailers with InvalidSignatureEncoding, refuses malleable high-s (s > n / 2) signatures with NonCanonicalHighSSignature, and refuses cryptographically invalid bit-flipped signatures with VerificationRejected.
/// Arrange: valid signed BaseChainEip712DigestIntent fixture, plus mutated signature bytes for zero r, invalid 65B trailer byte 29, exact malleable high-s (r || (n - s)), and bit-flipped r.
/// Act: invoke ISignaturePort::verify on each mutated signature.
/// Assert: each error equals the exact expected outer SignatureError (ValueRefusal Verify) and downcast Secp256k1Error equals InvalidSignatureEncoding { actual_bytes: 64 | 65 }, NonCanonicalHighSSignature, and VerificationRejected with Error::source None.
#[test]
fn verify_refuses_invalid_signature_encoding_high_s_and_crypto_rejection() {
    // Arrange
    let concrete = build_secp256k1_concrete(Secp256k1ConcreteOverrides::default());
    let keypair = Secp256k1TestKeypair::from_scalar([0x26_u8; 32]);
    let msg = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
        form_descriptor: Some(SignatureMessageFormDescriptor::BaseChainEip712DigestIntent),
        ..SignatureMessageConstructorParamsOverrides::default()
    });
    let vk = build_verifying_key_product(VerifyingKeyConstructorParamsOverrides {
        view: Some(build_verifying_key_view(VerifyingKeyViewOverrides {
            scheme_id: Some(SECP256K1_SCHEME_ID),
            key_commitment: Some(keypair.compressed_commitment),
            public_key_bytes: Some(keypair.compressed_pk.clone()),
            ..VerifyingKeyViewOverrides::default()
        })),
        ..VerifyingKeyConstructorParamsOverrides::default()
    });
    let valid_sig = poll_ready(concrete.sign(
        build_signature_sign_params(SignatureSignParamsOverrides {
            plan_params: Some(build_signature_stage_plan_params(
                SignatureStagePlanParamsInputOverrides {
                    layer_role: Some(SignatureLayerRole::BaseChainAccountAndIntent),
                    context_policy: Some(SignatureContextPolicy::EmptyExternalStandard),
                    ..SignatureStagePlanParamsInputOverrides::default()
                },
            )),
        }),
        build_signature_sign_payload(SignatureSignPayloadOverrides {
            input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                signing_material: Some(SigningMaterialSlot::Persistent(build_signing_key_product(
                    SigningKeyConstructorParamsOverrides {
                        view: Some(build_signing_key_view(SigningKeyViewOverrides {
                            scheme_id: Some(SECP256K1_SCHEME_ID),
                            public_key_commitment: Some(keypair.compressed_commitment),
                            signing_key_material: Some(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    secret_bytes: Some(keypair.scalar_bytes.to_vec()),
                                    ..SecretWrapperConstructorParamsOverrides::default()
                                },
                            )),
                            ..SigningKeyViewOverrides::default()
                        })),
                        ..SigningKeyConstructorParamsOverrides::default()
                    },
                ))),
                message: Some(msg.clone()),
            })),
            ..SignatureSignPayloadOverrides::default()
        }),
    ))
    .expect("valid sig");
    let base_view = valid_sig
        .decode_receipt(DigitalSignatureReceiptParams {
            accepted_form: DigitalSignatureFormDescriptor::Secp256k1,
        })
        .expect("decode valid sig");

    let mut zero_r = base_view.signature_bytes.clone();
    zero_r[..32].fill(0_u8);

    let mut bad_trailer_65 = base_view.signature_bytes.clone();
    bad_trailer_65.push(29_u8);

    let mut high_s_bytes = base_view.signature_bytes.clone();
    let negated_s = negate_s_mod_n(&base_view.signature_bytes[32..64]);
    high_s_bytes[32..64].copy_from_slice(&negated_s);

    let mut bit_flipped = base_view.signature_bytes;
    bit_flipped[0] ^= 0x01_u8;

    let verify_params = build_signature_verify_params(SignatureVerifyParamsOverrides {
        plan_params: Some(build_signature_stage_plan_params(
            SignatureStagePlanParamsInputOverrides {
                operation: Some(SignatureOperationKind::Verify),
                layer_role: Some(SignatureLayerRole::BaseChainAccountAndIntent),
                context_policy: Some(SignatureContextPolicy::EmptyExternalStandard),
                ..SignatureStagePlanParamsInputOverrides::default()
            },
        )),
    });

    // Act
    let mut outcomes = Vec::new();
    for (sig_bytes, expected_reason) in [
        (
            zero_r,
            Secp256k1VerifyReason::InvalidSignatureEncoding {
                actual_bytes: SECP256K1_SIGNATURE_BYTE_MIN,
            },
        ),
        (
            bad_trailer_65,
            Secp256k1VerifyReason::InvalidSignatureEncoding {
                actual_bytes: SECP256K1_SIGNATURE_BYTE_MAX,
            },
        ),
        (
            high_s_bytes,
            Secp256k1VerifyReason::NonCanonicalHighSSignature,
        ),
        (bit_flipped, Secp256k1VerifyReason::VerificationRejected),
    ] {
        let mutated_sig =
            build_digital_signature_product(DigitalSignatureConstructorParamsOverrides {
                view: Some(build_digital_signature_view(
                    DigitalSignatureViewOverrides {
                        scheme_id: Some(SECP256K1_SCHEME_ID),
                        context_policy: Some(SignatureContextPolicy::EmptyExternalStandard),
                        signer_key_commitment: Some(keypair.compressed_commitment),
                        signature_bytes: Some(sig_bytes),
                        ..DigitalSignatureViewOverrides::default()
                    },
                )),
                ..DigitalSignatureConstructorParamsOverrides::default()
            });
        let err = poll_ready(concrete.verify(
            verify_params.clone(),
            build_signature_verify_payload(SignatureVerifyPayloadOverrides {
                input: Some(build_signature_verify_input(
                    SignatureVerifyInputOverrides {
                        verifying_key: Some(vk.clone()),
                        message: Some(msg.clone()),
                        signature: Some(mutated_sig),
                    },
                )),
                ..SignatureVerifyPayloadOverrides::default()
            }),
        ))
        .expect_err("mutated signature must fail");
        outcomes.push((err, expected_reason));
    }

    // Assert
    for (err, expected_reason) in outcomes {
        let expected_member = build_secp256k1_error(Secp256k1ErrorOverrides {
            classification: Some(Secp256k1ErrorClassification::Verify {
                reason: expected_reason.clone(),
            }),
        });
        let expected_outer = SignatureError::new(build_signature_error_params(
            SignatureErrorParamsOverrides {
                member_identifier: Some(SECP256K1_MEMBER_IDENTIFIER),
                classification: Some(SignatureErrorClassification::Verify {
                    disposition: SignatureDisposition::ValueRefusal,
                    cause: SignatureVerifyCause::MemberSource(Box::new(build_secp256k1_error(
                        Secp256k1ErrorOverrides {
                            classification: Some(Secp256k1ErrorClassification::Verify {
                                reason: expected_reason,
                            }),
                        },
                    ))),
                }),
                ..SignatureErrorParamsOverrides::default()
            },
        ));
        assert_eq!(err, expected_outer);
        assert!(!err.has_unconsumed_signing_material());
        let member = err
            .downcast_member_source::<Secp256k1Error>()
            .expect("downcast Secp256k1Error");
        assert_eq!(member, &expected_member);
        assert!(member.source().is_none());
    }
} // verify_refuses_invalid_signature_encoding_high_s_and_crypto_rejection

/// Covers: CR-03@v2, BRANCH-VERIFY-VERIFICATION-PRODUCT-FAILURE@v2
/// Contract: SignatureVerificationProduct::try_new failure after verification maps to PreEffectFailure Verify error carrying Secp256k1VerifyReason::VerificationProduct with Error::source preserving SignatureDeclarationError.
/// Arrange: invalid SignatureVerificationConstructorParams carrying all-zero verified_key_commitment.
/// Act: invoke Secp256k1Concrete::finalize_verify_receipt.
/// Assert: returned error equals exact expected outer PreEffectFailure Verify SignatureError with has_unconsumed_signing_material false, and downcast whole Secp256k1Error equals VerificationProduct(ZeroPublicKeyCommitment) with Error::source Some.
#[test]
fn verify_wraps_verification_product_construction_failure_as_pre_effect_failure() {
    // Arrange
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let invalid_params = build_signature_verification_constructor_params(
        SignatureVerificationConstructorParamsOverrides {
            view: Some(build_signature_verification_view(
                SignatureVerificationViewOverrides {
                    scheme_id: Some(SECP256K1_SCHEME_ID),
                    verified_key_commitment: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                    ..SignatureVerificationViewOverrides::default()
                },
            )),
            ..SignatureVerificationConstructorParamsOverrides::default()
        },
    );
    let expected_reason = Secp256k1VerifyReason::VerificationProduct(
        SignatureDeclarationError::ZeroPublicKeyCommitment,
    );
    let expected_member = build_secp256k1_error(Secp256k1ErrorOverrides {
        classification: Some(Secp256k1ErrorClassification::Verify {
            reason: expected_reason.clone(),
        }),
    });
    let expected_outer = SignatureError::new(build_signature_error_params(
        SignatureErrorParamsOverrides {
            member_identifier: Some(SECP256K1_MEMBER_IDENTIFIER),
            stage_idempotency_key: Some(Some(stage_key)),
            classification: Some(SignatureErrorClassification::Verify {
                disposition: SignatureDisposition::PreEffectFailure,
                cause: SignatureVerifyCause::MemberSource(Box::new(build_secp256k1_error(
                    Secp256k1ErrorOverrides {
                        classification: Some(Secp256k1ErrorClassification::Verify {
                            reason: expected_reason,
                        }),
                    },
                ))),
            }),
        },
    ));

    // Act
    let err = Secp256k1Concrete::finalize_verify_receipt(invalid_params, stage_key)
        .expect_err("all-zero verified_key_commitment must fail receipt construction");

    // Assert
    assert_eq!(*err, expected_outer);
    assert!(!err.has_unconsumed_signing_material());
    let member = err
        .downcast_member_source::<Secp256k1Error>()
        .expect("downcast Secp256k1Error");
    assert_eq!(member, &expected_member);
    assert!(member.source().is_some());
} // verify_wraps_verification_product_construction_failure_as_pre_effect_failure

/// Covers: CR-03@v2, IW-07, LC-13, X33, BRANCH-VERIFY-SUCCESS@v2
/// Contract: verify succeeds across 33B compressed, 64B raw x||y, and 65B uncompressed verifying keys, all three admitted message forms, and both 64B compact and 65B canonical-trailer (v in [0, 1, 27, 28]) signatures, emitting signature-byte-free SignatureVerificationProduct receipts carrying verified_key_commitment and explicit-nonce replay_binding.
/// Arrange: Secp256k1Concrete, real k256 keypair in 33B/64B/65B encodings, and signed messages across ClaimVoucherNonEmptyContext, BaseChainExplicitContextIntent, and BaseChainEip712DigestIntent (plus 65B signatures with each admitted trailer byte).
/// Act: invoke ISignaturePort::verify for each combination and decode each emitted SignatureVerificationProduct.
/// Assert: every call returns Ok(SignatureVerificationProduct) with form Secp256k1, exact scheme_id, layer_role, context_policy, verified_key_commitment, and explicit-nonce replay_binding.
#[test]
fn verify_succeeds_across_three_key_widths_three_message_forms_and_canonical_65b_trailers() {
    // Arrange
    let concrete = build_secp256k1_concrete(Secp256k1ConcreteOverrides::default());
    let keypair = Secp256k1TestKeypair::from_scalar([0x28_u8; 32]);
    let voucher_nonce = build_voucher_nonce(VoucherNonceConstructorParamsOverrides {
        nonce: Some(77),
        ..VoucherNonceConstructorParamsOverrides::default()
    });
    let explicit_nonce = build_intent_nonce(IntentNonceConstructorParamsOverrides {
        counter: Some(12),
        ..IntentNonceConstructorParamsOverrides::default()
    });
    let eip712_nonce = build_intent_nonce(IntentNonceConstructorParamsOverrides {
        counter: Some(19),
        ..IntentNonceConstructorParamsOverrides::default()
    });
    let combos = [
        (
            SignatureMessageFormDescriptor::ClaimVoucherNonEmptyContext,
            build_signature_message_product(SignatureMessageConstructorParamsOverrides {
                view: Some(build_signature_message_view(
                    SignatureMessageViewOverrides {
                        layer_role: Some(SignatureLayerRole::ClaimVoucherAttestation),
                        replay_binding: Some(SignatureReplayBinding::ExplicitVoucherIdentifier(
                            voucher_nonce,
                        )),
                        ..SignatureMessageViewOverrides::default()
                    },
                )),
                ..SignatureMessageConstructorParamsOverrides::default()
            }),
            keypair.compressed_pk.clone(),
            keypair.compressed_commitment,
            SignatureReplayBinding::ExplicitVoucherIdentifier(voucher_nonce),
        ),
        (
            SignatureMessageFormDescriptor::BaseChainExplicitContextIntent,
            build_signature_message_product(SignatureMessageConstructorParamsOverrides {
                view: Some(build_signature_message_view(
                    SignatureMessageViewOverrides {
                        layer_role: Some(SignatureLayerRole::BaseChainAccountAndIntent),
                        replay_binding: Some(SignatureReplayBinding::ExplicitIntentCounter(
                            explicit_nonce,
                        )),
                        ..SignatureMessageViewOverrides::default()
                    },
                )),
                ..SignatureMessageConstructorParamsOverrides::default()
            }),
            keypair.raw_xy_pk.clone(),
            keypair.raw_xy_commitment,
            SignatureReplayBinding::ExplicitIntentCounter(explicit_nonce),
        ),
        (
            SignatureMessageFormDescriptor::BaseChainEip712DigestIntent,
            build_signature_message_product(SignatureMessageConstructorParamsOverrides {
                view: Some(build_signature_message_view(
                    SignatureMessageViewOverrides {
                        layer_role: Some(SignatureLayerRole::BaseChainAccountAndIntent),
                        context_policy: Some(SignatureContextPolicy::EmptyExternalStandard),
                        replay_binding: Some(SignatureReplayBinding::ExplicitIntentCounter(
                            eip712_nonce,
                        )),
                        ..SignatureMessageViewOverrides::default()
                    },
                )),
                ..SignatureMessageConstructorParamsOverrides::default()
            }),
            keypair.uncompressed_pk.clone(),
            keypair.uncompressed_commitment,
            SignatureReplayBinding::ExplicitIntentCounter(eip712_nonce),
        ),
    ];

    // Act
    let mut outcomes = Vec::new();
    for (form, msg, pk_bytes, commitment, expected_replay_binding) in combos {
        let sig_product = poll_ready(concrete.sign(
            build_signature_sign_params(SignatureSignParamsOverrides {
                plan_params: Some(build_signature_stage_plan_params(
                    SignatureStagePlanParamsInputOverrides {
                        layer_role: Some(form.layer_role()),
                        context_policy: Some(form.context_policy()),
                        ..SignatureStagePlanParamsInputOverrides::default()
                    },
                )),
            }),
            build_signature_sign_payload(SignatureSignPayloadOverrides {
                input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                    signing_material: Some(SigningMaterialSlot::Persistent(
                        build_signing_key_product(SigningKeyConstructorParamsOverrides {
                            view: Some(build_signing_key_view(SigningKeyViewOverrides {
                                scheme_id: Some(SECP256K1_SCHEME_ID),
                                public_key_commitment: Some(commitment),
                                signing_key_material: Some(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        secret_bytes: Some(keypair.scalar_bytes.to_vec()),
                                        ..SecretWrapperConstructorParamsOverrides::default()
                                    },
                                )),
                                ..SigningKeyViewOverrides::default()
                            })),
                            ..SigningKeyConstructorParamsOverrides::default()
                        }),
                    )),
                    message: Some(msg.clone()),
                })),
                ..SignatureSignPayloadOverrides::default()
            }),
        ))
        .expect("sign succeeds");
        let vk = build_verifying_key_product(VerifyingKeyConstructorParamsOverrides {
            view: Some(build_verifying_key_view(VerifyingKeyViewOverrides {
                scheme_id: Some(SECP256K1_SCHEME_ID),
                key_commitment: Some(commitment),
                public_key_bytes: Some(pk_bytes),
                ..VerifyingKeyViewOverrides::default()
            })),
            ..VerifyingKeyConstructorParamsOverrides::default()
        });
        let verify_params = build_signature_verify_params(SignatureVerifyParamsOverrides {
            plan_params: Some(build_signature_stage_plan_params(
                SignatureStagePlanParamsInputOverrides {
                    operation: Some(SignatureOperationKind::Verify),
                    layer_role: Some(form.layer_role()),
                    context_policy: Some(form.context_policy()),
                    ..SignatureStagePlanParamsInputOverrides::default()
                },
            )),
        });

        let receipt_64 = poll_ready(concrete.verify(
            verify_params.clone(),
            build_signature_verify_payload(SignatureVerifyPayloadOverrides {
                input: Some(build_signature_verify_input(
                    SignatureVerifyInputOverrides {
                        verifying_key: Some(vk.clone()),
                        message: Some(msg.clone()),
                        signature: Some(sig_product.clone()),
                    },
                )),
                ..SignatureVerifyPayloadOverrides::default()
            }),
        ))
        .expect("64-byte verify succeeds");

        let sig_view = sig_product
            .decode_receipt(DigitalSignatureReceiptParams {
                accepted_form: DigitalSignatureFormDescriptor::Secp256k1,
            })
            .expect("decode sig view");
        let mut receipts_65 = Vec::new();
        for trailer in SECP256K1_ADMITTED_SIGNATURE_TRAILER_BYTES {
            let mut sig_65_bytes = sig_view.signature_bytes.clone();
            sig_65_bytes.push(trailer);
            let sig_65 =
                build_digital_signature_product(DigitalSignatureConstructorParamsOverrides {
                    view: Some(build_digital_signature_view(
                        DigitalSignatureViewOverrides {
                            scheme_id: Some(SECP256K1_SCHEME_ID),
                            layer_role: Some(form.layer_role()),
                            context_policy: Some(form.context_policy()),
                            signer_key_commitment: Some(commitment),
                            signature_bytes: Some(sig_65_bytes),
                            ..DigitalSignatureViewOverrides::default()
                        },
                    )),
                    ..DigitalSignatureConstructorParamsOverrides::default()
                });
            let receipt_65 = poll_ready(concrete.verify(
                verify_params.clone(),
                build_signature_verify_payload(SignatureVerifyPayloadOverrides {
                    input: Some(build_signature_verify_input(
                        SignatureVerifyInputOverrides {
                            verifying_key: Some(vk.clone()),
                            message: Some(msg.clone()),
                            signature: Some(sig_65),
                        },
                    )),
                    ..SignatureVerifyPayloadOverrides::default()
                }),
            ))
            .expect("65-byte canonical trailer verify succeeds");
            receipts_65.push(receipt_65);
        }
        outcomes.push((
            form,
            commitment,
            expected_replay_binding,
            receipt_64,
            receipts_65,
        ));
    }

    // Assert
    for (form, commitment, expected_replay_binding, receipt_64, receipts_65) in outcomes {
        assert_eq!(
            receipt_64.form_descriptor(),
            SECP256K1_EMITTED_VERIFICATION_FORM
        );
        let decoded_64 = receipt_64
            .decode_receipt(SignatureVerificationReceiptParams {
                accepted_form: SECP256K1_EMITTED_VERIFICATION_FORM,
            })
            .expect("decode verification receipt");
        assert_eq!(decoded_64.scheme_id, SECP256K1_SCHEME_ID);
        assert_eq!(decoded_64.layer_role, form.layer_role());
        assert_eq!(decoded_64.context_policy, form.context_policy());
        assert_eq!(decoded_64.verified_key_commitment, commitment);
        assert_eq!(decoded_64.replay_binding, expected_replay_binding);
        for receipt_65 in receipts_65 {
            assert_eq!(receipt_65, receipt_64);
        }
    }
} // verify_succeeds_across_three_key_widths_three_message_forms_and_canonical_65b_trailers
