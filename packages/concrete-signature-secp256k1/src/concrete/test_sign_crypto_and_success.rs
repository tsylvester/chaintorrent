//! Unit tests covering cryptographic `<Secp256k1Concrete as ISignaturePort>::sign` branches (invalid scalar, key-commitment mismatch, and multi-form/multi-width success) (`CR-03`, `IW-07`, `LC-13`, `X33`).

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use signature_port::declaration::{
    DigitalSignatureReceiptParams, SignatureLayerRole, SignatureMessageConstructorParamsOverrides,
    SignatureMessageFormDescriptor, SignatureStagePlanParamsInputOverrides,
    SigningKeyConstructorParamsOverrides, SigningKeyViewOverrides, SigningMaterialSlot,
    build_signature_message_product, build_signature_stage_plan_params, build_signing_key_product,
    build_signing_key_view, build_single_use_signing_material,
};
use signature_port::error::{
    SignatureError, SignatureErrorClassification, SignatureErrorParamsOverrides,
    SignaturePreEffectDisposition, SignatureRecoverableSignCause, build_signature_error_params,
};
use signature_port::port::{
    ISignaturePort, SignatureSignInputOverrides, SignatureSignParamsOverrides,
    SignatureSignPayloadOverrides, build_signature_sign_input, build_signature_sign_params,
    build_signature_sign_payload,
};

use crate::concrete::test::{Secp256k1TestKeypair, poll_ready};
use crate::concrete::{Secp256k1ConcreteOverrides, build_secp256k1_concrete};
use crate::declaration::{
    SECP256K1_EMITTED_SIGNATURE_FORM, SECP256K1_KEY_USAGE_ISOLATION, SECP256K1_MEMBER_IDENTIFIER,
    SECP256K1_SCHEME_ID, SECP256K1_SIGNATURE_BYTE_MIN, SECP256K1_SIGNING_KEY_SCALAR_BYTES,
};
use crate::error::{
    Secp256k1Error, Secp256k1ErrorClassification, Secp256k1ErrorOverrides, Secp256k1SignReason,
    build_secp256k1_error,
};

/// Covers: CR-03@v2, LC-13, BRANCH-SIGN-INVALID-SCALAR-OR-KEY-COMMITMENT-MISMATCH@v2
/// Contract: sign confines secp256k1 scalars at or above curve order n to InvalidSigningKeyScalar { actual_bytes: 32 } and refuses signing keys whose public_key_commitment matches none of the three canonical encodings (33/64/65B) with SigningKeyCommitmentMismatch, recovering SingleUseSigningMaterial by move.
/// Arrange: curve-order scalar n (0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141) wrapped in SingleUseSigningMaterial and a valid scalar paired with a forged non-zero commitment.
/// Act: call ISignaturePort::sign for both signing materials.
/// Assert: both errors equal exact expected outer SignatureError values, downcast Secp256k1Error values equal exact InvalidSigningKeyScalar { actual_bytes: 32 } and SigningKeyCommitmentMismatch with Error::source None, and move-recovered SingleUseSigningMaterial values match intact.
#[test]
fn sign_refuses_invalid_scalar_and_key_commitment_mismatch() {
    // Arrange
    let concrete = build_secp256k1_concrete(Secp256k1ConcreteOverrides::default());
    let order_n_bytes: [u8; 32] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFE, 0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36,
        0x41, 0x41,
    ];
    let keypair = Secp256k1TestKeypair::from_scalar([0x0D_u8; 32]);
    let mut wrong_commitment = keypair.compressed_commitment;
    wrong_commitment[0] ^= 0x01_u8;

    let expected_scalar_member = build_secp256k1_error(Secp256k1ErrorOverrides {
        classification: Some(Secp256k1ErrorClassification::Sign {
            reason: Secp256k1SignReason::InvalidSigningKeyScalar {
                actual_bytes: SECP256K1_SIGNING_KEY_SCALAR_BYTES,
            },
            unconsumed_signing_material: None,
        }),
    });
    let expected_scalar_outer = SignatureError::new(build_signature_error_params(
        SignatureErrorParamsOverrides {
            member_identifier: Some(SECP256K1_MEMBER_IDENTIFIER),
            classification: Some(SignatureErrorClassification::SignPreEffect {
                disposition: SignaturePreEffectDisposition::ValueRefusal,
                cause: SignatureRecoverableSignCause::MemberSource(Box::new(
                    build_secp256k1_error(Secp256k1ErrorOverrides {
                        classification: Some(Secp256k1ErrorClassification::Sign {
                            reason: Secp256k1SignReason::InvalidSigningKeyScalar {
                                actual_bytes: SECP256K1_SIGNING_KEY_SCALAR_BYTES,
                            },
                            unconsumed_signing_material: None,
                        }),
                    }),
                )),
                unconsumed_signing_material: Some(build_single_use_signing_material(
                    SigningKeyConstructorParamsOverrides {
                        view: Some(build_signing_key_view(SigningKeyViewOverrides {
                            scheme_id: Some(SECP256K1_SCHEME_ID),
                            signing_key_material: Some(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    secret_bytes: Some(order_n_bytes.to_vec()),
                                    ..SecretWrapperConstructorParamsOverrides::default()
                                },
                            )),
                            ..SigningKeyViewOverrides::default()
                        })),
                        ..SigningKeyConstructorParamsOverrides::default()
                    },
                )),
            }),
            ..SignatureErrorParamsOverrides::default()
        },
    ));
    let expected_commitment_member = build_secp256k1_error(Secp256k1ErrorOverrides {
        classification: Some(Secp256k1ErrorClassification::Sign {
            reason: Secp256k1SignReason::SigningKeyCommitmentMismatch,
            unconsumed_signing_material: None,
        }),
    });
    let expected_commitment_outer = SignatureError::new(build_signature_error_params(
        SignatureErrorParamsOverrides {
            member_identifier: Some(SECP256K1_MEMBER_IDENTIFIER),
            classification: Some(SignatureErrorClassification::SignPreEffect {
                disposition: SignaturePreEffectDisposition::ValueRefusal,
                cause: SignatureRecoverableSignCause::MemberSource(Box::new(
                    build_secp256k1_error(Secp256k1ErrorOverrides {
                        classification: Some(Secp256k1ErrorClassification::Sign {
                            reason: Secp256k1SignReason::SigningKeyCommitmentMismatch,
                            unconsumed_signing_material: None,
                        }),
                    }),
                )),
                unconsumed_signing_material: Some(build_single_use_signing_material(
                    SigningKeyConstructorParamsOverrides {
                        view: Some(build_signing_key_view(SigningKeyViewOverrides {
                            scheme_id: Some(SECP256K1_SCHEME_ID),
                            public_key_commitment: Some(wrong_commitment),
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
                )),
            }),
            ..SignatureErrorParamsOverrides::default()
        },
    ));
    let base_params = build_signature_sign_params(SignatureSignParamsOverrides {
        plan_params: Some(build_signature_stage_plan_params(
            SignatureStagePlanParamsInputOverrides {
                layer_role: Some(SignatureLayerRole::BaseChainAccountAndIntent),
                ..SignatureStagePlanParamsInputOverrides::default()
            },
        )),
    });
    let base_msg = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
        form_descriptor: Some(SignatureMessageFormDescriptor::BaseChainExplicitContextIntent),
        ..SignatureMessageConstructorParamsOverrides::default()
    });

    // Act
    let scalar_err = poll_ready(concrete.sign(
        base_params.clone(),
        build_signature_sign_payload(SignatureSignPayloadOverrides {
            input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                signing_material: Some(SigningMaterialSlot::SingleUse(
                    build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
                        view: Some(build_signing_key_view(SigningKeyViewOverrides {
                            scheme_id: Some(SECP256K1_SCHEME_ID),
                            signing_key_material: Some(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    secret_bytes: Some(order_n_bytes.to_vec()),
                                    ..SecretWrapperConstructorParamsOverrides::default()
                                },
                            )),
                            ..SigningKeyViewOverrides::default()
                        })),
                        ..SigningKeyConstructorParamsOverrides::default()
                    }),
                )),
                message: Some(base_msg.clone()),
            })),
            ..SignatureSignPayloadOverrides::default()
        }),
    ))
    .expect_err("scalar >= n must be refused");
    let commitment_err = poll_ready(concrete.sign(
        base_params,
        build_signature_sign_payload(SignatureSignPayloadOverrides {
            input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                signing_material: Some(SigningMaterialSlot::SingleUse(
                    build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
                        view: Some(build_signing_key_view(SigningKeyViewOverrides {
                            scheme_id: Some(SECP256K1_SCHEME_ID),
                            public_key_commitment: Some(wrong_commitment),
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
                message: Some(base_msg),
            })),
            ..SignatureSignPayloadOverrides::default()
        }),
    ))
    .expect_err("mismatched key commitment must be refused");

    // Assert
    assert_eq!(scalar_err, expected_scalar_outer);
    let scalar_member = scalar_err
        .downcast_member_source::<Secp256k1Error>()
        .expect("downcast Secp256k1Error");
    assert_eq!(scalar_member, &expected_scalar_member);
    assert!(scalar_member.source().is_none());
    assert_eq!(
        scalar_err.into_unconsumed_signing_material(),
        Some(build_single_use_signing_material(
            SigningKeyConstructorParamsOverrides {
                view: Some(build_signing_key_view(SigningKeyViewOverrides {
                    scheme_id: Some(SECP256K1_SCHEME_ID),
                    signing_key_material: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(order_n_bytes.to_vec()),
                            ..SecretWrapperConstructorParamsOverrides::default()
                        },
                    )),
                    ..SigningKeyViewOverrides::default()
                })),
                ..SigningKeyConstructorParamsOverrides::default()
            }
        ))
    );

    assert_eq!(commitment_err, expected_commitment_outer);
    let commitment_member = commitment_err
        .downcast_member_source::<Secp256k1Error>()
        .expect("downcast Secp256k1Error");
    assert_eq!(commitment_member, &expected_commitment_member);
    assert!(commitment_member.source().is_none());
    assert_eq!(
        commitment_err.into_unconsumed_signing_material(),
        Some(build_single_use_signing_material(
            SigningKeyConstructorParamsOverrides {
                view: Some(build_signing_key_view(SigningKeyViewOverrides {
                    scheme_id: Some(SECP256K1_SCHEME_ID),
                    public_key_commitment: Some(wrong_commitment),
                    signing_key_material: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(keypair.scalar_bytes.to_vec()),
                            ..SecretWrapperConstructorParamsOverrides::default()
                        },
                    )),
                    ..SigningKeyViewOverrides::default()
                })),
                ..SigningKeyConstructorParamsOverrides::default()
            }
        ))
    );
} // sign_refuses_invalid_scalar_and_key_commitment_mismatch

/// Covers: CR-03@v2, IW-07, LC-13, X33, BRANCH-SIGN-SUCCESS-PERSISTENT-AND-SINGLE-USE@v2
/// Contract: sign succeeds across both Persistent and SingleUse custody, all three accepted secp256k1 message forms (ClaimVoucherNonEmptyContext, BaseChainExplicitContextIntent, BaseChainEip712DigestIntent), and all three canonical public-key commitment widths (33B compressed, 64B raw x||y, 65B uncompressed), emitting deterministic low-s 64-byte compact DigitalSignatureProduct.
/// Arrange: Secp256k1Concrete, real k256 keypair with all three canonical CT-KEY-COMMIT-V1 commitments, and valid messages for ClaimVoucherNonEmptyContext, BaseChainExplicitContextIntent, and BaseChainEip712DigestIntent.
/// Act: sign each message with both Persistent and SingleUse custody across the three canonical commitment widths.
/// Assert: every call returns Ok(DigitalSignatureProduct) with form Secp256k1, 64-byte canonical low-s signature bytes, inherited scheme/usage/layer/context/commitment, and identical signature bytes between Persistent and SingleUse custody for the same message.
#[test]
fn sign_succeeds_across_custody_modes_all_three_message_forms_and_three_commitment_widths() {
    // Arrange
    let concrete = build_secp256k1_concrete(Secp256k1ConcreteOverrides::default());
    let keypair = Secp256k1TestKeypair::from_scalar([0x1A_u8; 32]);
    let cases = [
        (
            SignatureMessageFormDescriptor::ClaimVoucherNonEmptyContext,
            keypair.compressed_commitment,
        ),
        (
            SignatureMessageFormDescriptor::BaseChainExplicitContextIntent,
            keypair.raw_xy_commitment,
        ),
        (
            SignatureMessageFormDescriptor::BaseChainEip712DigestIntent,
            keypair.uncompressed_commitment,
        ),
    ];

    // Act
    let mut results = Vec::new();
    for (form, commitment) in cases {
        let sign_params = build_signature_sign_params(SignatureSignParamsOverrides {
            plan_params: Some(build_signature_stage_plan_params(
                SignatureStagePlanParamsInputOverrides {
                    layer_role: Some(form.layer_role()),
                    context_policy: Some(form.context_policy()),
                    ..SignatureStagePlanParamsInputOverrides::default()
                },
            )),
        });
        let msg = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
            form_descriptor: Some(form),
            ..SignatureMessageConstructorParamsOverrides::default()
        });
        let persistent_sig = poll_ready(concrete.sign(
            sign_params.clone(),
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
        .expect("persistent sign succeeds");

        let single_use_sig = poll_ready(concrete.sign(
            sign_params,
            build_signature_sign_payload(SignatureSignPayloadOverrides {
                input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                    signing_material: Some(SigningMaterialSlot::SingleUse(
                        build_single_use_signing_material(SigningKeyConstructorParamsOverrides {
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
                    message: Some(msg),
                })),
                ..SignatureSignPayloadOverrides::default()
            }),
        ))
        .expect("single-use sign succeeds");
        results.push((form, commitment, persistent_sig, single_use_sig));
    }

    // Assert
    for (form, commitment, persistent_sig, single_use_sig) in results {
        assert_eq!(persistent_sig, single_use_sig);
        assert_eq!(
            persistent_sig.form_descriptor(),
            SECP256K1_EMITTED_SIGNATURE_FORM
        );
        let view = persistent_sig
            .decode_receipt(DigitalSignatureReceiptParams {
                accepted_form: SECP256K1_EMITTED_SIGNATURE_FORM,
            })
            .expect("decode emitted signature");
        assert_eq!(view.scheme_id, SECP256K1_SCHEME_ID);
        assert_eq!(view.usage_isolation, SECP256K1_KEY_USAGE_ISOLATION);
        assert_eq!(view.layer_role, form.layer_role());
        assert_eq!(view.context_policy, form.context_policy());
        assert_eq!(view.signer_key_commitment, commitment);
        assert_eq!(view.signature_bytes.len(), SECP256K1_SIGNATURE_BYTE_MIN);
        let parsed = k256::ecdsa::Signature::from_slice(&view.signature_bytes)
            .expect("valid k256 signature");
        assert_eq!(parsed.normalize_s(), parsed);
    }
} // sign_succeeds_across_custody_modes_all_three_message_forms_and_three_commitment_widths
