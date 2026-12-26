//! Unit tests covering `<Secp256k1Concrete as ISignaturePort>::verify` post-decode validation refusals (context bounds, disallowed commitments, cross-slot mismatches, invalid verifying-key encodings across `33`/`64`/`65` bytes, and `CT-KEY-COMMIT-V1` commitment mismatch) (`CR-03`, `LC-13`).

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use signature_port::declaration::{
    DigitalSignatureConstructorParamsOverrides, DigitalSignatureFormDescriptor,
    DigitalSignatureReceiptParams, DigitalSignatureViewOverrides,
    SignatureByteWidthBoundsConstructorParamsOverrides, SignatureContextPolicy, SignatureLayerRole,
    SignatureMessageConstructorParamsOverrides, SignatureMessageFormDescriptor,
    SignatureMessageViewOverrides, SignatureOperationKind, SignatureStagePlanParamsInputOverrides,
    SigningKeyConstructorParamsOverrides, SigningKeyViewOverrides, SigningMaterialSlot,
    VerifyingKeyConstructorParamsOverrides, VerifyingKeyViewOverrides,
    build_digital_signature_product, build_digital_signature_view,
    build_signature_byte_width_bounds, build_signature_message_product,
    build_signature_message_view, build_signature_stage_plan_params, build_signing_key_product,
    build_signing_key_view, build_verifying_key_product, build_verifying_key_view,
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

use crate::concrete::test::{Secp256k1TestKeypair, poll_ready};
use crate::concrete::{Secp256k1ConcreteOverrides, build_secp256k1_concrete};
use crate::declaration::{SECP256K1_MEMBER_IDENTIFIER, SECP256K1_SCHEME_ID};
use crate::error::{
    Secp256k1Error, Secp256k1ErrorClassification, Secp256k1ErrorOverrides, Secp256k1VerifyReason,
    build_secp256k1_error,
};

/// Covers: CR-03@v2, BRANCH-VERIFY-CONTEXT-BOUNDS-EXCLUSION-OR-CROSS-SLOT-MISMATCH@v2
/// Contract: verify refuses out-of-bounds domain_context, excluded verifying-key/signer commitments, signer-commitment disagreement between VerifyingKey and DigitalSignature, and layer_role/context_policy disagreement between message and signature ahead of cryptographic verification.
/// Arrange: Secp256k1Concrete, two distinct keypairs, a narrow context-bounds plan, an exclusion plan, and a signature signed for ClaimVoucherAttestation verified against BaseChainExplicitContextIntent.
/// Act: invoke ISignaturePort::verify for each of the four refusal conditions.
/// Assert: each error equals the exact expected outer SignatureError (ValueRefusal Verify) and downcast Secp256k1Error equals DomainContextOutsideDeclaredBounds, DisallowedSignerKeyCommitment, SignerKeyCommitmentMismatch, and SignatureLayerOrContextMismatch respectively.
#[test]
fn verify_refuses_context_bounds_exclusion_and_cross_slot_mismatches() {
    // Arrange
    let concrete = build_secp256k1_concrete(Secp256k1ConcreteOverrides::default());
    let keypair_a = Secp256k1TestKeypair::from_scalar([0x23_u8; 32]);
    let keypair_b = Secp256k1TestKeypair::from_scalar([0x24_u8; 32]);
    let base_msg = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
        view: Some(build_signature_message_view(
            SignatureMessageViewOverrides {
                layer_role: Some(SignatureLayerRole::BaseChainAccountAndIntent),
                domain_context: Some(b"short".to_vec()),
                ..SignatureMessageViewOverrides::default()
            },
        )),
        ..SignatureMessageConstructorParamsOverrides::default()
    });
    let base_sig = poll_ready(concrete.sign(
        build_signature_sign_params(SignatureSignParamsOverrides {
            plan_params: Some(build_signature_stage_plan_params(
                SignatureStagePlanParamsInputOverrides {
                    layer_role: Some(SignatureLayerRole::BaseChainAccountAndIntent),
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
                            public_key_commitment: Some(keypair_a.compressed_commitment),
                            signing_key_material: Some(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    secret_bytes: Some(keypair_a.scalar_bytes.to_vec()),
                                    ..SecretWrapperConstructorParamsOverrides::default()
                                },
                            )),
                            ..SigningKeyViewOverrides::default()
                        })),
                        ..SigningKeyConstructorParamsOverrides::default()
                    },
                ))),
                message: Some(base_msg.clone()),
            })),
            ..SignatureSignPayloadOverrides::default()
        }),
    ))
    .expect("base sig");
    let voucher_sig = poll_ready(concrete.sign(
        build_signature_sign_params(SignatureSignParamsOverrides {
            plan_params: Some(build_signature_stage_plan_params(
                SignatureStagePlanParamsInputOverrides {
                    layer_role: Some(SignatureLayerRole::ClaimVoucherAttestation),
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
                            public_key_commitment: Some(keypair_a.compressed_commitment),
                            signing_key_material: Some(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    secret_bytes: Some(keypair_a.scalar_bytes.to_vec()),
                                    ..SecretWrapperConstructorParamsOverrides::default()
                                },
                            )),
                            ..SigningKeyViewOverrides::default()
                        })),
                        ..SigningKeyConstructorParamsOverrides::default()
                    },
                ))),
                message: Some(build_signature_message_product(
                    SignatureMessageConstructorParamsOverrides {
                        form_descriptor: Some(
                            SignatureMessageFormDescriptor::ClaimVoucherNonEmptyContext,
                        ),
                        ..SignatureMessageConstructorParamsOverrides::default()
                    },
                )),
            })),
            ..SignatureSignPayloadOverrides::default()
        }),
    ))
    .expect("voucher sig");

    let narrow_bounds =
        build_signature_byte_width_bounds(SignatureByteWidthBoundsConstructorParamsOverrides {
            min_bytes: Some(10),
            max_bytes: Some(20),
        });
    let vk_a = build_verifying_key_product(VerifyingKeyConstructorParamsOverrides {
        view: Some(build_verifying_key_view(VerifyingKeyViewOverrides {
            scheme_id: Some(SECP256K1_SCHEME_ID),
            key_commitment: Some(keypair_a.compressed_commitment),
            public_key_bytes: Some(keypair_a.compressed_pk.clone()),
            ..VerifyingKeyViewOverrides::default()
        })),
        ..VerifyingKeyConstructorParamsOverrides::default()
    });
    let vk_b = build_verifying_key_product(VerifyingKeyConstructorParamsOverrides {
        view: Some(build_verifying_key_view(VerifyingKeyViewOverrides {
            scheme_id: Some(SECP256K1_SCHEME_ID),
            key_commitment: Some(keypair_b.compressed_commitment),
            public_key_bytes: Some(keypair_b.compressed_pk.clone()),
            ..VerifyingKeyViewOverrides::default()
        })),
        ..VerifyingKeyConstructorParamsOverrides::default()
    });
    let normal_verify_params = build_signature_verify_params(SignatureVerifyParamsOverrides {
        plan_params: Some(build_signature_stage_plan_params(
            SignatureStagePlanParamsInputOverrides {
                operation: Some(SignatureOperationKind::Verify),
                layer_role: Some(SignatureLayerRole::BaseChainAccountAndIntent),
                ..SignatureStagePlanParamsInputOverrides::default()
            },
        )),
    });

    // Act
    let bounds_err = poll_ready(concrete.verify(
        build_signature_verify_params(SignatureVerifyParamsOverrides {
            plan_params: Some(build_signature_stage_plan_params(
                SignatureStagePlanParamsInputOverrides {
                    operation: Some(SignatureOperationKind::Verify),
                    layer_role: Some(SignatureLayerRole::BaseChainAccountAndIntent),
                    declared_context_bounds: Some(narrow_bounds),
                    ..SignatureStagePlanParamsInputOverrides::default()
                },
            )),
        }),
        build_signature_verify_payload(SignatureVerifyPayloadOverrides {
            input: Some(build_signature_verify_input(
                SignatureVerifyInputOverrides {
                    verifying_key: Some(vk_a.clone()),
                    message: Some(base_msg.clone()),
                    signature: Some(base_sig.clone()),
                },
            )),
            ..SignatureVerifyPayloadOverrides::default()
        }),
    ))
    .expect_err("bounds mismatch");
    let excluded_err = poll_ready(concrete.verify(
        build_signature_verify_params(SignatureVerifyParamsOverrides {
            plan_params: Some(build_signature_stage_plan_params(
                SignatureStagePlanParamsInputOverrides {
                    operation: Some(SignatureOperationKind::Verify),
                    layer_role: Some(SignatureLayerRole::BaseChainAccountAndIntent),
                    disallowed_component_commitments: Some(BTreeSet::from([
                        keypair_a.compressed_commitment,
                    ])),
                    ..SignatureStagePlanParamsInputOverrides::default()
                },
            )),
        }),
        build_signature_verify_payload(SignatureVerifyPayloadOverrides {
            input: Some(build_signature_verify_input(
                SignatureVerifyInputOverrides {
                    verifying_key: Some(vk_a.clone()),
                    message: Some(base_msg.clone()),
                    signature: Some(base_sig.clone()),
                },
            )),
            ..SignatureVerifyPayloadOverrides::default()
        }),
    ))
    .expect_err("excluded commitment");
    let signer_mismatch_err = poll_ready(concrete.verify(
        normal_verify_params.clone(),
        build_signature_verify_payload(SignatureVerifyPayloadOverrides {
            input: Some(build_signature_verify_input(
                SignatureVerifyInputOverrides {
                    verifying_key: Some(vk_b),
                    message: Some(base_msg.clone()),
                    signature: Some(base_sig),
                },
            )),
            ..SignatureVerifyPayloadOverrides::default()
        }),
    ))
    .expect_err("signer commitment mismatch");
    let layer_mismatch_err = poll_ready(concrete.verify(
        normal_verify_params,
        build_signature_verify_payload(SignatureVerifyPayloadOverrides {
            input: Some(build_signature_verify_input(
                SignatureVerifyInputOverrides {
                    verifying_key: Some(vk_a),
                    message: Some(base_msg),
                    signature: Some(voucher_sig),
                },
            )),
            ..SignatureVerifyPayloadOverrides::default()
        }),
    ))
    .expect_err("layer mismatch");

    // Assert
    for (err, expected_reason) in [
        (
            bounds_err,
            Secp256k1VerifyReason::DomainContextOutsideDeclaredBounds {
                declared_bounds: narrow_bounds,
                actual_bytes: 5,
            },
        ),
        (
            excluded_err,
            Secp256k1VerifyReason::DisallowedSignerKeyCommitment,
        ),
        (
            signer_mismatch_err,
            Secp256k1VerifyReason::SignerKeyCommitmentMismatch,
        ),
        (
            layer_mismatch_err,
            Secp256k1VerifyReason::SignatureLayerOrContextMismatch {
                message_layer_role: SignatureLayerRole::BaseChainAccountAndIntent,
                signature_layer_role: SignatureLayerRole::ClaimVoucherAttestation,
                message_context_policy: SignatureContextPolicy::RequiredNonEmpty,
                signature_context_policy: SignatureContextPolicy::RequiredNonEmpty,
            },
        ),
    ] {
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
        assert_eq!(
            err.downcast_member_source::<Secp256k1Error>(),
            Some(&expected_member)
        );
    }
} // verify_refuses_context_bounds_exclusion_and_cross_slot_mismatches

/// Covers: CR-03@v2, LC-13, BRANCH-VERIFY-INVALID-KEY-OR-COMMITMENT-MISMATCH@v2
/// Contract: verify refuses off-curve/invalid-prefix SEC1 verifying keys across 33, 64, and 65 byte widths with InvalidVerifyingKeyEncoding and refuses valid SEC1 verifying keys whose key_commitment disagrees with CT-KEY-COMMIT-V1 with VerifyingKeyCommitmentMismatch.
/// Arrange: invalid-prefix 33B key (prefix 0x05), off-curve 64B raw key, hybrid-prefix 65B key (prefix 0x06), and a valid 33B compressed key carrying a forged commitment (matching the signature's signer_key_commitment so cross-slot check passes).
/// Act: invoke ISignaturePort::verify for each verifying-key case.
/// Assert: each error equals the exact expected outer SignatureError (ValueRefusal Verify), and downcast Secp256k1Error values match InvalidVerifyingKeyEncoding { actual_bytes } (33, 64, 65) and VerifyingKeyCommitmentMismatch with Error::source None.
#[test]
fn verify_refuses_invalid_verifying_key_encodings_and_commitment_mismatch() {
    // Arrange
    let concrete = build_secp256k1_concrete(Secp256k1ConcreteOverrides::default());
    let keypair = Secp256k1TestKeypair::from_scalar([0x25_u8; 32]);
    let msg = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
        form_descriptor: Some(SignatureMessageFormDescriptor::BaseChainExplicitContextIntent),
        ..SignatureMessageConstructorParamsOverrides::default()
    });
    let valid_sig = poll_ready(concrete.sign(
        build_signature_sign_params(SignatureSignParamsOverrides {
            plan_params: Some(build_signature_stage_plan_params(
                SignatureStagePlanParamsInputOverrides {
                    layer_role: Some(SignatureLayerRole::BaseChainAccountAndIntent),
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

    let mut invalid_33 = keypair.compressed_pk.clone();
    invalid_33[0] = 0x05_u8;
    let off_curve_64 = vec![0x01_u8; 64];
    let mut hybrid_65 = keypair.uncompressed_pk.clone();
    hybrid_65[0] = 0x06_u8;

    let mut forged_commitment = keypair.compressed_commitment;
    forged_commitment[0] ^= 0x80_u8;
    let sig_view = valid_sig
        .decode_receipt(DigitalSignatureReceiptParams {
            accepted_form: DigitalSignatureFormDescriptor::Secp256k1,
        })
        .expect("decode valid sig");
    let sig_with_forged_commitment =
        build_digital_signature_product(DigitalSignatureConstructorParamsOverrides {
            view: Some(build_digital_signature_view(
                DigitalSignatureViewOverrides {
                    scheme_id: Some(SECP256K1_SCHEME_ID),
                    signer_key_commitment: Some(forged_commitment),
                    signature_bytes: Some(sig_view.signature_bytes),
                    ..DigitalSignatureViewOverrides::default()
                },
            )),
            ..DigitalSignatureConstructorParamsOverrides::default()
        });
    let verify_params = build_signature_verify_params(SignatureVerifyParamsOverrides {
        plan_params: Some(build_signature_stage_plan_params(
            SignatureStagePlanParamsInputOverrides {
                operation: Some(SignatureOperationKind::Verify),
                layer_role: Some(SignatureLayerRole::BaseChainAccountAndIntent),
                ..SignatureStagePlanParamsInputOverrides::default()
            },
        )),
    });

    // Act
    let mut cases = Vec::new();
    for (bad_bytes, expected_len) in [(invalid_33, 33), (off_curve_64, 64), (hybrid_65, 65)] {
        let err = poll_ready(concrete.verify(
            verify_params.clone(),
            build_signature_verify_payload(SignatureVerifyPayloadOverrides {
                input: Some(build_signature_verify_input(
                    SignatureVerifyInputOverrides {
                        verifying_key: Some(build_verifying_key_product(
                            VerifyingKeyConstructorParamsOverrides {
                                view: Some(build_verifying_key_view(VerifyingKeyViewOverrides {
                                    scheme_id: Some(SECP256K1_SCHEME_ID),
                                    key_commitment: Some(keypair.compressed_commitment),
                                    public_key_bytes: Some(bad_bytes),
                                    ..VerifyingKeyViewOverrides::default()
                                })),
                                ..VerifyingKeyConstructorParamsOverrides::default()
                            },
                        )),
                        message: Some(msg.clone()),
                        signature: Some(valid_sig.clone()),
                    },
                )),
                ..SignatureVerifyPayloadOverrides::default()
            }),
        ))
        .expect_err("invalid vk encoding must fail");
        cases.push((
            err,
            Secp256k1VerifyReason::InvalidVerifyingKeyEncoding {
                actual_bytes: expected_len,
            },
        ));
    }

    let mismatch_err = poll_ready(concrete.verify(
        verify_params,
        build_signature_verify_payload(SignatureVerifyPayloadOverrides {
            input: Some(build_signature_verify_input(
                SignatureVerifyInputOverrides {
                    verifying_key: Some(build_verifying_key_product(
                        VerifyingKeyConstructorParamsOverrides {
                            view: Some(build_verifying_key_view(VerifyingKeyViewOverrides {
                                scheme_id: Some(SECP256K1_SCHEME_ID),
                                key_commitment: Some(forged_commitment),
                                public_key_bytes: Some(keypair.compressed_pk.clone()),
                                ..VerifyingKeyViewOverrides::default()
                            })),
                            ..VerifyingKeyConstructorParamsOverrides::default()
                        },
                    )),
                    message: Some(msg),
                    signature: Some(sig_with_forged_commitment),
                },
            )),
            ..SignatureVerifyPayloadOverrides::default()
        }),
    ))
    .expect_err("forged commitment must fail");
    cases.push((
        mismatch_err,
        Secp256k1VerifyReason::VerifyingKeyCommitmentMismatch,
    ));

    // Assert
    for (err, expected_reason) in cases {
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
        let member = err
            .downcast_member_source::<Secp256k1Error>()
            .expect("downcast Secp256k1Error");
        assert_eq!(member, &expected_member);
        assert!(member.source().is_none());
    }
} // verify_refuses_invalid_verifying_key_encodings_and_commitment_mismatch
