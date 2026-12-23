//! Unit tests proving `VerifyingKeyProduct`, `SignatureMessageProduct`, `DigitalSignatureProduct`, and `SignatureVerificationProduct` encoding, form inspection, receipt conformance decoding, and `KMAC256` chunked/un-chunked fingerprinting (`CR-03`, `LC08`, `S40`, `X33`).

#![allow(clippy::expect_used)]

use std::error::Error;

use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::intent_and_voucher_forms::IntentAndVoucherFormsError;
use protocol_products::key_commitment::{
    KeyCommitmentDomain, KeyCommitmentError, ReplayKeyingModeIdentifier, SignatureSchemeId,
};

use super::{
    CompositeComponentKeyCommitmentsOverrides, DigitalSignatureConstructorParamsOverrides,
    DigitalSignatureFormDescriptor, DigitalSignatureProduct,
    DigitalSignatureReceiptParamsOverrides, DigitalSignatureViewOverrides,
    MAX_SIGNATURE_DOMAIN_CONTEXT_BYTES, MAX_SIGNATURE_MESSAGE_BYTES,
    MIN_NON_EMPTY_DOMAIN_CONTEXT_BYTES, MIN_SIGNATURE_MESSAGE_BYTES, SignatureContextPolicy,
    SignatureDeclarationError, SignatureEncodingVersion, SignatureKeyUsageIsolation,
    SignatureLayerRole, SignatureMessageConstructorParamsOverrides, SignatureMessageFormDescriptor,
    SignatureMessageProduct, SignatureMessageReceiptParamsOverrides, SignatureMessageViewOverrides,
    SignatureReplayBinding, SignatureReplayBindingKind,
    SignatureVerificationConstructorParamsOverrides, SignatureVerificationFormDescriptor,
    SignatureVerificationProduct, SignatureVerificationReceiptParamsOverrides,
    SignatureVerificationViewOverrides, VerifyingKeyConstructorParamsOverrides,
    VerifyingKeyFormDescriptor, VerifyingKeyProduct, VerifyingKeyReceiptParamsOverrides,
    VerifyingKeyViewOverrides, build_composite_component_key_commitments,
    build_digital_signature_constructor_params, build_digital_signature_product,
    build_digital_signature_receipt_params, build_digital_signature_view,
    build_signature_message_constructor_params, build_signature_message_product,
    build_signature_message_receipt_params, build_signature_message_view,
    build_signature_verification_constructor_params, build_signature_verification_product,
    build_signature_verification_receipt_params, build_signature_verification_view,
    build_verifying_key_constructor_params, build_verifying_key_product,
    build_verifying_key_receipt_params, build_verifying_key_view,
};

/// Covers: CR-03@v4, LC08, S40, X33@v2, BRANCH-PUBLIC-PRODUCT-TRY-NEW-INVARIANT-REFUSAL@v2
/// Contract: VerifyingKeyProduct, SignatureMessageProduct, DigitalSignatureProduct, and SignatureVerificationProduct try_new refuse scheme, isolation, discrete/point width, zero-material, S40 component, CR-03 context, message-width, layer-authority, and X33 replay violations.
/// Arrange: invalid constructor-parameter fixtures across all four public boundary products.
/// Act: invoke try_new on each invalid fixture and inspect Error::source on delegated KeyCommitment refusals.
/// Assert: every call returns the exact expected SignatureDeclarationError variant and surfaces inner KeyCommitmentError via Error::source.
#[test]
fn public_products_try_new_refuse_violated_domain_invariants() {
    // Arrange
    let vk_out_of_bounds =
        build_verifying_key_constructor_params(VerifyingKeyConstructorParamsOverrides {
            form_descriptor: Some(VerifyingKeyFormDescriptor::Ed25519),
            view: Some(build_verifying_key_view(VerifyingKeyViewOverrides {
                scheme_id: Some(SignatureSchemeId::Ed25519),
                public_key_bytes: Some(vec![0x11_u8; 31]),
                ..VerifyingKeyViewOverrides::default()
            })),
        });
    let vk_interior_ec_non_point =
        build_verifying_key_constructor_params(VerifyingKeyConstructorParamsOverrides {
            form_descriptor: Some(VerifyingKeyFormDescriptor::EcdsaP256),
            view: Some(build_verifying_key_view(VerifyingKeyViewOverrides {
                scheme_id: Some(SignatureSchemeId::EcdsaP256),
                public_key_bytes: Some(vec![0x11_u8; 40]),
                ..VerifyingKeyViewOverrides::default()
            })),
        });
    let vk_zero_key =
        build_verifying_key_constructor_params(VerifyingKeyConstructorParamsOverrides {
            form_descriptor: Some(VerifyingKeyFormDescriptor::Ed25519),
            view: Some(build_verifying_key_view(VerifyingKeyViewOverrides {
                scheme_id: Some(SignatureSchemeId::Ed25519),
                public_key_bytes: Some(vec![0_u8; 32]),
                ..VerifyingKeyViewOverrides::default()
            })),
        });
    let vk_dup_component =
        build_verifying_key_constructor_params(VerifyingKeyConstructorParamsOverrides {
            form_descriptor: Some(VerifyingKeyFormDescriptor::CompositeMlDsa65P384),
            view: Some(build_verifying_key_view(VerifyingKeyViewOverrides {
                scheme_id: Some(SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512),
                composite_component_commitments: Some(Some(
                    build_composite_component_key_commitments(
                        CompositeComponentKeyCommitmentsOverrides {
                            mldsa_component_commitment: Some([0x77_u8; BYTES64_IDENTIFIER_BYTES]),
                            p384_component_commitment: Some([0x77_u8; BYTES64_IDENTIFIER_BYTES]),
                        },
                    ),
                )),
                ..VerifyingKeyViewOverrides::default()
            })),
        });

    let msg_empty_ctx =
        build_signature_message_constructor_params(SignatureMessageConstructorParamsOverrides {
            form_descriptor: Some(
                SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext,
            ),
            view: Some(build_signature_message_view(
                SignatureMessageViewOverrides {
                    domain_context: Some(Vec::new()),
                    ..SignatureMessageViewOverrides::default()
                },
            )),
        });
    let msg_empty_payload =
        build_signature_message_constructor_params(SignatureMessageConstructorParamsOverrides {
            form_descriptor: Some(
                SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext,
            ),
            view: Some(build_signature_message_view(
                SignatureMessageViewOverrides {
                    message_bytes: Some(Vec::new()),
                    ..SignatureMessageViewOverrides::default()
                },
            )),
        });
    let msg_zero_rotation =
        build_signature_message_constructor_params(SignatureMessageConstructorParamsOverrides {
            form_descriptor: Some(SignatureMessageFormDescriptor::PqAnchorRotationNonEmptyContext),
            view: Some(build_signature_message_view(
                SignatureMessageViewOverrides {
                    layer_role: Some(SignatureLayerRole::PqAnchorRotationAndMigration),
                    context_policy: Some(SignatureContextPolicy::RequiredNonEmpty),
                    replay_binding: Some(SignatureReplayBinding::ExplicitRotationCounter(0)),
                    ..SignatureMessageViewOverrides::default()
                },
            )),
        });

    let sig_secp_on_rotation =
        build_digital_signature_constructor_params(DigitalSignatureConstructorParamsOverrides {
            form_descriptor: Some(DigitalSignatureFormDescriptor::Secp256k1),
            view: Some(build_digital_signature_view(
                DigitalSignatureViewOverrides {
                    scheme_id: Some(SignatureSchemeId::Secp256k1),
                    layer_role: Some(SignatureLayerRole::PqAnchorRotationAndMigration),
                    ..DigitalSignatureViewOverrides::default()
                },
            )),
        });
    let sig_bad_policy =
        build_digital_signature_constructor_params(DigitalSignatureConstructorParamsOverrides {
            form_descriptor: Some(DigitalSignatureFormDescriptor::MlDsa87),
            view: Some(build_digital_signature_view(
                DigitalSignatureViewOverrides {
                    scheme_id: Some(SignatureSchemeId::MlDsa87),
                    layer_role: Some(SignatureLayerRole::BaseChainAccountAndIntent),
                    context_policy: Some(SignatureContextPolicy::EmptyExternalStandard),
                    ..DigitalSignatureViewOverrides::default()
                },
            )),
        });
    let sig_out_of_bounds =
        build_digital_signature_constructor_params(DigitalSignatureConstructorParamsOverrides {
            form_descriptor: Some(DigitalSignatureFormDescriptor::Ed25519),
            view: Some(build_digital_signature_view(
                DigitalSignatureViewOverrides {
                    scheme_id: Some(SignatureSchemeId::Ed25519),
                    signature_bytes: Some(vec![0x33_u8; 63]),
                    ..DigitalSignatureViewOverrides::default()
                },
            )),
        });
    let sig_zero =
        build_digital_signature_constructor_params(DigitalSignatureConstructorParamsOverrides {
            form_descriptor: Some(DigitalSignatureFormDescriptor::Ed25519),
            view: Some(build_digital_signature_view(
                DigitalSignatureViewOverrides {
                    scheme_id: Some(SignatureSchemeId::Ed25519),
                    signature_bytes: Some(vec![0_u8; 64]),
                    ..DigitalSignatureViewOverrides::default()
                },
            )),
        });

    let ver_p256_on_handshake = build_signature_verification_constructor_params(
        SignatureVerificationConstructorParamsOverrides {
            form_descriptor: Some(SignatureVerificationFormDescriptor::EcdsaP256),
            view: Some(build_signature_verification_view(
                SignatureVerificationViewOverrides {
                    scheme_id: Some(SignatureSchemeId::EcdsaP256),
                    layer_role: Some(SignatureLayerRole::HandshakeAndContent),
                    ..SignatureVerificationViewOverrides::default()
                },
            )),
        },
    );

    // Act
    let vk_oob_res = VerifyingKeyProduct::try_new(vk_out_of_bounds);
    let vk_ec_err = VerifyingKeyProduct::try_new(vk_interior_ec_non_point)
        .expect_err("40-byte P-256 public key must fail commitment preimage point check");
    let vk_zero_res = VerifyingKeyProduct::try_new(vk_zero_key);
    let vk_dup_res = VerifyingKeyProduct::try_new(vk_dup_component);
    let msg_ctx_res = SignatureMessageProduct::try_new(msg_empty_ctx);
    let msg_len_res = SignatureMessageProduct::try_new(msg_empty_payload);
    let msg_rot_res = SignatureMessageProduct::try_new(msg_zero_rotation);
    let sig_rot_res = DigitalSignatureProduct::try_new(sig_secp_on_rotation);
    let sig_pol_res = DigitalSignatureProduct::try_new(sig_bad_policy);
    let sig_oob_res = DigitalSignatureProduct::try_new(sig_out_of_bounds);
    let sig_zero_res = DigitalSignatureProduct::try_new(sig_zero);
    let ver_handshake_res = SignatureVerificationProduct::try_new(ver_p256_on_handshake);

    // Assert
    assert_eq!(
        vk_oob_res,
        Err(SignatureDeclarationError::VerifyingKeyLengthInvalid {
            scheme_id: SignatureSchemeId::Ed25519,
            actual_bytes: 31,
        })
    );
    let expected_kc = KeyCommitmentError::InvalidEllipticCurvePublicKeyWidth {
        scheme_id: SignatureSchemeId::EcdsaP256,
        actual_bytes: 40,
    };
    assert_eq!(
        vk_ec_err,
        SignatureDeclarationError::KeyCommitment(expected_kc.clone())
    );
    let kc_source = vk_ec_err
        .source()
        .and_then(|src| src.downcast_ref::<KeyCommitmentError>());
    assert_eq!(kc_source, Some(&expected_kc));
    assert_eq!(
        vk_zero_res,
        Err(SignatureDeclarationError::ZeroVerifyingKeyBytes {
            scheme_id: SignatureSchemeId::Ed25519,
        })
    );
    assert_eq!(
        vk_dup_res,
        Err(
            SignatureDeclarationError::DuplicateCompositeComponentCommitment {
                scheme_id: SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512,
            }
        )
    );
    assert_eq!(
        msg_ctx_res,
        Err(SignatureDeclarationError::DomainContextLengthOutOfBounds {
            context_policy: SignatureContextPolicy::RequiredNonEmpty,
            min_bytes: MIN_NON_EMPTY_DOMAIN_CONTEXT_BYTES,
            max_bytes: MAX_SIGNATURE_DOMAIN_CONTEXT_BYTES,
            actual_bytes: 0,
        })
    );
    assert_eq!(
        msg_len_res,
        Err(SignatureDeclarationError::MessageLengthOutOfBounds {
            min_bytes: MIN_SIGNATURE_MESSAGE_BYTES,
            max_bytes: MAX_SIGNATURE_MESSAGE_BYTES,
            actual_bytes: 0,
        })
    );
    assert_eq!(
        msg_rot_res,
        Err(SignatureDeclarationError::ZeroExplicitRotationNonce)
    );
    assert_eq!(
        sig_rot_res,
        Err(SignatureDeclarationError::SchemeDisallowedForLayerRole {
            scheme_id: SignatureSchemeId::Secp256k1,
            layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
        })
    );
    assert_eq!(
        sig_pol_res,
        Err(
            SignatureDeclarationError::ContextPolicyDisallowedForLayerAndScheme {
                scheme_id: SignatureSchemeId::MlDsa87,
                layer_role: SignatureLayerRole::BaseChainAccountAndIntent,
                context_policy: SignatureContextPolicy::EmptyExternalStandard,
            }
        )
    );
    assert_eq!(
        sig_oob_res,
        Err(SignatureDeclarationError::SignatureLengthOutOfBounds {
            scheme_id: SignatureSchemeId::Ed25519,
            min_bytes: 64,
            max_bytes: 64,
            actual_bytes: 63,
        })
    );
    assert_eq!(
        sig_zero_res,
        Err(SignatureDeclarationError::ZeroSignatureBytes {
            scheme_id: SignatureSchemeId::Ed25519,
        })
    );
    assert_eq!(
        ver_handshake_res,
        Err(SignatureDeclarationError::SchemeDisallowedForLayerRole {
            scheme_id: SignatureSchemeId::EcdsaP256,
            layer_role: SignatureLayerRole::HandshakeAndContent,
        })
    );
} // public_products_try_new_refuse_violated_domain_invariants

/// Covers: CR-03@v4, LC08, S40, X33@v2, BRANCH-PUBLIC-PRODUCT-TRY-NEW-VALID@v2, BRANCH-PUBLIC-PRODUCT-INSPECT-FORM-DESCRIPTOR, BRANCH-PUBLIC-PRODUCT-DECODE-VALID@v2, BRANCH-PUBLIC-PRODUCT-DECODE-FORM-MISMATCH, BRANCH-PUBLIC-PRODUCT-DECODE-MALFORMED-OR-INVARIANT-REFUSAL@v2
/// Contract: VerifyingKeyProduct, SignatureMessageProduct, DigitalSignatureProduct, and SignatureVerificationProduct round-trip valid views, project form_descriptor, refuse form mismatches, and refuse empty, bad-version, truncated, trailing, non-canonical, and invalid-nonce frames while surfacing KeyCommitment and IntentAndVoucherForms sources.
/// Arrange: valid composite/classical product instances and raw malformed wire encodings across all four public products.
/// Act: inspect form_descriptor(), decode valid receipts, decode under mismatched accepted_form, and decode empty, unsupported-version, truncated, trailing, non-canonical, unknown-scheme, and zero-voucher-nonce frames.
/// Assert: form_descriptor() projects each product's closed descriptor, valid views round-trip identically, form mismatches return their exact *FormMismatch error, and corrupt wire frames fail closed with exact outer and Error::source values.
#[test]
fn public_products_encode_inspect_decode_and_refuse_malformed_wire_frames() {
    // Arrange
    let vk_view = build_verifying_key_view(VerifyingKeyViewOverrides {
        scheme_id: Some(SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512),
        usage_isolation: Some(SignatureKeyUsageIsolation::CompositeExclusiveNoComponentReuse),
        ..VerifyingKeyViewOverrides::default()
    });
    let vk = build_verifying_key_product(VerifyingKeyConstructorParamsOverrides {
        form_descriptor: Some(VerifyingKeyFormDescriptor::CompositeMlDsa87P384),
        view: Some(vk_view.clone()),
    });
    let msg_view = build_signature_message_view(SignatureMessageViewOverrides {
        layer_role: Some(SignatureLayerRole::ClaimVoucherAttestation),
        context_policy: Some(SignatureContextPolicy::RequiredNonEmpty),
        ..SignatureMessageViewOverrides::default()
    });
    let msg = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
        form_descriptor: Some(SignatureMessageFormDescriptor::ClaimVoucherNonEmptyContext),
        view: Some(msg_view.clone()),
    });
    let sig_view = build_digital_signature_view(DigitalSignatureViewOverrides {
        scheme_id: Some(SignatureSchemeId::EcdsaP384),
        layer_role: Some(SignatureLayerRole::UpstreamIngestAttestation),
        context_policy: Some(SignatureContextPolicy::EmptyExternalStandard),
        ..DigitalSignatureViewOverrides::default()
    });
    let sig = build_digital_signature_product(DigitalSignatureConstructorParamsOverrides {
        form_descriptor: Some(DigitalSignatureFormDescriptor::EcdsaP384),
        view: Some(sig_view.clone()),
    });
    let ver_view = build_signature_verification_view(SignatureVerificationViewOverrides {
        scheme_id: Some(SignatureSchemeId::Secp256k1),
        layer_role: Some(SignatureLayerRole::BaseChainAccountAndIntent),
        context_policy: Some(SignatureContextPolicy::EmptyExternalStandard),
        ..SignatureVerificationViewOverrides::default()
    });
    let ver =
        build_signature_verification_product(SignatureVerificationConstructorParamsOverrides {
            form_descriptor: Some(SignatureVerificationFormDescriptor::Secp256k1),
            view: Some(ver_view),
        });

    let empty_vk = VerifyingKeyProduct {
        form_descriptor: VerifyingKeyFormDescriptor::MlDsa87,
        encoding: Vec::new(),
    };
    let bad_ver_vk = VerifyingKeyProduct {
        form_descriptor: VerifyingKeyFormDescriptor::MlDsa87,
        encoding: vec![9_u8, 0, 1],
    };
    let truncated_vk = VerifyingKeyProduct {
        form_descriptor: VerifyingKeyFormDescriptor::MlDsa87,
        encoding: vec![SignatureEncodingVersion::V1.wire_code(), 0x00],
    };
    let mut trailing_sig_bytes = sig.encoding.clone();
    trailing_sig_bytes.push(0xFE);
    let trailing_sig = DigitalSignatureProduct {
        form_descriptor: DigitalSignatureFormDescriptor::EcdsaP384,
        encoding: trailing_sig_bytes,
    };
    let mut non_canonical_vk_bytes = vk.encoding.clone();
    non_canonical_vk_bytes[68] = 7_u8;
    let non_canonical_vk = VerifyingKeyProduct {
        form_descriptor: VerifyingKeyFormDescriptor::CompositeMlDsa87P384,
        encoding: non_canonical_vk_bytes,
    };
    let mut unknown_scheme_ver_bytes = ver.encoding.clone();
    unknown_scheme_ver_bytes[1] = 0x00;
    unknown_scheme_ver_bytes[2] = 0x00;
    let unknown_scheme_ver = SignatureVerificationProduct {
        form_descriptor: SignatureVerificationFormDescriptor::Secp256k1,
        encoding: unknown_scheme_ver_bytes,
    };

    let mut zero_voucher_msg_bytes = vec![
        SignatureEncodingVersion::V1.wire_code(),
        SignatureLayerRole::ClaimVoucherAttestation.wire_code(),
        SignatureContextPolicy::RequiredNonEmpty.wire_code(),
    ];
    zero_voucher_msg_bytes.extend_from_slice(&3_u32.to_be_bytes());
    zero_voucher_msg_bytes.extend_from_slice(b"ctx");
    zero_voucher_msg_bytes.push(SignatureReplayBindingKind::ExplicitVoucherIdentifier.wire_code());
    zero_voucher_msg_bytes.push(ReplayKeyingModeIdentifier::VoucherIdentifier.wire_code());
    zero_voucher_msg_bytes.extend_from_slice(&0_u64.to_be_bytes());
    zero_voucher_msg_bytes.extend_from_slice(&4_u32.to_be_bytes());
    zero_voucher_msg_bytes.extend_from_slice(b"body");
    let zero_voucher_msg = SignatureMessageProduct {
        form_descriptor: SignatureMessageFormDescriptor::ClaimVoucherNonEmptyContext,
        encoding: zero_voucher_msg_bytes,
    };

    // Act
    let decoded_vk = vk.decode_receipt(build_verifying_key_receipt_params(
        VerifyingKeyReceiptParamsOverrides {
            accepted_form: Some(VerifyingKeyFormDescriptor::CompositeMlDsa87P384),
        },
    ));
    let decoded_msg = msg.decode_receipt(build_signature_message_receipt_params(
        SignatureMessageReceiptParamsOverrides {
            accepted_form: Some(SignatureMessageFormDescriptor::ClaimVoucherNonEmptyContext),
        },
    ));
    let decoded_sig = sig.decode_receipt(build_digital_signature_receipt_params(
        DigitalSignatureReceiptParamsOverrides {
            accepted_form: Some(DigitalSignatureFormDescriptor::EcdsaP384),
        },
    ));
    let decoded_ver = ver.decode_receipt(build_signature_verification_receipt_params(
        SignatureVerificationReceiptParamsOverrides {
            accepted_form: Some(SignatureVerificationFormDescriptor::Secp256k1),
        },
    ));

    let vk_mismatch = vk.decode_receipt(build_verifying_key_receipt_params(
        VerifyingKeyReceiptParamsOverrides {
            accepted_form: Some(VerifyingKeyFormDescriptor::Ed25519),
        },
    ));
    let msg_mismatch = msg.decode_receipt(build_signature_message_receipt_params(
        SignatureMessageReceiptParamsOverrides {
            accepted_form: Some(SignatureMessageFormDescriptor::DidRfc9964EmptyContext),
        },
    ));
    let sig_mismatch = sig.decode_receipt(build_digital_signature_receipt_params(
        DigitalSignatureReceiptParamsOverrides {
            accepted_form: Some(DigitalSignatureFormDescriptor::MlDsa87),
        },
    ));
    let ver_mismatch = ver.decode_receipt(build_signature_verification_receipt_params(
        SignatureVerificationReceiptParamsOverrides {
            accepted_form: Some(SignatureVerificationFormDescriptor::MlDsa87),
        },
    ));

    let empty_res = empty_vk.decode_receipt(build_verifying_key_receipt_params(
        VerifyingKeyReceiptParamsOverrides::default(),
    ));
    let bad_ver_res = bad_ver_vk.decode_receipt(build_verifying_key_receipt_params(
        VerifyingKeyReceiptParamsOverrides::default(),
    ));
    let trunc_res = truncated_vk.decode_receipt(build_verifying_key_receipt_params(
        VerifyingKeyReceiptParamsOverrides::default(),
    ));
    let trail_res = trailing_sig.decode_receipt(build_digital_signature_receipt_params(
        DigitalSignatureReceiptParamsOverrides {
            accepted_form: Some(DigitalSignatureFormDescriptor::EcdsaP384),
        },
    ));
    let non_canon_res = non_canonical_vk.decode_receipt(build_verifying_key_receipt_params(
        VerifyingKeyReceiptParamsOverrides {
            accepted_form: Some(VerifyingKeyFormDescriptor::CompositeMlDsa87P384),
        },
    ));
    let unknown_scheme_err = unknown_scheme_ver
        .decode_receipt(build_signature_verification_receipt_params(
            SignatureVerificationReceiptParamsOverrides {
                accepted_form: Some(SignatureVerificationFormDescriptor::Secp256k1),
            },
        ))
        .expect_err("0x0000 u16 scheme code must fail closed");
    let zero_voucher_err = zero_voucher_msg
        .decode_receipt(build_signature_message_receipt_params(
            SignatureMessageReceiptParamsOverrides {
                accepted_form: Some(SignatureMessageFormDescriptor::ClaimVoucherNonEmptyContext),
            },
        ))
        .expect_err("zero VoucherNonce in message frame must fail closed");

    // Assert
    assert_eq!(
        vk.form_descriptor(),
        VerifyingKeyFormDescriptor::CompositeMlDsa87P384
    );
    assert_eq!(
        msg.form_descriptor(),
        SignatureMessageFormDescriptor::ClaimVoucherNonEmptyContext
    );
    assert_eq!(
        sig.form_descriptor(),
        DigitalSignatureFormDescriptor::EcdsaP384
    );
    assert_eq!(
        ver.form_descriptor(),
        SignatureVerificationFormDescriptor::Secp256k1
    );
    assert_eq!(decoded_vk, Ok(vk_view));
    assert_eq!(decoded_msg, Ok(msg_view));
    assert_eq!(decoded_sig, Ok(sig_view));
    assert_eq!(decoded_ver, Ok(ver_view));

    assert_eq!(
        vk_mismatch,
        Err(SignatureDeclarationError::VerifyingKeyFormMismatch {
            expected_form: VerifyingKeyFormDescriptor::Ed25519,
            actual_form: VerifyingKeyFormDescriptor::CompositeMlDsa87P384,
        })
    );
    assert_eq!(
        msg_mismatch,
        Err(SignatureDeclarationError::SignatureMessageFormMismatch {
            expected_form: SignatureMessageFormDescriptor::DidRfc9964EmptyContext,
            actual_form: SignatureMessageFormDescriptor::ClaimVoucherNonEmptyContext,
        })
    );
    assert_eq!(
        sig_mismatch,
        Err(SignatureDeclarationError::DigitalSignatureFormMismatch {
            expected_form: DigitalSignatureFormDescriptor::MlDsa87,
            actual_form: DigitalSignatureFormDescriptor::EcdsaP384,
        })
    );
    assert_eq!(
        ver_mismatch,
        Err(
            SignatureDeclarationError::SignatureVerificationFormMismatch {
                expected_form: SignatureVerificationFormDescriptor::MlDsa87,
                actual_form: SignatureVerificationFormDescriptor::Secp256k1,
            }
        )
    );
    assert_eq!(
        empty_res,
        Err(SignatureDeclarationError::EmptyProductEncoding)
    );
    assert_eq!(
        bad_ver_res,
        Err(SignatureDeclarationError::UnsupportedEncodingVersion { wire_code: 9_u8 })
    );
    assert_eq!(
        trunc_res,
        Err(SignatureDeclarationError::TruncatedProductFrame {
            expected_min_bytes: 3,
            actual_bytes: 2,
        })
    );
    assert_eq!(
        trail_res,
        Err(SignatureDeclarationError::TrailingUnconsumedBytes {
            expected_bytes: sig.encoding.len(),
            actual_bytes: sig.encoding.len() + 1,
        })
    );
    assert_eq!(
        non_canon_res,
        Err(SignatureDeclarationError::NonCanonicalProductEncoding)
    );

    let expected_kc = KeyCommitmentError::UnknownU16WireCode {
        domain: KeyCommitmentDomain::SignatureScheme,
        wire_code: 0x0000,
    };
    assert_eq!(
        unknown_scheme_err,
        SignatureDeclarationError::KeyCommitment(expected_kc.clone())
    );
    assert_eq!(
        unknown_scheme_err
            .source()
            .and_then(|src| src.downcast_ref::<KeyCommitmentError>()),
        Some(&expected_kc)
    );
    let expected_iv = IntentAndVoucherFormsError::ZeroVoucherNonce;
    assert_eq!(
        zero_voucher_err,
        SignatureDeclarationError::IntentAndVoucherForms(expected_iv.clone())
    );
    assert_eq!(
        zero_voucher_err
            .source()
            .and_then(|src| src.downcast_ref::<IntentAndVoucherFormsError>()),
        Some(&expected_iv)
    );
} // public_products_encode_inspect_decode_and_refuse_malformed_wire_frames
