//! Wycheproof `ECDSA P-256 SHA-256` vector checks covering exact 64-byte `[0x30, 0x3E, 0x02]`
//! `ASN.1 DER` disambiguation, non-canonical `DER` mutations, off-curve `SEC1` point refusal,
//! and cross-domain/cross-layer `CT-ECDSA-P256-CTX-V1` transcript isolation for [`super`]
//! (`CR-03`, `LC08`).

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use p256::elliptic_curve::ff::PrimeField as _;
use p256::elliptic_curve::point::AffineCoordinates as _;
use p256::elliptic_curve::sec1::ToSec1Point as _;
use p256::{ProjectivePoint, Scalar};
use signature_port::declaration::{
    DigitalSignatureConstructorParamsOverrides, DigitalSignatureReceiptParamsOverrides,
    DigitalSignatureViewOverrides, SignatureMessageConstructorParamsOverrides,
    SignatureMessageFormDescriptor, SignatureMessageViewOverrides, SignatureOperationKind,
    SignatureStagePlanParamsInputOverrides, SigningKeyConstructorParamsOverrides,
    SigningKeyViewOverrides, SigningMaterialSlot, VerifyingKeyConstructorParamsOverrides,
    VerifyingKeyViewOverrides, build_digital_signature_product,
    build_digital_signature_receipt_params, build_digital_signature_view,
    build_signature_message_product, build_signature_message_view,
    build_signature_stage_plan_params, build_signing_key_product, build_signing_key_view,
    build_verifying_key_product, build_verifying_key_view,
};
use signature_port::error::{
    SignatureErrorCause, SignatureErrorConstructorParamsOverrides, build_signature_error,
};
use signature_port::port::{
    ISignaturePort, SignatureSignInputOverrides, SignatureSignParamsOverrides,
    SignatureSignPayloadOverrides, SignatureVerifyInputOverrides, SignatureVerifyParamsOverrides,
    SignatureVerifyPayloadOverrides, build_signature_sign_input, build_signature_sign_params,
    build_signature_sign_payload, build_signature_verify_input, build_signature_verify_params,
    build_signature_verify_payload,
};

use crate::declaration::{
    P256_MEMBER_IDENTIFIER, P256_SCHEME_ID, P256_SIGNATURE_FORM, P256_SIGNING_KEY_FORM,
    P256_VERIFYING_KEY_FORM,
};
use crate::error::{
    P256Error, P256ErrorClassification, P256ErrorParamsOverrides, P256VerifyErrorReason,
    build_p256_error,
};

use super::test::{compute_ct_key_commitment, decode_hex, poll_ready};
use super::test_vectors::{encode_canonical_der_signature, encode_der_uint, rfc6979_a25_keypair};
use super::{P256SignatureConcreteParamsOverrides, build_p256_signature_concrete};

/// Covers: CR-03@v2, LC08, BRANCH-VERIFY-SUCCESS@v2, BRANCH-VERIFY-REFUSE-INVALID-SIGNATURE-ENCODING@v2, BRANCH-VERIFY-REFUSE-INVALID-VERIFYING-KEY-ENCODING@v2, BRANCH-VERIFY-REFUSE-VERIFICATION-FAILED@v2
/// Contract: verify disambiguates exact 64-byte canonical ASN.1 DER signatures starting with [0x30, 0x3E, 0x02], rejects Wycheproof non-canonical DER encodings (trailing bytes, long-form length, unnecessary leading zero, negative integer, zero r, and r >= n) as InvalidSignatureEncoding, rejects off-curve SEC1 points as InvalidVerifyingKeyEncoding, and isolates cross-domain and cross-layer transcripts as VerificationFailed.
/// Arrange: RFC 6979 A.2.5 keypair, a cryptographically valid P-256 signature over b"abc" whose canonical ASN.1 DER encoding is exact 64 bytes starting with [0x30, 0x3E, 0x02], six Wycheproof invalid DER mutations, an off-curve uncompressed SEC1 point, and ClaimVoucher/BaseIntent signatures testing cross-domain and cross-layer substitution.
/// Act: invoke ISignaturePort::verify over each valid and invalid case.
/// Assert: exact 64-byte DER verifies Ok, every invalid DER mutation equals whole SignatureError and downcast P256Error with InvalidSignatureEncoding, off-curve SEC1 point equals whole SignatureError and downcast P256Error with InvalidVerifyingKeyEncoding, and both cross-domain and cross-layer substitutions equal whole SignatureError and downcast P256Error with VerificationFailed.
#[test]
fn wycheproof_der_disambiguation_invalid_der_invalid_sec1_and_domain_isolation() {
    // Arrange
    let concrete = build_p256_signature_concrete(P256SignatureConcreteParamsOverrides::default());
    let port: &dyn ISignaturePort = &concrete;
    let keypair = rfc6979_a25_keypair();
    let form = SignatureMessageFormDescriptor::UpstreamIngestEmptyContext;
    let verify_plan = build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
        operation: Some(SignatureOperationKind::Verify),
        layer_role: Some(form.layer_role()),
        context_policy: Some(form.context_policy()),
        ..SignatureStagePlanParamsInputOverrides::default()
    });
    let compressed_vk = build_verifying_key_product(VerifyingKeyConstructorParamsOverrides {
        form_descriptor: Some(P256_VERIFYING_KEY_FORM),
        view: Some(build_verifying_key_view(VerifyingKeyViewOverrides {
            scheme_id: Some(P256_SCHEME_ID),
            key_commitment: Some(keypair.compressed_commitment),
            public_key_bytes: Some(keypair.compressed_public_key.clone()),
            ..VerifyingKeyViewOverrides::default()
        })),
    });
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());

    // Exact 64-byte [0x30, 0x3E, 0x02] canonical DER signature over b"abc" (SHA-256).
    let sha256_abc_arr: [u8; 32] =
        match decode_hex("BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD")
            .try_into()
        {
            Ok(arr) => arr,
            Err(_) => unreachable!("SHA-256 digest is 32 bytes"),
        };
    let Some(z) = Option::<Scalar>::from(Scalar::from_repr(sha256_abc_arr.into())) else {
        unreachable!("SHA-256('abc') < P-256 order n");
    };
    let mut found_r_point: Option<(p256::AffinePoint, [u8; 32])> = None;
    for low_byte in 1_u8..=255_u8 {
        let mut compressed = [0_u8; 33];
        compressed[0] = 0x02_u8;
        compressed[7] = 0x01_u8;
        compressed[32] = low_byte;
        if let Ok(vk) = p256::ecdsa::VerifyingKey::from_sec1_bytes(&compressed) {
            let affine = *vk.as_affine();
            let mut r_bytes = [0_u8; 32];
            r_bytes.copy_from_slice(affine.x().as_slice());
            found_r_point = Some((affine, r_bytes));
            break;
        }
    }
    let Some((r_affine, r_bytes)) = found_r_point else {
        unreachable!("must find a valid P-256 point with 6 leading zero bytes in x");
    };
    let Some(r_scalar) = Option::<Scalar>::from(Scalar::from_repr(r_bytes.into())) else {
        unreachable!("r_bytes < P-256 order n");
    };
    let mut s_bytes = [0x11_u8; 32];
    s_bytes[0] = 0x01_u8;
    let Some(s_scalar) = Option::<Scalar>::from(Scalar::from_repr(s_bytes.into())) else {
        unreachable!("s_bytes < P-256 order n");
    };
    let Some(r_inv) = Option::<Scalar>::from(r_scalar.invert()) else {
        unreachable!("non-zero r_scalar is invertible");
    };
    let q_point =
        (ProjectivePoint::from(r_affine) * s_scalar - ProjectivePoint::GENERATOR * z) * r_inv;
    let q_compressed = q_point.to_affine().to_sec1_point(true).as_bytes().to_vec();
    let q_commitment = compute_ct_key_commitment(&q_compressed);
    let q_vk = build_verifying_key_product(VerifyingKeyConstructorParamsOverrides {
        form_descriptor: Some(P256_VERIFYING_KEY_FORM),
        view: Some(build_verifying_key_view(VerifyingKeyViewOverrides {
            scheme_id: Some(P256_SCHEME_ID),
            key_commitment: Some(q_commitment),
            public_key_bytes: Some(q_compressed),
            ..VerifyingKeyViewOverrides::default()
        })),
    });

    let der64_bytes = encode_canonical_der_signature(&r_bytes, &s_bytes);
    assert_eq!(der64_bytes.len(), 64);
    assert!(der64_bytes.starts_with(&[0x30_u8, 0x3E_u8, 0x02_u8]));
    let der64_msg = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
        form_descriptor: Some(form),
        view: Some(build_signature_message_view(
            SignatureMessageViewOverrides {
                layer_role: Some(form.layer_role()),
                context_policy: Some(form.context_policy()),
                message_bytes: Some(b"abc".to_vec()),
                ..SignatureMessageViewOverrides::default()
            },
        )),
    });
    let der64_sig = build_digital_signature_product(DigitalSignatureConstructorParamsOverrides {
        form_descriptor: Some(P256_SIGNATURE_FORM),
        view: Some(build_digital_signature_view(
            DigitalSignatureViewOverrides {
                scheme_id: Some(P256_SCHEME_ID),
                layer_role: Some(form.layer_role()),
                context_policy: Some(form.context_policy()),
                signer_key_commitment: Some(q_commitment),
                signature_bytes: Some(der64_bytes.clone()),
                ..DigitalSignatureViewOverrides::default()
            },
        )),
    });

    // Act & Assert 1: exact 64-byte [0x30, 0x3E, 0x02] DER verifies Ok.
    let der64_outcome = poll_ready(port.verify(
        build_signature_verify_params(SignatureVerifyParamsOverrides {
            plan_params: Some(verify_plan.clone()),
        }),
        build_signature_verify_payload(SignatureVerifyPayloadOverrides {
            idempotency_key: Some(stage_key),
            input: Some(build_signature_verify_input(
                SignatureVerifyInputOverrides {
                    verifying_key: Some(q_vk),
                    message: Some(der64_msg.clone()),
                    signature: Some(der64_sig),
                },
            )),
        }),
    ));
    assert!(der64_outcome.is_ok());

    // Arrange, Act & Assert 2: Wycheproof invalid DER mutations (trailing byte, BER long-form
    // length, unnecessary leading zero, negative integer, zero r, and r == n).
    let mut trailing_byte_der = der64_bytes.clone();
    trailing_byte_der.push(0x00_u8);
    let mut ber_long_len = vec![0x30_u8, 0x81_u8, 0x3E_u8];
    ber_long_len.extend_from_slice(&der64_bytes[2..]);
    let valid_s_tlv = encode_der_uint(&[0x22_u8; 32]);
    let mut non_minimal_r = vec![0x02_u8, 0x21_u8, 0x00_u8, 0x01_u8];
    non_minimal_r.extend_from_slice(&[0x11_u8; 31]);
    let mut overpadded_der = vec![
        0x30_u8,
        u8::try_from(non_minimal_r.len().saturating_add(valid_s_tlv.len())).unwrap_or(0),
    ];
    overpadded_der.extend_from_slice(&non_minimal_r);
    overpadded_der.extend_from_slice(&valid_s_tlv);
    let mut neg_r = vec![0x02_u8, 0x20_u8, 0x80_u8];
    neg_r.extend_from_slice(&[0x11_u8; 31]);
    let mut negative_r_der = vec![
        0x30_u8,
        u8::try_from(neg_r.len().saturating_add(valid_s_tlv.len())).unwrap_or(0),
    ];
    negative_r_der.extend_from_slice(&neg_r);
    negative_r_der.extend_from_slice(&valid_s_tlv);
    let mut zero_r_der = vec![0x30_u8, 0x40_u8, 0x02_u8, 0x01_u8, 0x00_u8];
    zero_r_der.extend_from_slice(&valid_s_tlv);
    zero_r_der.resize(65, 0x00_u8);
    let n_bytes = decode_hex("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551");
    let r_eq_n_der = encode_canonical_der_signature(&n_bytes, &[0x22_u8; 32]);

    for (label, bad_der) in [
        ("trailing_byte_der", trailing_byte_der),
        ("ber_long_len", ber_long_len),
        ("overpadded_der", overpadded_der),
        ("negative_r_der", negative_r_der),
        ("zero_r_der", zero_r_der),
        ("r_eq_n_der", r_eq_n_der),
    ] {
        let bad_sig = build_digital_signature_product(DigitalSignatureConstructorParamsOverrides {
            form_descriptor: Some(P256_SIGNATURE_FORM),
            view: Some(build_digital_signature_view(
                DigitalSignatureViewOverrides {
                    scheme_id: Some(P256_SCHEME_ID),
                    layer_role: Some(form.layer_role()),
                    context_policy: Some(form.context_policy()),
                    signer_key_commitment: Some(keypair.compressed_commitment),
                    signature_bytes: Some(bad_der),
                    ..DigitalSignatureViewOverrides::default()
                },
            )),
        });
        let outcome = poll_ready(port.verify(
            build_signature_verify_params(SignatureVerifyParamsOverrides {
                plan_params: Some(verify_plan.clone()),
            }),
            build_signature_verify_payload(SignatureVerifyPayloadOverrides {
                idempotency_key: Some(stage_key),
                input: Some(build_signature_verify_input(
                    SignatureVerifyInputOverrides {
                        verifying_key: Some(compressed_vk.clone()),
                        message: Some(der64_msg.clone()),
                        signature: Some(bad_sig),
                    },
                )),
            }),
        ));
        let Err(err) = outcome else {
            unreachable!("Wycheproof invalid DER case {label} must fail");
        };
        let expected_member = build_p256_error(P256ErrorParamsOverrides {
            classification: Some(P256ErrorClassification::Verify {
                reason: P256VerifyErrorReason::InvalidSignatureEncoding,
            }),
        });
        let expected_outer = build_signature_error(SignatureErrorConstructorParamsOverrides {
            member_identifier: Some(P256_MEMBER_IDENTIFIER),
            operation: Some(SignatureOperationKind::Verify),
            stage_idempotency_key: Some(Some(stage_key)),
            cause: Some(SignatureErrorCause::MemberSource(Box::new(
                build_p256_error(P256ErrorParamsOverrides {
                    classification: Some(P256ErrorClassification::Verify {
                        reason: P256VerifyErrorReason::InvalidSignatureEncoding,
                    }),
                }),
            ))),
            ..SignatureErrorConstructorParamsOverrides::default()
        });
        assert_eq!(err, expected_outer, "{label}");
        assert_eq!(
            err.downcast_member_source::<P256Error>(),
            Some(&expected_member),
            "{label}",
        );
    }

    // Arrange, Act & Assert 3: Off-curve uncompressed SEC1 point (04 || x=1 || y=1).
    let mut off_curve = vec![0x04_u8];
    off_curve.extend_from_slice(&[0_u8; 31]);
    off_curve.push(1_u8);
    off_curve.extend_from_slice(&[0_u8; 31]);
    off_curve.push(1_u8);
    let off_curve_commit = compute_ct_key_commitment(&off_curve);
    let off_curve_vk = build_verifying_key_product(VerifyingKeyConstructorParamsOverrides {
        form_descriptor: Some(P256_VERIFYING_KEY_FORM),
        view: Some(build_verifying_key_view(VerifyingKeyViewOverrides {
            scheme_id: Some(P256_SCHEME_ID),
            key_commitment: Some(off_curve_commit),
            public_key_bytes: Some(off_curve),
            ..VerifyingKeyViewOverrides::default()
        })),
    });
    let off_curve_sig =
        build_digital_signature_product(DigitalSignatureConstructorParamsOverrides {
            form_descriptor: Some(P256_SIGNATURE_FORM),
            view: Some(build_digital_signature_view(
                DigitalSignatureViewOverrides {
                    scheme_id: Some(P256_SCHEME_ID),
                    layer_role: Some(form.layer_role()),
                    context_policy: Some(form.context_policy()),
                    signer_key_commitment: Some(off_curve_commit),
                    signature_bytes: Some(der64_bytes),
                    ..DigitalSignatureViewOverrides::default()
                },
            )),
        });
    let Err(off_curve_err) = poll_ready(port.verify(
        build_signature_verify_params(SignatureVerifyParamsOverrides {
            plan_params: Some(verify_plan),
        }),
        build_signature_verify_payload(SignatureVerifyPayloadOverrides {
            idempotency_key: Some(stage_key),
            input: Some(build_signature_verify_input(
                SignatureVerifyInputOverrides {
                    verifying_key: Some(off_curve_vk),
                    message: Some(der64_msg),
                    signature: Some(off_curve_sig),
                },
            )),
        }),
    )) else {
        unreachable!("off-curve SEC1 point must be refused");
    };
    let expected_off_curve_member = build_p256_error(P256ErrorParamsOverrides {
        classification: Some(P256ErrorClassification::Verify {
            reason: P256VerifyErrorReason::InvalidVerifyingKeyEncoding,
        }),
    });
    let expected_off_curve_outer =
        build_signature_error(SignatureErrorConstructorParamsOverrides {
            member_identifier: Some(P256_MEMBER_IDENTIFIER),
            operation: Some(SignatureOperationKind::Verify),
            stage_idempotency_key: Some(Some(stage_key)),
            cause: Some(SignatureErrorCause::MemberSource(Box::new(
                build_p256_error(P256ErrorParamsOverrides {
                    classification: Some(P256ErrorClassification::Verify {
                        reason: P256VerifyErrorReason::InvalidVerifyingKeyEncoding,
                    }),
                }),
            ))),
            ..SignatureErrorConstructorParamsOverrides::default()
        });
    assert_eq!(off_curve_err, expected_off_curve_outer);
    assert_eq!(
        off_curve_err.downcast_member_source::<P256Error>(),
        Some(&expected_off_curve_member),
    );

    // Arrange, Act & Assert 4: Cross-domain (ctx.alpha vs ctx.beta) and cross-layer
    // (ClaimVoucherNonEmptyContext vs BaseChainExplicitContextIntent) transcript isolation.
    let voucher_form = SignatureMessageFormDescriptor::ClaimVoucherNonEmptyContext;
    let base_form = SignatureMessageFormDescriptor::BaseChainExplicitContextIntent;
    let compressed_sk = build_signing_key_product(SigningKeyConstructorParamsOverrides {
        form_descriptor: Some(P256_SIGNING_KEY_FORM),
        view: Some(build_signing_key_view(SigningKeyViewOverrides {
            scheme_id: Some(P256_SCHEME_ID),
            public_key_commitment: Some(keypair.compressed_commitment),
            signing_key_material: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(P256_SIGNING_KEY_FORM.raw_key_secret_form_descriptor()),
                    secret_bytes: Some(keypair.scalar_bytes.to_vec()),
                },
            )),
            ..SigningKeyViewOverrides::default()
        })),
    });
    let voucher_msg_a =
        build_signature_message_product(SignatureMessageConstructorParamsOverrides {
            form_descriptor: Some(voucher_form),
            view: Some(build_signature_message_view(
                SignatureMessageViewOverrides {
                    layer_role: Some(voucher_form.layer_role()),
                    context_policy: Some(voucher_form.context_policy()),
                    domain_context: Some(b"ctx.alpha".to_vec()),
                    message_bytes: Some(b"same-body".to_vec()),
                    ..SignatureMessageViewOverrides::default()
                },
            )),
        });
    let voucher_msg_b =
        build_signature_message_product(SignatureMessageConstructorParamsOverrides {
            form_descriptor: Some(voucher_form),
            view: Some(build_signature_message_view(
                SignatureMessageViewOverrides {
                    layer_role: Some(voucher_form.layer_role()),
                    context_policy: Some(voucher_form.context_policy()),
                    domain_context: Some(b"ctx.beta".to_vec()),
                    message_bytes: Some(b"same-body".to_vec()),
                    ..SignatureMessageViewOverrides::default()
                },
            )),
        });
    let base_msg_same_ctx =
        build_signature_message_product(SignatureMessageConstructorParamsOverrides {
            form_descriptor: Some(base_form),
            view: Some(build_signature_message_view(
                SignatureMessageViewOverrides {
                    layer_role: Some(base_form.layer_role()),
                    context_policy: Some(base_form.context_policy()),
                    domain_context: Some(b"ctx.alpha".to_vec()),
                    message_bytes: Some(b"same-body".to_vec()),
                    ..SignatureMessageViewOverrides::default()
                },
            )),
        });
    let sig_voucher_a = match poll_ready(port.sign(
        build_signature_sign_params(SignatureSignParamsOverrides {
            plan_params: Some(build_signature_stage_plan_params(
                SignatureStagePlanParamsInputOverrides {
                    operation: Some(SignatureOperationKind::Sign),
                    layer_role: Some(voucher_form.layer_role()),
                    context_policy: Some(voucher_form.context_policy()),
                    ..SignatureStagePlanParamsInputOverrides::default()
                },
            )),
        }),
        build_signature_sign_payload(SignatureSignPayloadOverrides {
            input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                signing_material: Some(SigningMaterialSlot::Persistent(compressed_sk)),
                message: Some(voucher_msg_a),
            })),
            ..SignatureSignPayloadOverrides::default()
        }),
    )) {
        Ok(s) => s,
        Err(err) => unreachable!("valid context sign failed: {err}"),
    };
    let sig_voucher_bytes = match sig_voucher_a.decode_receipt(
        build_digital_signature_receipt_params(DigitalSignatureReceiptParamsOverrides {
            accepted_form: Some(P256_SIGNATURE_FORM),
        }),
    ) {
        Ok(v) => v.signature_bytes,
        Err(err) => unreachable!("valid signature decode failed: {err}"),
    };
    let rewrapped_base_sig =
        build_digital_signature_product(DigitalSignatureConstructorParamsOverrides {
            form_descriptor: Some(P256_SIGNATURE_FORM),
            view: Some(build_digital_signature_view(
                DigitalSignatureViewOverrides {
                    scheme_id: Some(P256_SCHEME_ID),
                    layer_role: Some(base_form.layer_role()),
                    context_policy: Some(base_form.context_policy()),
                    signer_key_commitment: Some(keypair.compressed_commitment),
                    signature_bytes: Some(sig_voucher_bytes),
                    ..DigitalSignatureViewOverrides::default()
                },
            )),
        });

    for (label, target_form, target_msg, target_sig) in [
        ("cross_domain", voucher_form, voucher_msg_b, sig_voucher_a),
        (
            "cross_layer",
            base_form,
            base_msg_same_ctx,
            rewrapped_base_sig,
        ),
    ] {
        let Err(err) = poll_ready(port.verify(
            build_signature_verify_params(SignatureVerifyParamsOverrides {
                plan_params: Some(build_signature_stage_plan_params(
                    SignatureStagePlanParamsInputOverrides {
                        operation: Some(SignatureOperationKind::Verify),
                        layer_role: Some(target_form.layer_role()),
                        context_policy: Some(target_form.context_policy()),
                        ..SignatureStagePlanParamsInputOverrides::default()
                    },
                )),
            }),
            build_signature_verify_payload(SignatureVerifyPayloadOverrides {
                idempotency_key: Some(stage_key),
                input: Some(build_signature_verify_input(
                    SignatureVerifyInputOverrides {
                        verifying_key: Some(compressed_vk.clone()),
                        message: Some(target_msg),
                        signature: Some(target_sig),
                    },
                )),
            }),
        )) else {
            unreachable!("{label} substitution must fail verification");
        };
        let expected_member = build_p256_error(P256ErrorParamsOverrides {
            classification: Some(P256ErrorClassification::Verify {
                reason: P256VerifyErrorReason::VerificationFailed,
            }),
        });
        let expected_outer = build_signature_error(SignatureErrorConstructorParamsOverrides {
            member_identifier: Some(P256_MEMBER_IDENTIFIER),
            operation: Some(SignatureOperationKind::Verify),
            stage_idempotency_key: Some(Some(stage_key)),
            cause: Some(SignatureErrorCause::MemberSource(Box::new(
                build_p256_error(P256ErrorParamsOverrides {
                    classification: Some(P256ErrorClassification::Verify {
                        reason: P256VerifyErrorReason::VerificationFailed,
                    }),
                }),
            ))),
            ..SignatureErrorConstructorParamsOverrides::default()
        });
        assert_eq!(err, expected_outer, "{label}");
        assert_eq!(
            err.downcast_member_source::<P256Error>(),
            Some(&expected_member),
            "{label}",
        );
    }
} // wycheproof_der_disambiguation_invalid_der_invalid_sec1_and_domain_isolation
