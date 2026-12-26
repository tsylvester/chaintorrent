//! Authoritative `RFC 6979` Section A.2.5 `ECDSA P-256 SHA-256` vector checks (low-`S`
//! canonical signing and high-`S` `ASN.1 DER` admission under `EmptyExternalStandard`) plus
//! canonical `ASN.1 DER` encoding helpers for [`super`] (`CR-03`, `LC08`).

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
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
use signature_port::port::{
    ISignaturePort, SignatureSignInputOverrides, SignatureSignParamsOverrides,
    SignatureSignPayloadOverrides, SignatureVerifyInputOverrides, SignatureVerifyParamsOverrides,
    SignatureVerifyPayloadOverrides, build_signature_sign_input, build_signature_sign_params,
    build_signature_sign_payload, build_signature_verify_input, build_signature_verify_params,
    build_signature_verify_payload,
};

use crate::declaration::{
    P256_SCHEME_ID, P256_SIGNATURE_FORM, P256_SIGNING_KEY_FORM, P256_VERIFYING_KEY_FORM,
};

use super::test::{P256TestKeypair, decode_hex, poll_ready};
use super::{P256SignatureConcreteParamsOverrides, build_p256_signature_concrete};

/// RFC 6979 Section A.2.5 ECDSA P-256 SHA-256 test key scalar (`x`).
const RFC6979_A25_SCALAR_HEX: &str =
    "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721";
/// RFC 6979 Section A.2.5 ECDSA P-256 uncompressed public key (`04 || Ux || Uy`).
const RFC6979_A25_PUB_UNCOMPRESSED_HEX: &str = "04\
    60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6\
    7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299";
/// RFC 6979 Section A.2.5 `message = "sample"` raw `r` and high-`S` `s` (`s > n/2`).
const RFC6979_A25_SAMPLE_R_HEX: &str =
    "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716";
const RFC6979_A25_SAMPLE_HIGH_S_HEX: &str =
    "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8";
/// Canonical low-`S` (`n - s`) for RFC 6979 Section A.2.5 `message = "sample"`.
const RFC6979_A25_SAMPLE_LOW_S_HEX: &str =
    "0834E36AD29A83BF2BC9385E491D6099C8FDF9D1ED67AA7EA5F51F93782857A9";
/// RFC 6979 Section A.2.5 `message = "test"` raw `r` and low-`S` `s`.
const RFC6979_A25_TEST_R_HEX: &str =
    "F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367";
const RFC6979_A25_TEST_S_HEX: &str =
    "019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083";

pub(super) fn rfc6979_a25_keypair() -> P256TestKeypair {
    let scalar: [u8; 32] = match decode_hex(RFC6979_A25_SCALAR_HEX).try_into() {
        Ok(arr) => arr,
        Err(_) => unreachable!("RFC 6979 scalar is 32 bytes"),
    };
    P256TestKeypair::from_scalar(scalar)
}

pub(super) fn encode_der_uint(big_endian_32: &[u8]) -> Vec<u8> {
    let first_non_zero = big_endian_32
        .iter()
        .position(|&byte| byte != 0_u8)
        .unwrap_or(big_endian_32.len().saturating_sub(1));
    let trimmed = &big_endian_32[first_non_zero..];
    let needs_zero_prefix = trimmed[0] >= 0x80_u8;
    let body_len = trimmed.len().saturating_add(usize::from(needs_zero_prefix));
    let body_len_u8 = match u8::try_from(body_len) {
        Ok(v) => v,
        Err(err) => unreachable!("P-256 integer DER length fits in u8: {err}"),
    };
    let mut out = Vec::with_capacity(body_len.saturating_add(2));
    out.push(0x02_u8);
    out.push(body_len_u8);
    if needs_zero_prefix {
        out.push(0x00_u8);
    }
    out.extend_from_slice(trimmed);
    out
}

pub(super) fn encode_canonical_der_signature(r: &[u8], s: &[u8]) -> Vec<u8> {
    let r_tlv = encode_der_uint(r);
    let s_tlv = encode_der_uint(s);
    let seq_len = r_tlv.len().saturating_add(s_tlv.len());
    let seq_len_u8 = match u8::try_from(seq_len) {
        Ok(v) => v,
        Err(err) => unreachable!("P-256 DER sequence length fits in u8: {err}"),
    };
    let mut der = Vec::with_capacity(seq_len.saturating_add(2));
    der.push(0x30_u8);
    der.push(seq_len_u8);
    der.extend_from_slice(&r_tlv);
    der.extend_from_slice(&s_tlv);
    der
}

/// Covers: CR-03@v2, LC08, BRANCH-SIGN-PERSISTENT-SUCCESS@v2, BRANCH-VERIFY-SUCCESS@v2
/// Contract: RFC 6979 Section A.2.5 P-256 SHA-256 signing matches exact low-S normalized r || s for "sample" and exact r || s for "test", and verify admits both fixed 64-byte r || s and canonical ASN.1 DER including high-S signatures under EmptyExternalStandard.
/// Arrange: RFC 6979 A.2.5 scalar x, uncompressed public key, "sample" and "test" UpstreamIngestEmptyContext messages, and canonical ASN.1 DER encoding of the original high-S "sample" signature.
/// Act: sign "sample" and "test" via ISignaturePort::sign, and verify the emitted low-S fixed signatures plus the external high-S ASN.1 DER signature via ISignaturePort::verify.
/// Assert: derived public key matches RFC 6979 A.2.5 bit-for-bit, emitted signatures match exact RFC 6979 low-S bytes, and both fixed low-S and canonical high-S DER signatures verify Ok.
#[test]
fn rfc6979_a25_vectors_match_low_s_signing_and_admit_high_s_der_verification() {
    // Arrange
    let concrete = build_p256_signature_concrete(P256SignatureConcreteParamsOverrides::default());
    let port: &dyn ISignaturePort = &concrete;
    let keypair = rfc6979_a25_keypair();
    assert_eq!(
        keypair.uncompressed_public_key,
        decode_hex(RFC6979_A25_PUB_UNCOMPRESSED_HEX),
    );

    let form = SignatureMessageFormDescriptor::UpstreamIngestEmptyContext;
    let sign_plan = build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
        operation: Some(SignatureOperationKind::Sign),
        layer_role: Some(form.layer_role()),
        context_policy: Some(form.context_policy()),
        ..SignatureStagePlanParamsInputOverrides::default()
    });
    let verify_plan = build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
        operation: Some(SignatureOperationKind::Verify),
        layer_role: Some(form.layer_role()),
        context_policy: Some(form.context_policy()),
        ..SignatureStagePlanParamsInputOverrides::default()
    });
    let sample_msg = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
        form_descriptor: Some(form),
        view: Some(build_signature_message_view(
            SignatureMessageViewOverrides {
                layer_role: Some(form.layer_role()),
                context_policy: Some(form.context_policy()),
                message_bytes: Some(b"sample".to_vec()),
                ..SignatureMessageViewOverrides::default()
            },
        )),
    });
    let test_msg = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
        form_descriptor: Some(form),
        view: Some(build_signature_message_view(
            SignatureMessageViewOverrides {
                layer_role: Some(form.layer_role()),
                context_policy: Some(form.context_policy()),
                message_bytes: Some(b"test".to_vec()),
                ..SignatureMessageViewOverrides::default()
            },
        )),
    });
    let persistent_key = build_signing_key_product(SigningKeyConstructorParamsOverrides {
        form_descriptor: Some(P256_SIGNING_KEY_FORM),
        view: Some(build_signing_key_view(SigningKeyViewOverrides {
            scheme_id: Some(P256_SCHEME_ID),
            public_key_commitment: Some(keypair.uncompressed_commitment),
            signing_key_material: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(P256_SIGNING_KEY_FORM.raw_key_secret_form_descriptor()),
                    secret_bytes: Some(keypair.scalar_bytes.to_vec()),
                },
            )),
            ..SigningKeyViewOverrides::default()
        })),
    });
    let verifying_key = build_verifying_key_product(VerifyingKeyConstructorParamsOverrides {
        form_descriptor: Some(P256_VERIFYING_KEY_FORM),
        view: Some(build_verifying_key_view(VerifyingKeyViewOverrides {
            scheme_id: Some(P256_SCHEME_ID),
            key_commitment: Some(keypair.uncompressed_commitment),
            public_key_bytes: Some(keypair.uncompressed_public_key.clone()),
            ..VerifyingKeyViewOverrides::default()
        })),
    });

    // Act
    let sample_sig_out = poll_ready(port.sign(
        build_signature_sign_params(SignatureSignParamsOverrides {
            plan_params: Some(sign_plan.clone()),
        }),
        build_signature_sign_payload(SignatureSignPayloadOverrides {
            input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                signing_material: Some(SigningMaterialSlot::Persistent(persistent_key.clone())),
                message: Some(sample_msg.clone()),
            })),
            ..SignatureSignPayloadOverrides::default()
        }),
    ));
    let test_sig_out = poll_ready(port.sign(
        build_signature_sign_params(SignatureSignParamsOverrides {
            plan_params: Some(sign_plan),
        }),
        build_signature_sign_payload(SignatureSignPayloadOverrides {
            input: Some(build_signature_sign_input(SignatureSignInputOverrides {
                signing_material: Some(SigningMaterialSlot::Persistent(persistent_key)),
                message: Some(test_msg.clone()),
            })),
            ..SignatureSignPayloadOverrides::default()
        }),
    ));

    // Assert
    let Ok(sample_sig) = sample_sig_out else {
        unreachable!("RFC 6979 sample sign failed");
    };
    let Ok(test_sig) = test_sig_out else {
        unreachable!("RFC 6979 test sign failed");
    };
    let sig_receipt_params =
        build_digital_signature_receipt_params(DigitalSignatureReceiptParamsOverrides {
            accepted_form: Some(P256_SIGNATURE_FORM),
        });
    let sample_view = match sample_sig.decode_receipt(sig_receipt_params) {
        Ok(v) => v,
        Err(err) => unreachable!("sample sig decode failed: {err}"),
    };
    let test_view = match test_sig.decode_receipt(sig_receipt_params) {
        Ok(v) => v,
        Err(err) => unreachable!("test sig decode failed: {err}"),
    };

    let mut expected_sample_low_s = decode_hex(RFC6979_A25_SAMPLE_R_HEX);
    expected_sample_low_s.extend_from_slice(&decode_hex(RFC6979_A25_SAMPLE_LOW_S_HEX));
    let mut expected_test_r_s = decode_hex(RFC6979_A25_TEST_R_HEX);
    expected_test_r_s.extend_from_slice(&decode_hex(RFC6979_A25_TEST_S_HEX));
    assert_eq!(sample_view.signature_bytes, expected_sample_low_s);
    assert_eq!(test_view.signature_bytes, expected_test_r_s);

    let high_s_der = encode_canonical_der_signature(
        &decode_hex(RFC6979_A25_SAMPLE_R_HEX),
        &decode_hex(RFC6979_A25_SAMPLE_HIGH_S_HEX),
    );
    let high_s_der_product =
        build_digital_signature_product(DigitalSignatureConstructorParamsOverrides {
            form_descriptor: Some(P256_SIGNATURE_FORM),
            view: Some(build_digital_signature_view(
                DigitalSignatureViewOverrides {
                    scheme_id: Some(P256_SCHEME_ID),
                    layer_role: Some(form.layer_role()),
                    context_policy: Some(form.context_policy()),
                    signer_key_commitment: Some(keypair.uncompressed_commitment),
                    signature_bytes: Some(high_s_der),
                    ..DigitalSignatureViewOverrides::default()
                },
            )),
        });

    for (message, signature) in [
        (sample_msg.clone(), sample_sig),
        (sample_msg, high_s_der_product),
        (test_msg, test_sig),
    ] {
        let verified = poll_ready(port.verify(
            build_signature_verify_params(SignatureVerifyParamsOverrides {
                plan_params: Some(verify_plan.clone()),
            }),
            build_signature_verify_payload(SignatureVerifyPayloadOverrides {
                input: Some(build_signature_verify_input(
                    SignatureVerifyInputOverrides {
                        verifying_key: Some(verifying_key.clone()),
                        message: Some(message),
                        signature: Some(signature),
                    },
                )),
                ..SignatureVerifyPayloadOverrides::default()
            }),
        ));
        assert!(verified.is_ok());
    }
} // rfc6979_a25_vectors_match_low_s_signing_and_admit_high_s_der_verification
