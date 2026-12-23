//! Unit tests proving `KMAC256` single-block and `MESSAGE_DIGEST_CHUNK_BYTES`-chunked fingerprinting across [`VerifyingKeyProduct`], [`SignatureMessageProduct`], [`DigitalSignatureProduct`], and [`SignatureVerificationProduct`] (`CR-03`, `X33`).

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, SecretWrapperError, build_secret_wrapper,
};
use protocol_products::deployment_identity::{
    MAX_PRODUCT_DIGEST_CONTEXT_BYTES, ProductKeyedDigestParamsOverrides,
    build_product_keyed_digest_params,
};

use super::{
    DigitalSignatureConstructorParamsOverrides, MESSAGE_DIGEST_CHUNK_BYTES,
    SignatureDeclarationError, SignatureMessageConstructorParamsOverrides,
    SignatureMessageFormDescriptor, SignatureMessageViewOverrides,
    SignatureVerificationConstructorParamsOverrides, VerifyingKeyConstructorParamsOverrides,
    build_digital_signature_product, build_signature_message_product, build_signature_message_view,
    build_signature_verification_product, build_verifying_key_product,
};

/// Covers: CR-03@v4, X33@v2, BRANCH-PUBLIC-PRODUCT-DIGEST-REFUSAL, BRANCH-PUBLIC-PRODUCT-DIGEST-VALID
/// Contract: public boundary products compute deterministic domain-separated KMAC256 digests (tags 3..=6), fold multi-chunk (> 32_768-byte) SignatureMessageProduct transcripts within SecretWrapper's 65_536-byte context ceiling, and refuse oversize contexts and empty digest keys.
/// Arrange: VerifyingKeyProduct, multi-chunk 70_000-byte SignatureMessageProduct (and last-byte-mutated counterpart), DigitalSignatureProduct, SignatureVerificationProduct, and valid/invalid ProductKeyedDigestParams.
/// Act: compute keyed_digest across all four products, repeat on the multi-chunk message and its mutated counterpart, and submit oversize context and empty digest_key.
/// Assert: multi-chunk message digest is deterministic and changes on final-chunk mutation, all four products produce distinct digests, oversize context returns DigestContextExceedsMaximum, and empty digest_key surfaces SecretWrapperError::EmptyDigestKey.
#[test]
fn public_products_compute_domain_separated_and_chunked_kmac256_digests_and_refuse_invalid_params()
{
    // Arrange
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let vk = build_verifying_key_product(VerifyingKeyConstructorParamsOverrides::default());
    let sig =
        build_digital_signature_product(DigitalSignatureConstructorParamsOverrides::default());
    let ver = build_signature_verification_product(
        SignatureVerificationConstructorParamsOverrides::default(),
    );
    let large_len = MESSAGE_DIGEST_CHUNK_BYTES * 2 + 4_464;
    let large_payload_a = vec![0x5A_u8; large_len];
    let mut large_payload_b = large_payload_a.clone();
    large_payload_b[large_len - 1] = 0x5B_u8;

    let msg_a = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
        form_descriptor: Some(SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext),
        view: Some(build_signature_message_view(
            SignatureMessageViewOverrides {
                message_bytes: Some(large_payload_a),
                ..SignatureMessageViewOverrides::default()
            },
        )),
    });
    let msg_b = build_signature_message_product(SignatureMessageConstructorParamsOverrides {
        form_descriptor: Some(SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext),
        view: Some(build_signature_message_view(
            SignatureMessageViewOverrides {
                message_bytes: Some(large_payload_b),
                ..SignatureMessageViewOverrides::default()
            },
        )),
    });

    let max_ctx = vec![0x22_u8; MAX_PRODUCT_DIGEST_CONTEXT_BYTES];
    let valid_params = build_product_keyed_digest_params(
        &secret,
        b"public-product-prf-key",
        &max_ctx,
        ProductKeyedDigestParamsOverrides,
    );
    let oversize_ctx = vec![0x22_u8; MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1];
    let oversize_params = build_product_keyed_digest_params(
        &secret,
        b"public-product-prf-key",
        &oversize_ctx,
        ProductKeyedDigestParamsOverrides,
    );
    let empty_key_params =
        build_product_keyed_digest_params(&secret, b"", b"ctx", ProductKeyedDigestParamsOverrides);

    // Act
    let d_vk = vk.keyed_digest(valid_params).expect("vk digest");
    let d_sig = sig.keyed_digest(valid_params).expect("sig digest");
    let d_ver = ver.keyed_digest(valid_params).expect("ver digest");
    let d_msg_a1 = msg_a
        .keyed_digest(valid_params)
        .expect("3-chunk message digest with 32 KiB caller context fits within 64 KiB");
    let d_msg_a2 = msg_a
        .keyed_digest(valid_params)
        .expect("3-chunk message digest is deterministic");
    let d_msg_b = msg_b
        .keyed_digest(valid_params)
        .expect("mutated 3-chunk message digest");
    let oversize_res = msg_a.keyed_digest(oversize_params);
    let empty_key_err = vk
        .keyed_digest(empty_key_params)
        .expect_err("empty digest key must fail");

    // Assert
    assert_eq!(d_msg_a1, d_msg_a2);
    assert_ne!(d_msg_a1, d_msg_b);
    assert_ne!(d_vk, d_sig);
    assert_ne!(d_vk, d_ver);
    assert_ne!(d_sig, d_ver);
    assert_ne!(d_vk, d_msg_a1);
    assert_ne!(d_sig, d_msg_a1);
    assert_ne!(d_ver, d_msg_a1);
    assert_eq!(
        oversize_res,
        Err(SignatureDeclarationError::DigestContextExceedsMaximum {
            actual_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1,
            max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
        })
    );
    assert_eq!(
        empty_key_err,
        SignatureDeclarationError::SecretWrapper(SecretWrapperError::EmptyDigestKey)
    );
} // public_products_compute_domain_separated_and_chunked_kmac256_digests_and_refuse_invalid_params
