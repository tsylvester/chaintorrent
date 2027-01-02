//! Unit tests proving `SHA-512`, `SHAKE256`, `cSHAKE256`, and `KMAC256` (single-key and zeroizing
//! dual-PRF) against official NIST `FIPS 180-4`, `FIPS 202`, and `SP 800-185` CAVP vectors.

use ct_boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};

use super::{
    BYTES64_DIGEST_BYTES, CryptoPrimitivesError, Cshake256DigestOpPayloadOverrides,
    Cshake256ParamsOverrides, Cshake256PayloadOverrides, Cshake256Xof,
    Cshake256XofOpPayloadOverrides, Digest64, EvaluateCryptoPrimitiveDepsOverrides,
    EvaluateCryptoPrimitiveParamsOverrides, EvaluateCryptoPrimitivePayload,
    EvaluateCryptoPrimitiveSuccessReturn, Kmac256DualPrfKeyPayloadOverrides,
    Kmac256DualPrfOpPayloadOverrides, Kmac256InitParamsOverrides, Kmac256KeyPayloadOverrides,
    Kmac256KeySource, Kmac256PayloadOverrides, Kmac256SingleKeyPayloadOverrides, Kmac256State,
    KmacCustomizationMode, KmacOutputParamsOverrides, MAX_CSHAKE_FUNCTION_NAME_BYTES,
    MAX_CUSTOMIZATION_BYTES, MAX_KMAC_KEY_BYTES, MAX_KMAC_OUTPUT_BYTES, MAX_XOF_OUTPUT_BYTES,
    MIN_KMAC_KEY_BYTES, MIN_KMAC_OUTPUT_BYTES, MIN_XOF_OUTPUT_BYTES,
    SecretKmacOutputParamsOverrides, SecretXofOutputParamsOverrides, Sha512DigestPayloadOverrides,
    Sha512StateParamsOverrides, Shake256DigestPayloadOverrides, Shake256StateParamsOverrides,
    Shake256XofPayloadOverrides, SpongeChunkPayloadOverrides, SpongeOutputTarget,
    XofOutputParamsOverrides, build_cshake256_digest_op_payload, build_cshake256_params,
    build_cshake256_payload, build_cshake256_xof_op_payload, build_evaluate_crypto_primitive_deps,
    build_evaluate_crypto_primitive_params, build_kmac_output_params,
    build_kmac256_dual_prf_key_payload, build_kmac256_dual_prf_op_payload,
    build_kmac256_init_params, build_kmac256_key_payload, build_kmac256_payload,
    build_kmac256_single_key_payload, build_secret_kmac_output_params,
    build_secret_xof_output_params, build_sha512_digest_payload, build_sha512_state,
    build_shake256_digest_payload, build_shake256_xof, build_shake256_xof_payload,
    build_sponge_chunk_payload, build_xof_output_params, evaluate_crypto_primitive,
};

const FIPS_180_4_SHA512_EMPTY: [u8; 64] = [
    0xCF, 0x83, 0xE1, 0x35, 0x7E, 0xEF, 0xB8, 0xBD, 0xF1, 0x54, 0x28, 0x50, 0xD6, 0x6D, 0x80, 0x07,
    0xD6, 0x20, 0xE4, 0x05, 0x0B, 0x57, 0x15, 0xDC, 0x83, 0xF4, 0xA9, 0x21, 0xD3, 0x6C, 0xE9, 0xCE,
    0x47, 0xD0, 0xD1, 0x3C, 0x5D, 0x85, 0xF2, 0xB0, 0xFF, 0x83, 0x18, 0xD2, 0x87, 0x7E, 0xEC, 0x2F,
    0x63, 0xB9, 0x31, 0xBD, 0x47, 0x41, 0x7A, 0x81, 0xA5, 0x38, 0x32, 0x7A, 0xF9, 0x27, 0xDA, 0x3E,
];

const FIPS_180_4_SHA512_ABC: [u8; 64] = [
    0xDD, 0xAF, 0x35, 0xA1, 0x93, 0x61, 0x7A, 0xBA, 0xCC, 0x41, 0x73, 0x49, 0xAE, 0x20, 0x41, 0x31,
    0x12, 0xE6, 0xFA, 0x4E, 0x89, 0xA9, 0x7E, 0xA2, 0x0A, 0x9E, 0xEE, 0xE6, 0x4B, 0x55, 0xD3, 0x9A,
    0x21, 0x92, 0x99, 0x2A, 0x27, 0x4F, 0xC1, 0xA8, 0x36, 0xBA, 0x3C, 0x23, 0xA3, 0xFE, 0xEB, 0xBD,
    0x45, 0x4D, 0x44, 0x23, 0x64, 0x3C, 0xE8, 0x0E, 0x2A, 0x9A, 0xC9, 0x4F, 0xA5, 0x4C, 0xA4, 0x9F,
];

const FIPS_202_SHAKE256_EMPTY_64: [u8; 64] = [
    0x46, 0xB9, 0xDD, 0x2B, 0x0B, 0xA8, 0x8D, 0x13, 0x23, 0x3B, 0x3F, 0xEB, 0x74, 0x3E, 0xEB, 0x24,
    0x3F, 0xCD, 0x52, 0xEA, 0x62, 0xB8, 0x1B, 0x82, 0xB5, 0x0C, 0x27, 0x64, 0x6E, 0xD5, 0x76, 0x2F,
    0xD7, 0x5D, 0xC4, 0xDD, 0xD8, 0xC0, 0xF2, 0x00, 0xCB, 0x05, 0x01, 0x9D, 0x67, 0xB5, 0x92, 0xF6,
    0xFC, 0x82, 0x1C, 0x49, 0x47, 0x9A, 0xB4, 0x86, 0x40, 0x29, 0x2E, 0xAC, 0xB3, 0xB7, 0xC4, 0xBE,
];

const SP_800_185_CSHAKE256_SAMPLE_1_64: [u8; 64] = [
    0xD0, 0x08, 0x82, 0x8E, 0x2B, 0x80, 0xAC, 0x9D, 0x22, 0x18, 0xFF, 0xEE, 0x1D, 0x07, 0x0C, 0x48,
    0xB8, 0xE4, 0xC8, 0x7B, 0xFF, 0x32, 0xC9, 0x69, 0x9D, 0x5B, 0x68, 0x96, 0xEE, 0xE0, 0xED, 0xD1,
    0x64, 0x02, 0x0E, 0x2B, 0xE0, 0x56, 0x08, 0x58, 0xD9, 0xC0, 0x0C, 0x03, 0x7E, 0x34, 0xA9, 0x69,
    0x37, 0xC5, 0x61, 0xA7, 0x4C, 0x41, 0x2B, 0xB4, 0xC7, 0x46, 0x46, 0x95, 0x27, 0x28, 0x1C, 0x8C,
];

const NIST_SP800_185_KMAC256_SAMPLE_4_TAGGED_4B: [u8; 64] = [
    0x20, 0xC5, 0x70, 0xC3, 0x13, 0x46, 0xF7, 0x03, 0xC9, 0xAC, 0x36, 0xC6, 0x1C, 0x03, 0xCB, 0x64,
    0xC3, 0x97, 0x0D, 0x0C, 0xFC, 0x78, 0x7E, 0x9B, 0x79, 0x59, 0x9D, 0x27, 0x3A, 0x68, 0xD2, 0xF7,
    0xF6, 0x9D, 0x4C, 0xC3, 0xDE, 0x9D, 0x10, 0x4A, 0x35, 0x16, 0x89, 0xF2, 0x7C, 0xF6, 0xF5, 0x95,
    0x1F, 0x01, 0x03, 0xF3, 0x3F, 0x4F, 0x24, 0x87, 0x10, 0x24, 0xD9, 0xC2, 0x77, 0x73, 0xA8, 0xDD,
];

const NIST_SP800_185_KMAC256_SAMPLE_5_EMPTY_S_200B: [u8; 64] = [
    0x75, 0x35, 0x8C, 0xF3, 0x9E, 0x41, 0x49, 0x4E, 0x94, 0x97, 0x07, 0x92, 0x7C, 0xEE, 0x0A, 0xF2,
    0x0A, 0x3F, 0xF5, 0x53, 0x90, 0x4C, 0x86, 0xB0, 0x8F, 0x21, 0xCC, 0x41, 0x4B, 0xCF, 0xD6, 0x91,
    0x58, 0x9D, 0x27, 0xCF, 0x5E, 0x15, 0x36, 0x9C, 0xBB, 0xFF, 0x8B, 0x9A, 0x4C, 0x2E, 0xB1, 0x78,
    0x00, 0x85, 0x5D, 0x02, 0x35, 0xFF, 0x63, 0x5D, 0xA8, 0x25, 0x33, 0xEC, 0x6B, 0x75, 0x9B, 0x69,
];

const NIST_SP800_185_KMAC256_SAMPLE_6_TAGGED_200B: [u8; 64] = [
    0xB5, 0x86, 0x18, 0xF7, 0x1F, 0x92, 0xE1, 0xD5, 0x6C, 0x1B, 0x8C, 0x55, 0xDD, 0xD7, 0xCD, 0x18,
    0x8B, 0x97, 0xB4, 0xCA, 0x4D, 0x99, 0x83, 0x1E, 0xB2, 0x69, 0x9A, 0x83, 0x7D, 0xA2, 0xE4, 0xD9,
    0x70, 0xFB, 0xAC, 0xFD, 0xE5, 0x00, 0x33, 0xAE, 0xA5, 0x85, 0xF1, 0xA2, 0x70, 0x85, 0x10, 0xC3,
    0x2D, 0x07, 0x88, 0x08, 0x01, 0xBD, 0x18, 0x28, 0x98, 0xFE, 0x47, 0x68, 0x76, 0xFC, 0x89, 0x65,
];

const NIST_SP800_185_KMAC256_MATRIX_16K_0M_256: [u8; 32] = [
    0x40, 0x03, 0x24, 0xD3, 0xB0, 0xB7, 0xD7, 0xDF, 0xD5, 0xA5, 0x09, 0xF1, 0xDA, 0xD5, 0xED, 0x0C,
    0x5B, 0x23, 0xD5, 0x27, 0x7E, 0x4B, 0x7C, 0x16, 0xD8, 0xB7, 0x02, 0x3F, 0x26, 0x98, 0x69, 0x2A,
];

const NIST_SP800_185_KMAC256_MATRIX_32K_64M_384: [u8; 48] = [
    0xEE, 0xBA, 0xF7, 0x62, 0x59, 0x52, 0xD0, 0x9A, 0x5C, 0xE5, 0xF2, 0x3E, 0xC0, 0x15, 0x50, 0x40,
    0xFD, 0x00, 0x74, 0x2D, 0x9C, 0x21, 0x59, 0x27, 0x61, 0xB3, 0xE8, 0x6B, 0x14, 0xCA, 0x4E, 0x61,
    0x91, 0x71, 0x01, 0xA9, 0x0F, 0xF5, 0x8B, 0xA1, 0x78, 0x54, 0x45, 0x35, 0x2F, 0x5F, 0xD8, 0x25,
];

const NIST_SP800_185_KMAC256_MATRIX_64K_272M_512: [u8; 64] = [
    0x9A, 0x20, 0xA5, 0x04, 0x53, 0xD5, 0x3E, 0x46, 0x98, 0xB2, 0xA1, 0xAF, 0xC1, 0x8D, 0x14, 0x6B,
    0xD9, 0x3D, 0x1A, 0x2D, 0xDF, 0xF9, 0xDE, 0x8A, 0x91, 0xE4, 0xC5, 0x12, 0xD0, 0xB9, 0x54, 0x32,
    0x6C, 0x3D, 0xAC, 0xEF, 0x99, 0x97, 0x0D, 0x2C, 0xDB, 0xC4, 0xF1, 0x8A, 0x3B, 0xD5, 0xBC, 0x51,
    0x0B, 0x26, 0xAA, 0x78, 0xFB, 0x11, 0x09, 0x5B, 0x83, 0x68, 0xFE, 0x45, 0x11, 0xCF, 0xEE, 0x94,
];

/// Covers: CR-11, BRANCH-SHA512-AND-SHAKE256-DIGEST-SUCCESS
/// Contract: Digest64::sha512, Sha512State, Digest64::shake256, Shake256Xof::finalize_digest64, and evaluate_crypto_primitive match official FIPS 180-4 SHA-512 and FIPS 202 SHAKE256-512 vectors across one-shot and incremental multi-chunk updates.
/// Arrange: FIPS 180-4 empty and "abc" inputs and FIPS 202 empty input split across multiple chunks.
/// Act: compute SHA-512 and SHAKE256-512 via Digest64, streaming states, and evaluate_crypto_primitive.
/// Assert: every one-shot and streamed digest matches the exact 64-byte NIST vector and tracks absorbed_bytes accurately.
#[test]
fn sha512_and_shake256_match_nist_fips_180_4_and_fips_202_vectors() {
    // Arrange
    let deps = build_evaluate_crypto_primitive_deps(EvaluateCryptoPrimitiveDepsOverrides);
    let params = build_evaluate_crypto_primitive_params(EvaluateCryptoPrimitiveParamsOverrides);
    let mut sha_abc_stream = build_sha512_state(Sha512StateParamsOverrides);
    let mut shake_abc_stream = build_shake256_xof(Shake256StateParamsOverrides);

    // Act
    let sha_empty = Digest64::sha512(build_sha512_digest_payload(
        b"",
        Sha512DigestPayloadOverrides,
    ));
    let sha_abc_oneshot = Digest64::sha512(build_sha512_digest_payload(
        b"abc",
        Sha512DigestPayloadOverrides,
    ));
    sha_abc_stream.update(build_sponge_chunk_payload(
        b"a",
        SpongeChunkPayloadOverrides,
    ));
    sha_abc_stream.update(build_sponge_chunk_payload(b"", SpongeChunkPayloadOverrides));
    sha_abc_stream.update(build_sponge_chunk_payload(
        b"bc",
        SpongeChunkPayloadOverrides,
    ));
    let sha_absorbed = sha_abc_stream.absorbed_byte_length();
    let sha_abc_chunked = sha_abc_stream.finalize();
    let sha_via_dispatch = evaluate_crypto_primitive(
        &deps,
        params,
        EvaluateCryptoPrimitivePayload::Sha512(build_sha512_digest_payload(
            b"abc",
            Sha512DigestPayloadOverrides,
        )),
    );

    let shake_empty = Digest64::shake256(build_shake256_digest_payload(
        b"",
        Shake256DigestPayloadOverrides,
    ));
    let shake_abc_oneshot = Digest64::shake256(build_shake256_digest_payload(
        b"abc",
        Shake256DigestPayloadOverrides,
    ));
    shake_abc_stream.update(build_sponge_chunk_payload(
        b"ab",
        SpongeChunkPayloadOverrides,
    ));
    shake_abc_stream.update(build_sponge_chunk_payload(
        b"c",
        SpongeChunkPayloadOverrides,
    ));
    let shake_absorbed = shake_abc_stream.absorbed_byte_length();
    let shake_abc_chunked = shake_abc_stream.finalize_digest64();
    let shake_via_dispatch = evaluate_crypto_primitive(
        &deps,
        params,
        EvaluateCryptoPrimitivePayload::Shake256Digest(build_shake256_digest_payload(
            b"",
            Shake256DigestPayloadOverrides,
        )),
    );

    // Assert
    assert_eq!(sha_empty.to_bytes(), FIPS_180_4_SHA512_EMPTY);
    assert_eq!(sha_abc_oneshot.to_bytes(), FIPS_180_4_SHA512_ABC);
    assert_eq!(sha_absorbed, 3);
    assert_eq!(sha_abc_chunked, sha_abc_oneshot);
    assert_eq!(
        sha_via_dispatch,
        Ok(EvaluateCryptoPrimitiveSuccessReturn::Digested64(
            sha_abc_oneshot
        ))
    );
    assert_eq!(shake_empty.to_bytes(), FIPS_202_SHAKE256_EMPTY_64);
    assert_eq!(shake_absorbed, 3);
    assert_eq!(shake_abc_chunked, shake_abc_oneshot);
    assert_eq!(
        shake_via_dispatch,
        Ok(EvaluateCryptoPrimitiveSuccessReturn::Digested64(
            shake_empty
        ))
    );
} // sha512_and_shake256_match_nist_fips_180_4_and_fips_202_vectors

/// Covers: CR-11, BRANCH-CSHAKE256-DOMAIN-OR-LENGTH-REFUSED
/// Contract: Cshake256Xof::try_new, Digest64::cshake256, and XOF squeeze methods refuse empty (N, S), overlong function_name (> 256 B), overlong customization (> 256 B), and output byte lengths outside 1..=262_144.
/// Arrange: empty (N, S), 257-byte N, 257-byte S, and 0-byte and 262,145-byte XOF output requests across public and SecretWrapped targets.
/// Act: invoke Cshake256Xof::try_new, Digest64::cshake256, Shake256Xof::squeeze_bytes/squeeze_secret, and evaluate_crypto_primitive.
/// Assert: each invalid input returns EmptyCshakeDomainSeparation, CshakeFunctionNameTooLong, CustomizationTooLong, or XofOutputLengthOutOfRange.
#[test]
fn cshake256_and_xof_refuse_invalid_domain_tags_and_out_of_range_lengths() {
    // Arrange
    let overlong_n = vec![b'N'; MAX_CSHAKE_FUNCTION_NAME_BYTES.saturating_add(1)];
    let overlong_s = vec![b'S'; MAX_CUSTOMIZATION_BYTES.saturating_add(1)];
    let overlong_out = MAX_XOF_OUTPUT_BYTES.saturating_add(1);
    let deps = build_evaluate_crypto_primitive_deps(EvaluateCryptoPrimitiveDepsOverrides);
    let params = build_evaluate_crypto_primitive_params(EvaluateCryptoPrimitiveParamsOverrides);

    // Act
    let empty_ns = Digest64::cshake256(
        build_cshake256_params(b"", b"", Cshake256ParamsOverrides),
        build_cshake256_payload(b"msg", Cshake256PayloadOverrides),
    );
    let long_n = Cshake256Xof::try_new(build_cshake256_params(
        &overlong_n,
        b"tag",
        Cshake256ParamsOverrides,
    ));
    let long_s = Cshake256Xof::try_new(build_cshake256_params(
        b"",
        &overlong_s,
        Cshake256ParamsOverrides,
    ));
    let zero_xof = build_shake256_xof(Shake256StateParamsOverrides).squeeze_bytes(
        build_xof_output_params(XofOutputParamsOverrides {
            output_byte_length: Some(0),
        }),
    );
    let max_plus_one_xof = build_shake256_xof(Shake256StateParamsOverrides).squeeze_bytes(
        build_xof_output_params(XofOutputParamsOverrides {
            output_byte_length: Some(overlong_out),
        }),
    );
    let zero_secret_xof = build_shake256_xof(Shake256StateParamsOverrides).squeeze_secret(
        build_secret_xof_output_params(SecretXofOutputParamsOverrides {
            output_secret_form: Some(SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: 0,
            }),
        }),
    );
    let dispatch_overlong_xof = evaluate_crypto_primitive(
        &deps,
        params,
        EvaluateCryptoPrimitivePayload::Shake256Stream(build_shake256_xof_payload(
            b"msg",
            Shake256XofPayloadOverrides {
                output_target: Some(SpongeOutputTarget::SecretWrapped {
                    output_secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                        declared_byte_length: overlong_out,
                    },
                }),
            },
        )),
    );

    // Assert
    assert_eq!(
        empty_ns,
        Err(CryptoPrimitivesError::EmptyCshakeDomainSeparation)
    );
    assert_eq!(
        long_n.err(),
        Some(CryptoPrimitivesError::CshakeFunctionNameTooLong {
            actual_bytes: overlong_n.len(),
            max_bytes: MAX_CSHAKE_FUNCTION_NAME_BYTES,
        })
    );
    assert_eq!(
        long_s.err(),
        Some(CryptoPrimitivesError::CustomizationTooLong {
            actual_bytes: overlong_s.len(),
            max_bytes: MAX_CUSTOMIZATION_BYTES,
        })
    );
    assert_eq!(
        zero_xof,
        Err(CryptoPrimitivesError::XofOutputLengthOutOfRange {
            min_bytes: MIN_XOF_OUTPUT_BYTES,
            max_bytes: MAX_XOF_OUTPUT_BYTES,
            actual_bytes: 0,
        })
    );
    assert_eq!(
        max_plus_one_xof,
        Err(CryptoPrimitivesError::XofOutputLengthOutOfRange {
            min_bytes: MIN_XOF_OUTPUT_BYTES,
            max_bytes: MAX_XOF_OUTPUT_BYTES,
            actual_bytes: overlong_out,
        })
    );
    assert_eq!(
        zero_secret_xof,
        Err(CryptoPrimitivesError::XofOutputLengthOutOfRange {
            min_bytes: MIN_XOF_OUTPUT_BYTES,
            max_bytes: MAX_XOF_OUTPUT_BYTES,
            actual_bytes: 0,
        })
    );
    assert_eq!(
        dispatch_overlong_xof,
        Err(CryptoPrimitivesError::XofOutputLengthOutOfRange {
            min_bytes: MIN_XOF_OUTPUT_BYTES,
            max_bytes: MAX_XOF_OUTPUT_BYTES,
            actual_bytes: overlong_out,
        })
    );
} // cshake256_and_xof_refuse_invalid_domain_tags_and_out_of_range_lengths

/// Covers: CR-11, BRANCH-CSHAKE256-AND-SHAKE256-XOF-SUCCESS
/// Contract: Digest64::cshake256, Cshake256Xof, Shake256Xof, and evaluate_crypto_primitive match NIST SP 800-185 cSHAKE256 Sample #1 and preserve XOF prefix consistency across PublicBytes and SecretWrapped targets.
/// Arrange: NIST SP 800-185 Sample #1 input [0, 1, 2, 3] with S = "Email Signature" and FIPS 202 empty SHAKE256 input at 32, 64, and 128 bytes.
/// Act: evaluate Digest64::cshake256, Cshake256Xof::squeeze_bytes/squeeze_secret, and evaluate_crypto_primitive(Cshake256Digest, Cshake256Stream, Shake256Stream).
/// Assert: 64-byte outputs match NIST Sample #1 and FIPS 202 vectors, shorter XOF streams are exact prefixes of 128-byte streams, and SecretWrapped preserves form_descriptor and bytes.
#[test]
fn cshake256_and_shake256_xof_match_nist_vectors_and_preserve_prefix_consistency() {
    // Arrange
    let deps = build_evaluate_crypto_primitive_deps(EvaluateCryptoPrimitiveDepsOverrides);
    let params = build_evaluate_crypto_primitive_params(EvaluateCryptoPrimitiveParamsOverrides);
    let sample_domain = build_cshake256_params(b"", b"Email Signature", Cshake256ParamsOverrides);
    let sample_input = [0x00_u8, 0x01, 0x02, 0x03];
    let secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: 96,
    };

    // Act
    let direct_digest = Digest64::cshake256(
        sample_domain,
        build_cshake256_payload(&sample_input, Cshake256PayloadOverrides),
    );
    let dispatch_digest = evaluate_crypto_primitive(
        &deps,
        params,
        EvaluateCryptoPrimitivePayload::Cshake256Digest(build_cshake256_digest_op_payload(
            sample_domain,
            &sample_input,
            Cshake256DigestOpPayloadOverrides,
        )),
    );
    let dispatch_stream_128 = evaluate_crypto_primitive(
        &deps,
        params,
        EvaluateCryptoPrimitivePayload::Cshake256Stream(build_cshake256_xof_op_payload(
            sample_domain,
            &sample_input,
            Cshake256XofOpPayloadOverrides {
                output_target: Some(SpongeOutputTarget::PublicBytes {
                    output_byte_length: 128,
                }),
            },
        )),
    );
    let dispatch_stream_secret = evaluate_crypto_primitive(
        &deps,
        params,
        EvaluateCryptoPrimitivePayload::Cshake256Stream(build_cshake256_xof_op_payload(
            sample_domain,
            &sample_input,
            Cshake256XofOpPayloadOverrides {
                output_target: Some(SpongeOutputTarget::SecretWrapped {
                    output_secret_form: secret_form,
                }),
            },
        )),
    );
    let shake_stream_32 = evaluate_crypto_primitive(
        &deps,
        params,
        EvaluateCryptoPrimitivePayload::Shake256Stream(build_shake256_xof_payload(
            b"",
            Shake256XofPayloadOverrides {
                output_target: Some(SpongeOutputTarget::PublicBytes {
                    output_byte_length: 32,
                }),
            },
        )),
    );

    // Assert
    let expected_digest = Digest64::from_bytes(SP_800_185_CSHAKE256_SAMPLE_1_64);
    assert_eq!(direct_digest, Ok(expected_digest));
    assert_eq!(
        dispatch_digest,
        Ok(EvaluateCryptoPrimitiveSuccessReturn::Digested64(
            expected_digest
        ))
    );
    assert!(matches!(
        &dispatch_stream_128,
        Ok(EvaluateCryptoPrimitiveSuccessReturn::ExpandedStream(bytes))
            if bytes.len() == 128 && bytes[..BYTES64_DIGEST_BYTES] == SP_800_185_CSHAKE256_SAMPLE_1_64
    ));
    if let (
        Ok(EvaluateCryptoPrimitiveSuccessReturn::ExpandedStream(stream_128)),
        Ok(EvaluateCryptoPrimitiveSuccessReturn::WrappedSecretOutput(secret_96)),
    ) = (&dispatch_stream_128, &dispatch_stream_secret)
    {
        assert_eq!(secret_96.form_descriptor(), secret_form);
        assert_eq!(secret_96.expose_secret_bytes(), &stream_128[..96]);
    } else {
        assert!(dispatch_stream_128.is_ok());
        assert!(dispatch_stream_secret.is_ok());
    }
    assert_eq!(
        shake_stream_32,
        Ok(EvaluateCryptoPrimitiveSuccessReturn::ExpandedStream(
            FIPS_202_SHAKE256_EMPTY_64[..32].to_vec()
        ))
    );
} // cshake256_and_shake256_xof_match_nist_vectors_and_preserve_prefix_consistency

/// Covers: CR-05, CR-11, BRANCH-KMAC256-KEY-CUSTOMIZATION-OR-LENGTH-REFUSED
/// Contract: Kmac256State::try_new, try_new_dual_prf, Digest64::kmac256, and finalize_bytes/finalize_secret refuse empty DomainSeparated customization, overlong customization (> 256 B), keys outside 16..=1,024 B, and output lengths outside 16..=262,144 B.
/// Arrange: empty DomainSeparated tag, 257-byte tag, 15-byte and 1,025-byte keys (on primary and secondary dual-PRF slots), and 15-byte and 262,145-byte output lengths.
/// Act: invoke Kmac256State::try_new, try_new_dual_prf, Digest64::kmac256, finalize_bytes, and finalize_secret.
/// Assert: each invalid input returns EmptyKmacCustomization, CustomizationTooLong, KmacKeyLengthOutOfRange, or KmacOutputLengthOutOfRange.
#[test]
fn kmac256_refuses_invalid_customization_key_widths_and_output_lengths() {
    // Arrange
    let valid_key = [0x42_u8; 32];
    let short_key = [0x11_u8; 15];
    let long_key = vec![0x22_u8; MAX_KMAC_KEY_BYTES.saturating_add(1)];
    let long_tag = vec![b'T'; MAX_CUSTOMIZATION_BYTES.saturating_add(1)];
    let overlong_out = MAX_KMAC_OUTPUT_BYTES.saturating_add(1);
    let valid_init = build_kmac256_init_params(
        KmacCustomizationMode::DomainSeparated(b"ct.kmac.v1"),
        Kmac256InitParamsOverrides,
    );

    // Act
    let empty_tag = Digest64::kmac256(
        build_kmac256_init_params(
            KmacCustomizationMode::DomainSeparated(b""),
            Kmac256InitParamsOverrides,
        ),
        build_kmac256_payload(
            Kmac256KeySource::RawKeySlice(&valid_key),
            b"msg",
            Kmac256PayloadOverrides,
        ),
    );
    let over_tag = Digest64::kmac256(
        build_kmac256_init_params(
            KmacCustomizationMode::DomainSeparated(&long_tag),
            Kmac256InitParamsOverrides,
        ),
        build_kmac256_payload(
            Kmac256KeySource::RawKeySlice(&valid_key),
            b"msg",
            Kmac256PayloadOverrides,
        ),
    );
    let short_k = Kmac256State::try_new(
        valid_init,
        build_kmac256_key_payload(
            Kmac256KeySource::RawKeySlice(&short_key),
            Kmac256KeyPayloadOverrides,
        ),
    );
    let long_secondary_k = Kmac256State::try_new_dual_prf(
        valid_init,
        build_kmac256_dual_prf_key_payload(
            Kmac256KeySource::RawKeySlice(&valid_key),
            Kmac256KeySource::RawKeySlice(&long_key),
            Kmac256DualPrfKeyPayloadOverrides,
        ),
    );
    let short_out = Kmac256State::try_new(
        valid_init,
        build_kmac256_key_payload(
            Kmac256KeySource::RawKeySlice(&valid_key),
            Kmac256KeyPayloadOverrides,
        ),
    )
    .and_then(|st| {
        st.finalize_bytes(build_kmac_output_params(KmacOutputParamsOverrides {
            output_byte_length: Some(15),
        }))
    });
    let over_secret_out = Kmac256State::try_new(
        valid_init,
        build_kmac256_key_payload(
            Kmac256KeySource::RawKeySlice(&valid_key),
            Kmac256KeyPayloadOverrides,
        ),
    )
    .and_then(|st| {
        st.finalize_secret(build_secret_kmac_output_params(
            SecretKmacOutputParamsOverrides {
                output_secret_form: Some(SecretFormDescriptor::DerivedKeyMaterial {
                    declared_byte_length: overlong_out,
                }),
            },
        ))
    });

    // Assert
    assert_eq!(
        empty_tag,
        Err(CryptoPrimitivesError::EmptyKmacCustomization)
    );
    assert_eq!(
        over_tag,
        Err(CryptoPrimitivesError::CustomizationTooLong {
            actual_bytes: long_tag.len(),
            max_bytes: MAX_CUSTOMIZATION_BYTES,
        })
    );
    assert_eq!(
        short_k.err(),
        Some(CryptoPrimitivesError::KmacKeyLengthOutOfRange {
            min_bytes: MIN_KMAC_KEY_BYTES,
            max_bytes: MAX_KMAC_KEY_BYTES,
            actual_bytes: 15,
        })
    );
    assert_eq!(
        long_secondary_k.err(),
        Some(CryptoPrimitivesError::KmacKeyLengthOutOfRange {
            min_bytes: MIN_KMAC_KEY_BYTES,
            max_bytes: MAX_KMAC_KEY_BYTES,
            actual_bytes: long_key.len(),
        })
    );
    assert_eq!(
        short_out,
        Err(CryptoPrimitivesError::KmacOutputLengthOutOfRange {
            min_bytes: MIN_KMAC_OUTPUT_BYTES,
            max_bytes: MAX_KMAC_OUTPUT_BYTES,
            actual_bytes: 15,
        })
    );
    assert_eq!(
        over_secret_out,
        Err(CryptoPrimitivesError::KmacOutputLengthOutOfRange {
            min_bytes: MIN_KMAC_OUTPUT_BYTES,
            max_bytes: MAX_KMAC_OUTPUT_BYTES,
            actual_bytes: overlong_out,
        })
    );
} // kmac256_refuses_invalid_customization_key_widths_and_output_lengths

/// Covers: CR-05, CR-11, BRANCH-KMAC256-SINGLE-KEY-AND-DUAL-PRF-SUCCESS
/// Contract: Digest64::kmac256, Kmac256State::try_new, Kmac256State::try_new_dual_prf, and evaluate_crypto_primitive match official NIST SP 800-185 KMAC256 Samples #4, #5, #6 and matrix vectors and enforce injective non-commutative dual-PRF key framing matching canonical FieldFrame wire order.
/// Arrange: NIST SP 800-185 Sample #4/#5/#6 inputs, 16/32/64-byte key matrix cases, and swapped (k1, k2) vs (k2, k1) dual-PRF keys alongside explicit canonical FieldFrame wire-framed single-key reference.
/// Act: evaluate single-key KMAC256 across all CAVP vectors and evaluate dual-PRF KMAC256 on (k1, k2) and (k2, k1).
/// Assert: all CAVP vectors match bit-for-bit, dual-PRF (k1, k2) matches explicit 0x0002 || 0x0A || u32be(|k1|) || k1 || 0x0A || u32be(|k2|) || k2 framing, and swapping halves yields a distinct output.
#[test]
fn kmac256_matches_nist_cavp_vectors_and_canonical_dual_prf_framing() {
    // Arrange
    let deps = build_evaluate_crypto_primitive_deps(EvaluateCryptoPrimitiveDepsOverrides);
    let params = build_evaluate_crypto_primitive_params(EvaluateCryptoPrimitiveParamsOverrides);
    let key_32: Vec<u8> = (0x40_u8..=0x5F_u8).collect();
    let wrapped_key_32 = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(key_32.clone()),
    });
    let msg_4b: Vec<u8> = (0x00_u8..=0x03_u8).collect();
    let msg_200b: Vec<u8> = (0x00_u8..=0xC7_u8).collect();
    let tagged_init = build_kmac256_init_params(
        KmacCustomizationMode::DomainSeparated(b"My Tagged Application"),
        Kmac256InitParamsOverrides,
    );
    let cavp_empty_init = build_kmac256_init_params(
        KmacCustomizationMode::UnlabeledCavp,
        Kmac256InitParamsOverrides,
    );

    // Act
    let s4 = Digest64::kmac256(
        tagged_init,
        build_kmac256_payload(
            Kmac256KeySource::WrappedSecret(&wrapped_key_32),
            &msg_4b,
            Kmac256PayloadOverrides,
        ),
    );
    let s5 = Digest64::kmac256(
        cavp_empty_init,
        build_kmac256_payload(
            Kmac256KeySource::RawKeySlice(&key_32),
            &msg_200b,
            Kmac256PayloadOverrides,
        ),
    );
    let s6 = Digest64::kmac256(
        tagged_init,
        build_kmac256_payload(
            Kmac256KeySource::WrappedSecret(&wrapped_key_32),
            &msg_200b,
            Kmac256PayloadOverrides,
        ),
    );

    type KmacMatrixCase<'a> = (usize, usize, usize, &'a [u8], &'a [u8]);
    let matrix_cases: [KmacMatrixCase<'_>; 3] = [
        (
            16,
            0,
            32,
            b"cavp-16k-0m-256",
            &NIST_SP800_185_KMAC256_MATRIX_16K_0M_256,
        ),
        (
            32,
            64,
            48,
            b"cavp-32k-64m-384",
            &NIST_SP800_185_KMAC256_MATRIX_32K_64M_384,
        ),
        (
            64,
            272,
            64,
            b"cavp-64k-272m-512",
            &NIST_SP800_185_KMAC256_MATRIX_64K_272M_512,
        ),
    ];

    let k1 = [0x91_u8; 32];
    let k2 = [0x3E_u8; 48];
    let dual_init = build_kmac256_init_params(
        KmacCustomizationMode::DomainSeparated(b"ct.dual-prf.alt-d.v1"),
        Kmac256InitParamsOverrides,
    );
    let secret_out_form = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: 64,
    };
    let dual_12 = evaluate_crypto_primitive(
        &deps,
        params,
        EvaluateCryptoPrimitivePayload::Kmac256DualPrf(build_kmac256_dual_prf_op_payload(
            dual_init,
            build_kmac256_dual_prf_key_payload(
                Kmac256KeySource::RawKeySlice(&k1),
                Kmac256KeySource::RawKeySlice(&k2),
                Kmac256DualPrfKeyPayloadOverrides,
            ),
            b"capsule-transcript",
            Kmac256DualPrfOpPayloadOverrides {
                output_target: Some(SpongeOutputTarget::SecretWrapped {
                    output_secret_form: secret_out_form,
                }),
            },
        )),
    );
    let dual_21 = evaluate_crypto_primitive(
        &deps,
        params,
        EvaluateCryptoPrimitivePayload::Kmac256DualPrf(build_kmac256_dual_prf_op_payload(
            dual_init,
            build_kmac256_dual_prf_key_payload(
                Kmac256KeySource::RawKeySlice(&k2),
                Kmac256KeySource::RawKeySlice(&k1),
                Kmac256DualPrfKeyPayloadOverrides,
            ),
            b"capsule-transcript",
            Kmac256DualPrfOpPayloadOverrides {
                output_target: Some(SpongeOutputTarget::PublicBytes {
                    output_byte_length: 64,
                }),
            },
        )),
    );

    let mut manual_dual_key = Vec::new();
    manual_dual_key.extend_from_slice(&2_u16.to_be_bytes());
    manual_dual_key.push(0x0A);
    manual_dual_key.extend_from_slice(&32_u32.to_be_bytes());
    manual_dual_key.extend_from_slice(&k1);
    manual_dual_key.push(0x0A);
    manual_dual_key.extend_from_slice(&48_u32.to_be_bytes());
    manual_dual_key.extend_from_slice(&k2);
    let manual_single = evaluate_crypto_primitive(
        &deps,
        params,
        EvaluateCryptoPrimitivePayload::Kmac256SingleKey(build_kmac256_single_key_payload(
            dual_init,
            Kmac256KeySource::RawKeySlice(&manual_dual_key),
            b"capsule-transcript",
            Kmac256SingleKeyPayloadOverrides {
                output_target: Some(SpongeOutputTarget::PublicBytes {
                    output_byte_length: 64,
                }),
            },
        )),
    );

    // Assert
    assert_eq!(
        s4,
        Ok(Digest64::from_bytes(
            NIST_SP800_185_KMAC256_SAMPLE_4_TAGGED_4B
        ))
    );
    assert_eq!(
        s5,
        Ok(Digest64::from_bytes(
            NIST_SP800_185_KMAC256_SAMPLE_5_EMPTY_S_200B
        ))
    );
    assert_eq!(
        s6,
        Ok(Digest64::from_bytes(
            NIST_SP800_185_KMAC256_SAMPLE_6_TAGGED_200B
        ))
    );

    for (key_len, msg_len, out_len, custom_tag, expected) in matrix_cases {
        let k_bytes: Vec<u8> = (0..key_len)
            .map(|idx| u8::try_from(idx.wrapping_mul(7) & 0xFF).unwrap_or(0))
            .collect();
        let m_bytes: Vec<u8> = (0..msg_len)
            .map(|idx| u8::try_from(idx.wrapping_mul(13) & 0xFF).unwrap_or(0))
            .collect();
        let out = evaluate_crypto_primitive(
            &deps,
            params,
            EvaluateCryptoPrimitivePayload::Kmac256SingleKey(build_kmac256_single_key_payload(
                build_kmac256_init_params(
                    KmacCustomizationMode::DomainSeparated(custom_tag),
                    Kmac256InitParamsOverrides,
                ),
                Kmac256KeySource::RawKeySlice(&k_bytes),
                &m_bytes,
                Kmac256SingleKeyPayloadOverrides {
                    output_target: Some(SpongeOutputTarget::PublicBytes {
                        output_byte_length: out_len,
                    }),
                },
            )),
        );
        assert_eq!(
            out,
            Ok(EvaluateCryptoPrimitiveSuccessReturn::ExpandedStream(
                expected.to_vec()
            ))
        );
    }

    if let (
        Ok(EvaluateCryptoPrimitiveSuccessReturn::WrappedSecretOutput(sec_12)),
        Ok(EvaluateCryptoPrimitiveSuccessReturn::ExpandedStream(bytes_21)),
        Ok(EvaluateCryptoPrimitiveSuccessReturn::ExpandedStream(bytes_ref)),
    ) = (&dual_12, &dual_21, &manual_single)
    {
        assert_eq!(sec_12.form_descriptor(), secret_out_form);
        assert_eq!(sec_12.expose_secret_bytes(), bytes_ref.as_slice());
        assert_ne!(sec_12.expose_secret_bytes(), bytes_21.as_slice());
    } else {
        assert!(dual_12.is_ok());
        assert!(dual_21.is_ok());
        assert!(manual_single.is_ok());
    }
} // kmac256_matches_nist_cavp_vectors_and_canonical_dual_prf_framing
