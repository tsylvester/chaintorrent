//! Unit tests proving `DigestBytes64` and `ExpandXof` across `FIPS 202` `SHAKE256` and `NIST SP 800-185`
//! `cSHAKE256` known-answer vectors, prefix consistency, `PublicFixed`/`PublicStream`/`SecretWrapped` outputs,
//! and domain-customization and output-length refusals for [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{MIN_SECRET_BYTE_LENGTH, SecretFormDescriptor};

use crate::declaration::{
    CT_MERKLE_CHAINING_VALUE_BYTES, CT_MERKLE_MAX_DOMAIN_TAG_BYTES,
    CT_MERKLE_MAX_SECRET_XOF_OUTPUT_BYTES, CT_MERKLE_MAX_XOF_OUTPUT_BYTES, CtMerkleSpongeMode,
};
use crate::error::CtMerkleError;

use super::execute_ct_merkle_tree_engine;
use super::interface::{
    CtMerkleDigestBytes64Output, CtMerkleDigestOutputTarget, CtMerkleExpandXofOutput,
    CtMerkleXofOutputTarget, ExecuteCtMerkleTreeEnginePayload,
    ExecuteCtMerkleTreeEngineSuccessReturn,
};
use super::mock::{
    CtMerkleDigestBytes64PayloadOverrides, CtMerkleExpandXofPayloadOverrides,
    ExecuteCtMerkleTreeEngineDepsOverrides, ExecuteCtMerkleTreeEngineParamsOverrides,
    build_ct_merkle_digest_bytes64_payload, build_ct_merkle_expand_xof_payload,
    build_execute_ct_merkle_tree_engine_deps, build_execute_ct_merkle_tree_engine_params,
};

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

/// Covers: CR-11, EC-02, BRANCH-SPONGE-CUSTOMIZATION-OR-LENGTH-REFUSED
/// Contract: DigestBytes64 and ExpandXof enforce disjointness between UncustomizedShake256 (0-byte tag) and DomainSeparatedCshake256 (1..=256-byte tag), require 64-byte SecretWrapped width on DigestBytes64, and enforce 1..=262_144 byte bounds on ExpandXof.
/// Arrange: invalid sponge payloads covering non-empty tag on SHAKE256, empty and 257-byte tags on cSHAKE256, 32-byte SecretWrapped DigestBytes64, and 0-byte and 262_145-byte PublicStream/SecretWrapped ExpandXof.
/// Act: dispatch each invalid sponge payload through execute_ct_merkle_tree_engine.
/// Assert: every call returns the exact expected InvalidSpongeCustomization or XofOutputLengthOutOfRange error.
#[test]
fn sponge_operations_refuse_invalid_customization_and_output_length_bounds() {
    // Arrange
    let deps =
        build_execute_ct_merkle_tree_engine_deps(ExecuteCtMerkleTreeEngineDepsOverrides::default());
    let params = build_execute_ct_merkle_tree_engine_params(
        ExecuteCtMerkleTreeEngineParamsOverrides::default(),
    );
    let overlong_tag = vec![b'a'; CT_MERKLE_MAX_DOMAIN_TAG_BYTES + 1];
    let cases = [
        (
            "BRANCH-SPONGE-CUSTOMIZATION-OR-LENGTH-REFUSED: digest_shake_non_empty_tag",
            ExecuteCtMerkleTreeEnginePayload::DigestBytes64(
                build_ct_merkle_digest_bytes64_payload(
                    b"unexpected",
                    b"input",
                    CtMerkleDigestBytes64PayloadOverrides {
                        sponge_mode: Some(CtMerkleSpongeMode::UncustomizedShake256),
                        ..Default::default()
                    },
                ),
            ),
            Err(CtMerkleError::InvalidSpongeCustomization {
                sponge_mode: CtMerkleSpongeMode::UncustomizedShake256,
                domain_tag_bytes: 10,
                max_domain_tag_bytes: CT_MERKLE_MAX_DOMAIN_TAG_BYTES,
            }),
        ),
        (
            "BRANCH-SPONGE-CUSTOMIZATION-OR-LENGTH-REFUSED: digest_cshake_empty_tag",
            ExecuteCtMerkleTreeEnginePayload::DigestBytes64(
                build_ct_merkle_digest_bytes64_payload(
                    b"",
                    b"input",
                    CtMerkleDigestBytes64PayloadOverrides {
                        sponge_mode: Some(CtMerkleSpongeMode::DomainSeparatedCshake256),
                        ..Default::default()
                    },
                ),
            ),
            Err(CtMerkleError::InvalidSpongeCustomization {
                sponge_mode: CtMerkleSpongeMode::DomainSeparatedCshake256,
                domain_tag_bytes: 0,
                max_domain_tag_bytes: CT_MERKLE_MAX_DOMAIN_TAG_BYTES,
            }),
        ),
        (
            "BRANCH-SPONGE-CUSTOMIZATION-OR-LENGTH-REFUSED: xof_cshake_overlong_tag",
            ExecuteCtMerkleTreeEnginePayload::ExpandXof(build_ct_merkle_expand_xof_payload(
                &overlong_tag,
                b"input",
                CtMerkleExpandXofPayloadOverrides {
                    sponge_mode: Some(CtMerkleSpongeMode::DomainSeparatedCshake256),
                    ..Default::default()
                },
            )),
            Err(CtMerkleError::InvalidSpongeCustomization {
                sponge_mode: CtMerkleSpongeMode::DomainSeparatedCshake256,
                domain_tag_bytes: CT_MERKLE_MAX_DOMAIN_TAG_BYTES + 1,
                max_domain_tag_bytes: CT_MERKLE_MAX_DOMAIN_TAG_BYTES,
            }),
        ),
        (
            "BRANCH-SPONGE-CUSTOMIZATION-OR-LENGTH-REFUSED: digest_secret_wrong_width",
            ExecuteCtMerkleTreeEnginePayload::DigestBytes64(
                build_ct_merkle_digest_bytes64_payload(
                    b"",
                    b"input",
                    CtMerkleDigestBytes64PayloadOverrides {
                        output_target: Some(CtMerkleDigestOutputTarget::SecretWrapped {
                            output_secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                                declared_byte_length: 32,
                            },
                        }),
                        ..Default::default()
                    },
                ),
            ),
            Err(CtMerkleError::XofOutputLengthOutOfRange {
                min_bytes: CT_MERKLE_CHAINING_VALUE_BYTES,
                max_bytes: CT_MERKLE_CHAINING_VALUE_BYTES,
                actual_bytes: 32,
            }),
        ),
        (
            "BRANCH-SPONGE-CUSTOMIZATION-OR-LENGTH-REFUSED: xof_public_zero_length",
            ExecuteCtMerkleTreeEnginePayload::ExpandXof(build_ct_merkle_expand_xof_payload(
                b"",
                b"input",
                CtMerkleExpandXofPayloadOverrides {
                    output_target: Some(CtMerkleXofOutputTarget::PublicStream {
                        output_byte_length: 0,
                    }),
                    ..Default::default()
                },
            )),
            Err(CtMerkleError::XofOutputLengthOutOfRange {
                min_bytes: 1,
                max_bytes: CT_MERKLE_MAX_XOF_OUTPUT_BYTES,
                actual_bytes: 0,
            }),
        ),
        (
            "BRANCH-SPONGE-CUSTOMIZATION-OR-LENGTH-REFUSED: xof_public_exceeds_max",
            ExecuteCtMerkleTreeEnginePayload::ExpandXof(build_ct_merkle_expand_xof_payload(
                b"",
                b"input",
                CtMerkleExpandXofPayloadOverrides {
                    output_target: Some(CtMerkleXofOutputTarget::PublicStream {
                        output_byte_length: CT_MERKLE_MAX_XOF_OUTPUT_BYTES + 1,
                    }),
                    ..Default::default()
                },
            )),
            Err(CtMerkleError::XofOutputLengthOutOfRange {
                min_bytes: 1,
                max_bytes: CT_MERKLE_MAX_XOF_OUTPUT_BYTES,
                actual_bytes: CT_MERKLE_MAX_XOF_OUTPUT_BYTES + 1,
            }),
        ),
        (
            "BRANCH-SPONGE-CUSTOMIZATION-OR-LENGTH-REFUSED: xof_secret_zero_length",
            ExecuteCtMerkleTreeEnginePayload::ExpandXof(build_ct_merkle_expand_xof_payload(
                b"dom",
                b"input",
                CtMerkleExpandXofPayloadOverrides {
                    output_target: Some(CtMerkleXofOutputTarget::SecretWrapped {
                        output_secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                            declared_byte_length: 0,
                        },
                    }),
                    ..Default::default()
                },
            )),
            Err(CtMerkleError::XofOutputLengthOutOfRange {
                min_bytes: MIN_SECRET_BYTE_LENGTH,
                max_bytes: CT_MERKLE_MAX_SECRET_XOF_OUTPUT_BYTES,
                actual_bytes: 0,
            }),
        ),
        (
            "BRANCH-SPONGE-CUSTOMIZATION-OR-LENGTH-REFUSED: xof_secret_exceeds_max",
            ExecuteCtMerkleTreeEnginePayload::ExpandXof(build_ct_merkle_expand_xof_payload(
                b"dom",
                b"input",
                CtMerkleExpandXofPayloadOverrides {
                    output_target: Some(CtMerkleXofOutputTarget::SecretWrapped {
                        output_secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                            declared_byte_length: CT_MERKLE_MAX_SECRET_XOF_OUTPUT_BYTES + 1,
                        },
                    }),
                    ..Default::default()
                },
            )),
            Err(CtMerkleError::XofOutputLengthOutOfRange {
                min_bytes: MIN_SECRET_BYTE_LENGTH,
                max_bytes: CT_MERKLE_MAX_SECRET_XOF_OUTPUT_BYTES,
                actual_bytes: CT_MERKLE_MAX_SECRET_XOF_OUTPUT_BYTES + 1,
            }),
        ),
    ];

    for (case_name, payload, expected) in cases {
        // Act
        let outcome = execute_ct_merkle_tree_engine(&deps, params, payload);

        // Assert
        assert_eq!(outcome, expected, "{case_name}");
    }
} // sponge_operations_refuse_invalid_customization_and_output_length_bounds

/// Covers: CR-11, BRANCH-DIGEST-BYTES64-SUCCESS
/// Contract: DigestBytes64 matches FIPS 202 SHAKE256 and NIST SP 800-185 cSHAKE256 64-byte known-answer vectors for both PublicFixed and SecretWrapped targets.
/// Arrange: FIPS 202 empty input for SHAKE256 and NIST SP 800-185 Sample #1 input ([0, 1, 2, 3], S = "Email Signature") for cSHAKE256, targeting both PublicFixed and SecretWrapped(DerivedKeyMaterial, 64B).
/// Act: dispatch all four DigestBytes64 payloads through execute_ct_merkle_tree_engine.
/// Assert: public and secret-wrapped digests equal the exact published NIST 64-byte KAT vectors and preserve the target SecretFormDescriptor.
#[test]
fn digest_bytes64_matches_fips_202_and_sp_800_185_known_answer_vectors() {
    // Arrange
    let deps =
        build_execute_ct_merkle_tree_engine_deps(ExecuteCtMerkleTreeEngineDepsOverrides::default());
    let params = build_execute_ct_merkle_tree_engine_params(
        ExecuteCtMerkleTreeEngineParamsOverrides::default(),
    );
    let secret_form = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: CT_MERKLE_CHAINING_VALUE_BYTES,
    };

    // Act
    let shake_public = execute_ct_merkle_tree_engine(
        &deps,
        params,
        ExecuteCtMerkleTreeEnginePayload::DigestBytes64(build_ct_merkle_digest_bytes64_payload(
            b"",
            b"",
            CtMerkleDigestBytes64PayloadOverrides::default(),
        )),
    )
    .expect("SHAKE256 public digest succeeds");
    let shake_secret = execute_ct_merkle_tree_engine(
        &deps,
        params,
        ExecuteCtMerkleTreeEnginePayload::DigestBytes64(build_ct_merkle_digest_bytes64_payload(
            b"",
            b"",
            CtMerkleDigestBytes64PayloadOverrides {
                output_target: Some(CtMerkleDigestOutputTarget::SecretWrapped {
                    output_secret_form: secret_form,
                }),
                ..Default::default()
            },
        )),
    )
    .expect("SHAKE256 secret digest succeeds");
    let cshake_public = execute_ct_merkle_tree_engine(
        &deps,
        params,
        ExecuteCtMerkleTreeEnginePayload::DigestBytes64(build_ct_merkle_digest_bytes64_payload(
            b"Email Signature",
            &[0x00, 0x01, 0x02, 0x03],
            CtMerkleDigestBytes64PayloadOverrides::default(),
        )),
    )
    .expect("cSHAKE256 public digest succeeds");
    let cshake_secret = execute_ct_merkle_tree_engine(
        &deps,
        params,
        ExecuteCtMerkleTreeEnginePayload::DigestBytes64(build_ct_merkle_digest_bytes64_payload(
            b"Email Signature",
            &[0x00, 0x01, 0x02, 0x03],
            CtMerkleDigestBytes64PayloadOverrides {
                output_target: Some(CtMerkleDigestOutputTarget::SecretWrapped {
                    output_secret_form: secret_form,
                }),
                ..Default::default()
            },
        )),
    )
    .expect("cSHAKE256 secret digest succeeds");

    // Assert
    assert_eq!(
        shake_public,
        ExecuteCtMerkleTreeEngineSuccessReturn::DigestedBytes64(
            CtMerkleDigestBytes64Output::PublicFixed(FIPS_202_SHAKE256_EMPTY_64)
        )
    );
    let ExecuteCtMerkleTreeEngineSuccessReturn::DigestedBytes64(
        CtMerkleDigestBytes64Output::SecretWrapped(shake_wrapper),
    ) = shake_secret
    else {
        panic!("expected SecretWrapped shake_secret return");
    };
    assert_eq!(shake_wrapper.form_descriptor(), secret_form);
    assert_eq!(
        shake_wrapper.expose_secret_bytes(),
        &FIPS_202_SHAKE256_EMPTY_64
    );
    assert_eq!(
        cshake_public,
        ExecuteCtMerkleTreeEngineSuccessReturn::DigestedBytes64(
            CtMerkleDigestBytes64Output::PublicFixed(SP_800_185_CSHAKE256_SAMPLE_1_64)
        )
    );
    let ExecuteCtMerkleTreeEngineSuccessReturn::DigestedBytes64(
        CtMerkleDigestBytes64Output::SecretWrapped(cshake_wrapper),
    ) = cshake_secret
    else {
        panic!("expected SecretWrapped cshake_secret return");
    };
    assert_eq!(cshake_wrapper.form_descriptor(), secret_form);
    assert_eq!(
        cshake_wrapper.expose_secret_bytes(),
        &SP_800_185_CSHAKE256_SAMPLE_1_64
    );
} // digest_bytes64_matches_fips_202_and_sp_800_185_known_answer_vectors

/// Covers: CR-11, BRANCH-EXPAND-XOF-SUCCESS
/// Contract: ExpandXof produces prefix-consistent SHAKE256 and cSHAKE256 extendable-output streams across PublicStream and SecretWrapped targets from 1 byte up to multi-block lengths.
/// Arrange: SHAKE256 empty input at 32 and 96 bytes, and cSHAKE256 Sample #1 input at 1, 64, and 128 bytes targeting PublicStream and SecretWrapped(EntropyDraw, 96B).
/// Act: dispatch ExpandXof for each length and target through execute_ct_merkle_tree_engine.
/// Assert: exact lengths match, shorter outputs are strict byte prefixes of longer outputs, 64-byte prefixes match the NIST KATs, and SecretWrapped preserves form_descriptor and matches the public stream.
#[test]
fn expand_xof_preserves_prefix_consistency_and_matches_nist_kats() {
    // Arrange
    let deps =
        build_execute_ct_merkle_tree_engine_deps(ExecuteCtMerkleTreeEngineDepsOverrides::default());
    let params = build_execute_ct_merkle_tree_engine_params(
        ExecuteCtMerkleTreeEngineParamsOverrides::default(),
    );
    let secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: 96,
    };

    // Act
    let shake_32 = execute_ct_merkle_tree_engine(
        &deps,
        params,
        ExecuteCtMerkleTreeEnginePayload::ExpandXof(build_ct_merkle_expand_xof_payload(
            b"",
            b"",
            CtMerkleExpandXofPayloadOverrides {
                output_target: Some(CtMerkleXofOutputTarget::PublicStream {
                    output_byte_length: 32,
                }),
                ..Default::default()
            },
        )),
    )
    .expect("SHAKE256 32B succeeds");
    let shake_96_pub = execute_ct_merkle_tree_engine(
        &deps,
        params,
        ExecuteCtMerkleTreeEnginePayload::ExpandXof(build_ct_merkle_expand_xof_payload(
            b"",
            b"",
            CtMerkleExpandXofPayloadOverrides {
                output_target: Some(CtMerkleXofOutputTarget::PublicStream {
                    output_byte_length: 96,
                }),
                ..Default::default()
            },
        )),
    )
    .expect("SHAKE256 96B public succeeds");
    let shake_96_sec = execute_ct_merkle_tree_engine(
        &deps,
        params,
        ExecuteCtMerkleTreeEnginePayload::ExpandXof(build_ct_merkle_expand_xof_payload(
            b"",
            b"",
            CtMerkleExpandXofPayloadOverrides {
                output_target: Some(CtMerkleXofOutputTarget::SecretWrapped {
                    output_secret_form: secret_form,
                }),
                ..Default::default()
            },
        )),
    )
    .expect("SHAKE256 96B secret succeeds");
    let cshake_1 = execute_ct_merkle_tree_engine(
        &deps,
        params,
        ExecuteCtMerkleTreeEnginePayload::ExpandXof(build_ct_merkle_expand_xof_payload(
            b"Email Signature",
            &[0x00, 0x01, 0x02, 0x03],
            CtMerkleExpandXofPayloadOverrides {
                output_target: Some(CtMerkleXofOutputTarget::PublicStream {
                    output_byte_length: 1,
                }),
                ..Default::default()
            },
        )),
    )
    .expect("cSHAKE256 1B succeeds");
    let cshake_128 = execute_ct_merkle_tree_engine(
        &deps,
        params,
        ExecuteCtMerkleTreeEnginePayload::ExpandXof(build_ct_merkle_expand_xof_payload(
            b"Email Signature",
            &[0x00, 0x01, 0x02, 0x03],
            CtMerkleExpandXofPayloadOverrides {
                output_target: Some(CtMerkleXofOutputTarget::PublicStream {
                    output_byte_length: 128,
                }),
                ..Default::default()
            },
        )),
    )
    .expect("cSHAKE256 128B succeeds");

    // Assert
    let ExecuteCtMerkleTreeEngineSuccessReturn::ExpandedXof(CtMerkleExpandXofOutput::PublicStream(
        shake_32_bytes,
    )) = shake_32
    else {
        panic!("expected PublicStream shake_32");
    };
    let ExecuteCtMerkleTreeEngineSuccessReturn::ExpandedXof(CtMerkleExpandXofOutput::PublicStream(
        shake_96_bytes,
    )) = shake_96_pub
    else {
        panic!("expected PublicStream shake_96_pub");
    };
    let ExecuteCtMerkleTreeEngineSuccessReturn::ExpandedXof(CtMerkleExpandXofOutput::PublicStream(
        cshake_1_bytes,
    )) = cshake_1
    else {
        panic!("expected PublicStream cshake_1");
    };
    let ExecuteCtMerkleTreeEngineSuccessReturn::ExpandedXof(CtMerkleExpandXofOutput::PublicStream(
        cshake_128_bytes,
    )) = cshake_128
    else {
        panic!("expected PublicStream cshake_128");
    };
    assert_eq!(shake_32_bytes.len(), 32);
    assert_eq!(shake_96_bytes.len(), 96);
    assert_eq!(&shake_96_bytes[..32], shake_32_bytes.as_slice());
    assert_eq!(&shake_96_bytes[..64], &FIPS_202_SHAKE256_EMPTY_64);
    let ExecuteCtMerkleTreeEngineSuccessReturn::ExpandedXof(
        CtMerkleExpandXofOutput::SecretWrapped(shake_96_wrapper),
    ) = shake_96_sec
    else {
        panic!("expected SecretWrapped shake_96_sec");
    };
    assert_eq!(shake_96_wrapper.form_descriptor(), secret_form);
    assert_eq!(
        shake_96_wrapper.expose_secret_bytes(),
        shake_96_bytes.as_slice()
    );
    assert_eq!(cshake_1_bytes, vec![SP_800_185_CSHAKE256_SAMPLE_1_64[0]]);
    assert_eq!(cshake_128_bytes.len(), 128);
    assert_eq!(&cshake_128_bytes[..64], &SP_800_185_CSHAKE256_SAMPLE_1_64);
} // expand_xof_preserves_prefix_consistency_and_matches_nist_kats
