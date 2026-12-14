//! Refusal-contract and `run_hash_to_scalar_conformance` tests for `CShake256ScalarHasher`.

#![allow(clippy::expect_used, clippy::panic)]

use std::error::Error;

use canonical_codec::field_frame::{
    ByteLengthBoundsOverrides, CanonicalCodecError, FieldDescriptor,
    FieldFrameConstructorParamsOverrides, FieldFrameSchemaConstructorParamsOverrides, FieldKind,
    FieldValue, MAX_FIELD_FRAME_BYTES, build_byte_length_bounds, build_field_frame,
    build_field_frame_schema,
};

use crate::scalar_hash_trait::{
    HashBytesToScalarParams, HashBytesToScalarParamsOverrides, HashBytesToScalarPayloadOverrides,
    HashBytesToScalarReturn, HashFrameToScalarParams, HashFrameToScalarParamsOverrides,
    HashFrameToScalarPayload, HashFrameToScalarPayloadOverrides, HashFrameToScalarReturn,
    HashToScalarAlgorithmId, IHashToScalarCapability, MAX_SCALAR_HASH_PAYLOAD_BYTES,
    ScalarFieldElementConstructorParamsOverrides, ScalarFieldModulusId, ScalarHashConformanceCheck,
    ScalarHashConformanceDepsOverrides, ScalarHashConformanceParamsOverrides,
    ScalarHashConformancePayloadOverrides, ScalarHashConformanceSuccessReturn,
    ScalarHashDomainTagConstructorParamsOverrides, ScalarHashError,
    ScalarHashKnownAnswerVectorOverrides, build_hash_bytes_to_scalar_params,
    build_hash_bytes_to_scalar_payload, build_hash_frame_to_scalar_params,
    build_hash_frame_to_scalar_payload, build_scalar_field_element,
    build_scalar_hash_conformance_deps, build_scalar_hash_conformance_params,
    build_scalar_hash_conformance_payload, build_scalar_hash_domain_tag,
    build_scalar_hash_known_answer_vector, run_hash_to_scalar_conformance,
};

use super::test::{
    KAT_AABB_RAW_BLS12_381_BE, KAT_AABB_RAW_BN254_BE, KAT_EMPTY_RAW_BLS12_381_BE,
    KAT_EMPTY_RAW_BN254_BE, KAT_ENCODED_AS_RAW_BLS12_381_BE, KAT_ENCODED_AS_RAW_BN254_BE,
};
use super::{CShake256ScalarHasherConstructorParamsOverrides, build_cshake256_scalar_hasher};

/// Covers: CR-08, CR-10, BRANCH-HASH-BYTES-EXCEED-MAX
/// Contract: CShake256ScalarHasher::hash_bytes_to_scalar rejects raw byte slices exceeding MAX_SCALAR_HASH_PAYLOAD_BYTES ahead of sponge absorption or U512 reduction.
/// Arrange: built CShake256ScalarHasher and a 1_048_577-byte raw byte buffer exercised across ScalarFieldModulusId::Bn254 and ScalarFieldModulusId::Bls12381.
/// Act: invoke IHashToScalarCapability::hash_bytes_to_scalar for each modulus over the oversized buffer.
/// Assert: each call returns Err(ScalarHashError::PayloadBytesExceedMax { max_bytes: 1_048_576, actual_bytes: 1_048_577 }) with no nested Error::source.
#[test]
fn cshake256_scalar_hasher_hash_bytes_to_scalar_refuses_payload_exceeding_max_bytes() {
    // Arrange
    struct Case {
        case_name: &'static str,
        branch_tag: &'static str,
        params: HashBytesToScalarParams,
    }
    let hasher = build_cshake256_scalar_hasher(CShake256ScalarHasherConstructorParamsOverrides);
    let oversized_buf = vec![0xAB_u8; 1_048_577];
    let cases = [
        Case {
            case_name: "oversized_raw_bn254",
            branch_tag: "BRANCH-HASH-BYTES-EXCEED-MAX",
            params: build_hash_bytes_to_scalar_params(HashBytesToScalarParamsOverrides {
                modulus_id: Some(ScalarFieldModulusId::Bn254),
                ..HashBytesToScalarParamsOverrides::default()
            }),
        },
        Case {
            case_name: "oversized_raw_bls12_381",
            branch_tag: "BRANCH-HASH-BYTES-EXCEED-MAX",
            params: build_hash_bytes_to_scalar_params(HashBytesToScalarParamsOverrides {
                modulus_id: Some(ScalarFieldModulusId::Bls12381),
                ..HashBytesToScalarParamsOverrides::default()
            }),
        },
    ];

    struct BytesRefusalOutcome {
        case_name: &'static str,
        branch_tag: &'static str,
        outcome: HashBytesToScalarReturn,
    }

    // Act
    let outcomes: Vec<BytesRefusalOutcome> = cases
        .into_iter()
        .map(|case| {
            let outcome = hasher.hash_bytes_to_scalar(
                case.params,
                build_hash_bytes_to_scalar_payload(
                    &oversized_buf,
                    HashBytesToScalarPayloadOverrides,
                ),
            );
            BytesRefusalOutcome {
                case_name: case.case_name,
                branch_tag: case.branch_tag,
                outcome,
            }
        })
        .collect();

    // Assert
    for row in outcomes {
        let case_name = row.case_name;
        let branch_tag = row.branch_tag;
        let err = row.outcome.expect_err("oversized raw payload must fail");
        assert!(err.source().is_none(), "{case_name} ({branch_tag})");
        assert_eq!(
            err,
            ScalarHashError::PayloadBytesExceedMax {
                max_bytes: 1_048_576,
                actual_bytes: 1_048_577,
            },
            "{case_name} ({branch_tag})"
        );
    }
} // cshake256_scalar_hasher_hash_bytes_to_scalar_refuses_payload_exceeding_max_bytes

/// Covers: CR-08, CR-10, BRANCH-HASH-FRAME-SCHEMA-REFUSAL
/// Contract: CShake256ScalarHasher::hash_frame_to_scalar propagates inner FieldFrameSchema refusals unchanged inside ScalarHashError::CanonicalCodec with recoverable Error::source.
/// Arrange: built CShake256ScalarHasher and table of non-conforming (schema, frame) pairs covering field-count mismatch, lowest-index FieldKind mismatch, lowest-index ByteLengthBounds refusal, and inner schema max_encoded_bytes overflow across Bn254 and Bls12381.
/// Act: invoke IHashToScalarCapability::hash_frame_to_scalar for each row's schema and non-conforming frame.
/// Assert: each row returns Err(ScalarHashError::CanonicalCodec(expected_codec_error)) and Error::source downcasts by reference to the exact CanonicalCodecError.
#[test]
fn cshake256_scalar_hasher_hash_frame_to_scalar_propagates_schema_refusals_unchanged() {
    // Arrange
    struct RefusalCase<'a> {
        case_name: &'static str,
        branch_tag: &'static str,
        params: HashFrameToScalarParams,
        payload: HashFrameToScalarPayload<'a>,
        expected_codec_error: CanonicalCodecError,
    }
    let hasher = build_cshake256_scalar_hasher(CShake256ScalarHasherConstructorParamsOverrides);
    let bounds_2_to_4 = build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(2),
        max_bytes: Some(4),
    });
    let count_schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![FieldDescriptor::Bool, FieldDescriptor::Uint64]),
        max_encoded_bytes: Some(128),
    });
    let count_frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![FieldValue::Bool(true)]),
    });
    let kind_schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![
            FieldDescriptor::Bool,
            FieldDescriptor::Uint32,
            FieldDescriptor::Uint64,
        ]),
        max_encoded_bytes: Some(128),
    });
    let kind_frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![
            FieldValue::Bool(false),
            FieldValue::Bool(true),
            FieldValue::Bool(false),
        ]),
    });
    let bounds_schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![
            FieldDescriptor::Bool,
            FieldDescriptor::Bytes(bounds_2_to_4),
            FieldDescriptor::Bytes(bounds_2_to_4),
        ]),
        max_encoded_bytes: Some(128),
    });
    let bounds_frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![
            FieldValue::Bool(true),
            FieldValue::Bytes(vec![0x01_u8]),
            FieldValue::Bytes(vec![0x02_u8; 9]),
        ]),
    });
    let limit_schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![FieldDescriptor::Bytes32]),
        max_encoded_bytes: Some(16),
    });
    let limit_frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![FieldValue::Bytes32([0x44_u8; 32])]),
    });
    let cases = [
        RefusalCase {
            case_name: "field_count_mismatch_bn254",
            branch_tag: "BRANCH-HASH-FRAME-SCHEMA-REFUSAL",
            params: build_hash_frame_to_scalar_params(HashFrameToScalarParamsOverrides {
                modulus_id: Some(ScalarFieldModulusId::Bn254),
                ..HashFrameToScalarParamsOverrides::default()
            }),
            payload: build_hash_frame_to_scalar_payload(
                &count_schema,
                &count_frame,
                HashFrameToScalarPayloadOverrides,
            ),
            expected_codec_error: CanonicalCodecError::FieldCountMismatch {
                expected_fields: 2,
                actual_fields: 1,
            },
        },
        RefusalCase {
            case_name: "lowest_index_kind_mismatch_bls12_381",
            branch_tag: "BRANCH-HASH-FRAME-SCHEMA-REFUSAL",
            params: build_hash_frame_to_scalar_params(HashFrameToScalarParamsOverrides {
                modulus_id: Some(ScalarFieldModulusId::Bls12381),
                ..HashFrameToScalarParamsOverrides::default()
            }),
            payload: build_hash_frame_to_scalar_payload(
                &kind_schema,
                &kind_frame,
                HashFrameToScalarPayloadOverrides,
            ),
            expected_codec_error: CanonicalCodecError::FieldKindMismatch {
                index: 1,
                expected_kind: FieldKind::Uint32,
                actual_kind: FieldKind::Bool,
            },
        },
        RefusalCase {
            case_name: "lowest_index_byte_length_bounds_bn254",
            branch_tag: "BRANCH-HASH-FRAME-SCHEMA-REFUSAL",
            params: build_hash_frame_to_scalar_params(HashFrameToScalarParamsOverrides {
                modulus_id: Some(ScalarFieldModulusId::Bn254),
                ..HashFrameToScalarParamsOverrides::default()
            }),
            payload: build_hash_frame_to_scalar_payload(
                &bounds_schema,
                &bounds_frame,
                HashFrameToScalarPayloadOverrides,
            ),
            expected_codec_error: CanonicalCodecError::FieldLengthOutOfBounds {
                index: 1,
                min_bytes: 2,
                max_bytes: 4,
                actual_bytes: 1,
            },
        },
        RefusalCase {
            case_name: "inner_schema_encoded_limit_exceeded_bls12_381",
            branch_tag: "BRANCH-HASH-FRAME-SCHEMA-REFUSAL",
            params: build_hash_frame_to_scalar_params(HashFrameToScalarParamsOverrides {
                modulus_id: Some(ScalarFieldModulusId::Bls12381),
                ..HashFrameToScalarParamsOverrides::default()
            }),
            payload: build_hash_frame_to_scalar_payload(
                &limit_schema,
                &limit_frame,
                HashFrameToScalarPayloadOverrides,
            ),
            expected_codec_error: CanonicalCodecError::EncodedFrameExceedsLimit {
                max_encoded_bytes: 16,
                actual_bytes: 35,
            },
        },
    ];

    struct FrameRefusalOutcome {
        case_name: &'static str,
        branch_tag: &'static str,
        outcome: HashFrameToScalarReturn,
        expected_codec_error: CanonicalCodecError,
    }

    // Act
    let outcomes: Vec<FrameRefusalOutcome> = cases
        .into_iter()
        .map(|case| {
            let outcome = hasher.hash_frame_to_scalar(case.params, case.payload);
            FrameRefusalOutcome {
                case_name: case.case_name,
                branch_tag: case.branch_tag,
                outcome,
                expected_codec_error: case.expected_codec_error,
            }
        })
        .collect();

    // Assert
    for row in outcomes {
        let case_name = row.case_name;
        let branch_tag = row.branch_tag;
        let expected_codec_error = row.expected_codec_error;
        let err = row
            .outcome
            .expect_err("non-conforming structured frame must fail");
        let downcast = err
            .source()
            .and_then(|src| src.downcast_ref::<CanonicalCodecError>());
        assert_eq!(
            downcast,
            Some(&expected_codec_error),
            "{case_name} ({branch_tag})"
        );
        assert_eq!(
            err,
            ScalarHashError::CanonicalCodec(expected_codec_error),
            "{case_name} ({branch_tag})"
        );
    }
} // cshake256_scalar_hasher_hash_frame_to_scalar_propagates_schema_refusals_unchanged

/// Covers: CR-08, CR-10, BRANCH-HASH-FRAME-EXCEEDS-MAX
/// Contract: CShake256ScalarHasher::hash_frame_to_scalar rejects schema-conforming structured frames whose serialized inner FieldFrameCodec length exceeds MAX_SCALAR_HASH_PAYLOAD_BYTES.
/// Arrange: built CShake256ScalarHasher, single-field Bytes schema bounded to 0..=1_048_576 with max_encoded_bytes MAX_FIELD_FRAME_BYTES, and conforming frame holding 1_048_570 bytes (serializing to 1_048_577 inner bytes) across Bn254 and Bls12381.
/// Act: invoke IHashToScalarCapability::hash_frame_to_scalar for Bn254 and Bls12381 over the oversized conforming inner frame.
/// Assert: each call returns Err(ScalarHashError::PayloadBytesExceedMax { max_bytes: 1_048_576, actual_bytes: 1_048_577 }) with no nested Error::source.
#[test]
fn cshake256_scalar_hasher_hash_frame_to_scalar_refuses_serialized_inner_frame_exceeding_max_bytes()
{
    // Arrange
    let hasher = build_cshake256_scalar_hasher(CShake256ScalarHasherConstructorParamsOverrides);
    let schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![FieldDescriptor::Bytes(build_byte_length_bounds(
            ByteLengthBoundsOverrides {
                min_bytes: Some(0),
                max_bytes: Some(MAX_SCALAR_HASH_PAYLOAD_BYTES),
            },
        ))]),
        max_encoded_bytes: Some(MAX_FIELD_FRAME_BYTES),
    });
    let frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![FieldValue::Bytes(vec![0x5A_u8; 1_048_570])]),
    });

    // Act
    let bn254_outcome = hasher.hash_frame_to_scalar(
        build_hash_frame_to_scalar_params(HashFrameToScalarParamsOverrides {
            modulus_id: Some(ScalarFieldModulusId::Bn254),
            ..HashFrameToScalarParamsOverrides::default()
        }),
        build_hash_frame_to_scalar_payload(&schema, &frame, HashFrameToScalarPayloadOverrides),
    );
    let bls_outcome = hasher.hash_frame_to_scalar(
        build_hash_frame_to_scalar_params(HashFrameToScalarParamsOverrides {
            modulus_id: Some(ScalarFieldModulusId::Bls12381),
            ..HashFrameToScalarParamsOverrides::default()
        }),
        build_hash_frame_to_scalar_payload(&schema, &frame, HashFrameToScalarPayloadOverrides),
    );

    // Assert
    for (modulus_label, outcome) in [("Bn254", bn254_outcome), ("Bls12381", bls_outcome)] {
        let err = outcome.expect_err("oversized serialized inner frame must fail");
        assert!(err.source().is_none(), "{modulus_label}");
        assert_eq!(
            err,
            ScalarHashError::PayloadBytesExceedMax {
                max_bytes: 1_048_576,
                actual_bytes: 1_048_577,
            },
            "{modulus_label}"
        );
    }
} // cshake256_scalar_hasher_hash_frame_to_scalar_refuses_serialized_inner_frame_exceeding_max_bytes

/// Covers: CR-08, CR-10, CR-11, S32, E93, BRANCH-HASHER-NEW, BRANCH-ALGORITHM-ID, BRANCH-HASH-BYTES-EXCEED-MAX, BRANCH-HASH-BYTES-SUCCESS, BRANCH-HASH-FRAME-SCHEMA-REFUSAL, BRANCH-HASH-FRAME-EXCEEDS-MAX, BRANCH-HASH-FRAME-SUCCESS
/// Contract: CShake256ScalarHasher satisfies all ten ScalarHashConformanceCheck::ALL contract checks in run_hash_to_scalar_conformance across persisted regressions, boundary fixtures, refusal contracts, modulus-sensitivity sweeps, seeded proptest samples, and frozen NIST SP 800-185 cSHAKE256-512 known-answer vectors.
/// Arrange: built ScalarHashConformanceDeps wrapping build_cshake256_scalar_hasher, ScalarHashConformanceParams expecting HashToScalarAlgorithmId::CShake256Wide with 16 seeded proptest cases per (modulus_id, schema) pair, and ScalarHashConformancePayload carrying 6 frozen independent Bn254 and Bls12381 ScalarHashKnownAnswerVector fixtures.
/// Act: invoke run_hash_to_scalar_conformance(&deps, params, payload).
/// Assert: ScalarHashConformanceCheck::ALL has 10 checks and run_hash_to_scalar_conformance returns Ok(ScalarHashConformanceSuccessReturn { cases_verified: 123 }).
#[test]
fn cshake256_scalar_hasher_satisfies_full_hash_to_scalar_conformance_suite_and_frozen_kats() {
    // Arrange
    let deps = build_scalar_hash_conformance_deps(
        build_cshake256_scalar_hasher(CShake256ScalarHasherConstructorParamsOverrides),
        ScalarHashConformanceDepsOverrides,
    );
    let params = build_scalar_hash_conformance_params(ScalarHashConformanceParamsOverrides {
        expected_algorithm_id: Some(HashToScalarAlgorithmId::CShake256Wide),
        proptest_cases: Some(16),
        seed: None,
    });
    let known_answer_vectors = vec![
        build_scalar_hash_known_answer_vector(ScalarHashKnownAnswerVectorOverrides {
            modulus_id: Some(ScalarFieldModulusId::Bn254),
            domain_tag: Some(build_scalar_hash_domain_tag(
                ScalarHashDomainTagConstructorParamsOverrides {
                    tag: Some(String::from("ct/v1")),
                },
            )),
            bytes: Some(Vec::new()),
            expected_scalar: Some(build_scalar_field_element(
                ScalarFieldElementConstructorParamsOverrides {
                    modulus_id: Some(ScalarFieldModulusId::Bn254),
                    canonical_be_bytes: Some(KAT_EMPTY_RAW_BN254_BE),
                },
            )),
        }),
        build_scalar_hash_known_answer_vector(ScalarHashKnownAnswerVectorOverrides {
            modulus_id: Some(ScalarFieldModulusId::Bls12381),
            domain_tag: Some(build_scalar_hash_domain_tag(
                ScalarHashDomainTagConstructorParamsOverrides {
                    tag: Some(String::from("ct/v1")),
                },
            )),
            bytes: Some(Vec::new()),
            expected_scalar: Some(build_scalar_field_element(
                ScalarFieldElementConstructorParamsOverrides {
                    modulus_id: Some(ScalarFieldModulusId::Bls12381),
                    canonical_be_bytes: Some(KAT_EMPTY_RAW_BLS12_381_BE),
                },
            )),
        }),
        build_scalar_hash_known_answer_vector(ScalarHashKnownAnswerVectorOverrides {
            modulus_id: Some(ScalarFieldModulusId::Bn254),
            domain_tag: Some(build_scalar_hash_domain_tag(
                ScalarHashDomainTagConstructorParamsOverrides {
                    tag: Some(String::from("ct/v1")),
                },
            )),
            bytes: Some(vec![0xAA_u8, 0xBB_u8]),
            expected_scalar: Some(build_scalar_field_element(
                ScalarFieldElementConstructorParamsOverrides {
                    modulus_id: Some(ScalarFieldModulusId::Bn254),
                    canonical_be_bytes: Some(KAT_AABB_RAW_BN254_BE),
                },
            )),
        }),
        build_scalar_hash_known_answer_vector(ScalarHashKnownAnswerVectorOverrides {
            modulus_id: Some(ScalarFieldModulusId::Bls12381),
            domain_tag: Some(build_scalar_hash_domain_tag(
                ScalarHashDomainTagConstructorParamsOverrides {
                    tag: Some(String::from("ct/v1")),
                },
            )),
            bytes: Some(vec![0xAA_u8, 0xBB_u8]),
            expected_scalar: Some(build_scalar_field_element(
                ScalarFieldElementConstructorParamsOverrides {
                    modulus_id: Some(ScalarFieldModulusId::Bls12381),
                    canonical_be_bytes: Some(KAT_AABB_RAW_BLS12_381_BE),
                },
            )),
        }),
        build_scalar_hash_known_answer_vector(ScalarHashKnownAnswerVectorOverrides {
            modulus_id: Some(ScalarFieldModulusId::Bn254),
            domain_tag: Some(build_scalar_hash_domain_tag(
                ScalarHashDomainTagConstructorParamsOverrides {
                    tag: Some(String::from("ct/v1")),
                },
            )),
            bytes: Some(vec![0x00, 0x02, 0x01, 0x01, 0x03, 0x12, 0x34]),
            expected_scalar: Some(build_scalar_field_element(
                ScalarFieldElementConstructorParamsOverrides {
                    modulus_id: Some(ScalarFieldModulusId::Bn254),
                    canonical_be_bytes: Some(KAT_ENCODED_AS_RAW_BN254_BE),
                },
            )),
        }),
        build_scalar_hash_known_answer_vector(ScalarHashKnownAnswerVectorOverrides {
            modulus_id: Some(ScalarFieldModulusId::Bls12381),
            domain_tag: Some(build_scalar_hash_domain_tag(
                ScalarHashDomainTagConstructorParamsOverrides {
                    tag: Some(String::from("ct/v1")),
                },
            )),
            bytes: Some(vec![0x00, 0x02, 0x01, 0x01, 0x03, 0x12, 0x34]),
            expected_scalar: Some(build_scalar_field_element(
                ScalarFieldElementConstructorParamsOverrides {
                    modulus_id: Some(ScalarFieldModulusId::Bls12381),
                    canonical_be_bytes: Some(KAT_ENCODED_AS_RAW_BLS12_381_BE),
                },
            )),
        }),
    ];
    let payload = build_scalar_hash_conformance_payload(ScalarHashConformancePayloadOverrides {
        schemas: None,
        regression_cases: None,
        known_answer_vectors: Some(known_answer_vectors),
    });

    // Act
    let outcome = run_hash_to_scalar_conformance(&deps, params, payload);

    // Assert
    assert_eq!(ScalarHashConformanceCheck::ALL.len(), 10);
    assert_eq!(
        outcome,
        Ok(ScalarHashConformanceSuccessReturn {
            cases_verified: 123,
        })
    );
} // cshake256_scalar_hasher_satisfies_full_hash_to_scalar_conformance_suite_and_frozen_kats
