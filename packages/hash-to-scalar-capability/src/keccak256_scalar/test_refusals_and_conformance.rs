//! Unit tests for `Keccak256ScalarHasher` structured-frame refusals (`BRANCH-HASH-FRAME-SCHEMA-REFUSAL`,
//! `BRANCH-HASH-FRAME-EXCEEDS-MAX`) and full `run_hash_to_scalar_conformance` verification.

use std::error::Error;

use canonical_codec::field_frame::{
    ByteLengthBoundsOverrides, CanonicalCodecError, FieldDescriptor, FieldFrame,
    FieldFrameConstructorParamsOverrides, FieldFrameSchema,
    FieldFrameSchemaConstructorParamsOverrides, FieldKind, FieldValue, MAX_FIELD_FRAME_BYTES,
    build_byte_length_bounds, build_field_frame, build_field_frame_schema,
};

use super::{Keccak256ScalarHasherConstructorParamsOverrides, build_keccak256_scalar_hasher};
use crate::scalar_hash_trait::{
    HashFrameToScalarParams, HashFrameToScalarParamsOverrides, HashFrameToScalarPayloadOverrides,
    HashFrameToScalarReturn, HashToScalarAlgorithmId, IHashToScalarCapability,
    MAX_SCALAR_HASH_PAYLOAD_BYTES, ScalarFieldElementConstructorParamsOverrides,
    ScalarFieldModulusId, ScalarHashConformanceCheck, ScalarHashConformanceDepsOverrides,
    ScalarHashConformanceParamsOverrides, ScalarHashConformancePayloadOverrides,
    ScalarHashConformanceSuccessReturnOverrides, ScalarHashDomainTagConstructorParamsOverrides,
    ScalarHashError, ScalarHashKnownAnswerVectorOverrides, build_hash_frame_to_scalar_params,
    build_hash_frame_to_scalar_payload, build_scalar_field_element,
    build_scalar_hash_conformance_deps, build_scalar_hash_conformance_params,
    build_scalar_hash_conformance_payload, build_scalar_hash_conformance_success_return,
    build_scalar_hash_domain_tag, build_scalar_hash_known_answer_vector,
    run_hash_to_scalar_conformance,
};

/// Covers: CR-08, CR-10, CR-11, BRANCH-HASH-FRAME-SCHEMA-REFUSAL
/// Contract: Keccak256ScalarHasher::hash_frame_to_scalar refuses schema-violating frames across field-count mismatch, lowest-index FieldKindMismatch, lowest-index FieldLengthOutOfBounds, and schema byte-limit overflow, returning Err(ScalarHashError::CanonicalCodec(err)) unchanged.
/// Arrange: built Keccak256ScalarHasher and eight table rows (four schema-refusal cases across Bn254 and Bls12381).
/// Act: invoke hash_frame_to_scalar on each row's built HashFrameToScalarParams and HashFrameToScalarPayload.
/// Assert: every row equals Err(ScalarHashError::CanonicalCodec(expected_codec_err)) and Error::source downcasts to &expected_codec_err.
#[test]
fn keccak256_scalar_hasher_hash_frame_to_scalar_propagates_canonical_codec_schema_refusals() {
    // Arrange
    struct SchemaRefusalCase {
        case_name: &'static str,
        branch_tag: &'static str,
        params: HashFrameToScalarParams,
        schema: FieldFrameSchema,
        frame: FieldFrame,
        expected_codec_err: CanonicalCodecError,
    }
    let hasher = build_keccak256_scalar_hasher(Keccak256ScalarHasherConstructorParamsOverrides);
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
            FieldDescriptor::Uint64,
            FieldDescriptor::Uint32,
        ]),
        max_encoded_bytes: Some(128),
    });
    let kind_frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![
            FieldValue::Bool(true),
            FieldValue::Bool(false),
            FieldValue::Bool(true),
        ]),
    });
    let bounded_bytes =
        FieldDescriptor::Bytes(build_byte_length_bounds(ByteLengthBoundsOverrides {
            min_bytes: Some(2),
            max_bytes: Some(4),
        }));
    let length_schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![bounded_bytes, bounded_bytes]),
        max_encoded_bytes: Some(128),
    });
    let length_frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![
            FieldValue::Bytes(vec![0xAA]),
            FieldValue::Bytes(vec![0xBB]),
        ]),
    });
    let ceiling_schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![FieldDescriptor::Bool, FieldDescriptor::Uint16]),
        max_encoded_bytes: Some(6),
    });
    let ceiling_frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![FieldValue::Bool(true), FieldValue::Uint16(0x1234)]),
    });

    let mut cases = Vec::with_capacity(8);
    for modulus_id in ScalarFieldModulusId::ALL {
        cases.push(SchemaRefusalCase {
            case_name: "field_count_mismatch",
            branch_tag: "BRANCH-HASH-FRAME-SCHEMA-REFUSAL",
            params: build_hash_frame_to_scalar_params(HashFrameToScalarParamsOverrides {
                modulus_id: Some(modulus_id),
                domain_tag: None,
            }),
            schema: count_schema.clone(),
            frame: count_frame.clone(),
            expected_codec_err: CanonicalCodecError::FieldCountMismatch {
                expected_fields: 2,
                actual_fields: 1,
            },
        });
        cases.push(SchemaRefusalCase {
            case_name: "lowest_index_field_kind_mismatch",
            branch_tag: "BRANCH-HASH-FRAME-SCHEMA-REFUSAL",
            params: build_hash_frame_to_scalar_params(HashFrameToScalarParamsOverrides {
                modulus_id: Some(modulus_id),
                domain_tag: None,
            }),
            schema: kind_schema.clone(),
            frame: kind_frame.clone(),
            expected_codec_err: CanonicalCodecError::FieldKindMismatch {
                index: 1,
                expected_kind: FieldKind::Uint64,
                actual_kind: FieldKind::Bool,
            },
        });
        cases.push(SchemaRefusalCase {
            case_name: "lowest_index_field_length_out_of_bounds",
            branch_tag: "BRANCH-HASH-FRAME-SCHEMA-REFUSAL",
            params: build_hash_frame_to_scalar_params(HashFrameToScalarParamsOverrides {
                modulus_id: Some(modulus_id),
                domain_tag: None,
            }),
            schema: length_schema.clone(),
            frame: length_frame.clone(),
            expected_codec_err: CanonicalCodecError::FieldLengthOutOfBounds {
                index: 0,
                min_bytes: 2,
                max_bytes: 4,
                actual_bytes: 1,
            },
        });
        cases.push(SchemaRefusalCase {
            case_name: "schema_encoded_byte_limit_overflow",
            branch_tag: "BRANCH-HASH-FRAME-SCHEMA-REFUSAL",
            params: build_hash_frame_to_scalar_params(HashFrameToScalarParamsOverrides {
                modulus_id: Some(modulus_id),
                domain_tag: None,
            }),
            schema: ceiling_schema.clone(),
            frame: ceiling_frame.clone(),
            expected_codec_err: CanonicalCodecError::EncodedFrameExceedsLimit {
                max_encoded_bytes: 6,
                actual_bytes: 7,
            },
        });
    }

    // Act
    struct EvaluatedSchemaRefusalCase {
        case_name: &'static str,
        branch_tag: &'static str,
        outcome: HashFrameToScalarReturn,
        expected_codec_err: CanonicalCodecError,
    }
    let evaluated: Vec<EvaluatedSchemaRefusalCase> = cases
        .into_iter()
        .map(|case| {
            let payload = build_hash_frame_to_scalar_payload(
                &case.schema,
                &case.frame,
                HashFrameToScalarPayloadOverrides,
            );
            let outcome = hasher.hash_frame_to_scalar(case.params, payload);
            EvaluatedSchemaRefusalCase {
                case_name: case.case_name,
                branch_tag: case.branch_tag,
                outcome,
                expected_codec_err: case.expected_codec_err,
            }
        })
        .collect();

    // Assert
    for row in evaluated {
        let case_name = row.case_name;
        let branch_tag = row.branch_tag;
        let expected_outer = ScalarHashError::CanonicalCodec(row.expected_codec_err.clone());
        assert_eq!(
            row.outcome,
            Err(expected_outer),
            "{case_name} ({branch_tag})"
        );
        let actual_err = row.outcome.expect_err("schema-violating frame returns Err");
        let recovered_source = actual_err
            .source()
            .and_then(|src| src.downcast_ref::<CanonicalCodecError>());
        assert_eq!(
            recovered_source,
            Some(&row.expected_codec_err),
            "{case_name} ({branch_tag})"
        );
    }
} // keccak256_scalar_hasher_hash_frame_to_scalar_propagates_canonical_codec_schema_refusals

/// Covers: CR-08, CR-10, CR-11, E93, BRANCH-HASH-FRAME-EXCEEDS-MAX, BRANCH-HASH-FRAME-SUCCESS
/// Contract: Keccak256ScalarHasher::hash_frame_to_scalar admits structured frames whose serialized inner FieldFrameCodec length equals MAX_SCALAR_HASH_PAYLOAD_BYTES (1_048_576) and refuses 1_048_577-byte serialized inner frames with PayloadBytesExceedMax.
/// Arrange: built Keccak256ScalarHasher, 1-field Bytes schema up to MAX_SCALAR_HASH_PAYLOAD_BYTES with max_encoded_bytes MAX_FIELD_FRAME_BYTES, an exact-ceiling frame (1_048_569 inner bytes + 7-byte header = 1_048_576), and an oversized frame (1_048_570 inner bytes + 7-byte header = 1_048_577) across Bn254 and Bls12381.
/// Act: invoke hash_frame_to_scalar on the exact-ceiling and oversized frames for Bn254 and Bls12381.
/// Assert: exact-ceiling frames return Ok with reduced scalars scoped to each modulus, and oversized frames return Err(ScalarHashError::PayloadBytesExceedMax { max_bytes: 1_048_576, actual_bytes: 1_048_577 }).
#[test]
fn keccak256_scalar_hasher_hash_frame_to_scalar_refuses_inner_frame_exceeding_max_payload_bytes() {
    // Arrange
    let hasher = build_keccak256_scalar_hasher(Keccak256ScalarHasherConstructorParamsOverrides);
    let large_schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![FieldDescriptor::Bytes(build_byte_length_bounds(
            ByteLengthBoundsOverrides {
                min_bytes: Some(0),
                max_bytes: Some(MAX_SCALAR_HASH_PAYLOAD_BYTES),
            },
        ))]),
        max_encoded_bytes: Some(MAX_FIELD_FRAME_BYTES),
    });
    let exact_inner_data_len = MAX_SCALAR_HASH_PAYLOAD_BYTES.saturating_sub(7);
    let oversized_inner_data_len = MAX_SCALAR_HASH_PAYLOAD_BYTES.saturating_sub(6);
    let exact_frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![FieldValue::Bytes(vec![0x4B_u8; exact_inner_data_len])]),
    });
    let oversized_frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![FieldValue::Bytes(vec![
            0x4B_u8;
            oversized_inner_data_len
        ])]),
    });
    let bn254_ok_params = build_hash_frame_to_scalar_params(HashFrameToScalarParamsOverrides {
        modulus_id: Some(ScalarFieldModulusId::Bn254),
        domain_tag: None,
    });
    let bn254_err_params = build_hash_frame_to_scalar_params(HashFrameToScalarParamsOverrides {
        modulus_id: Some(ScalarFieldModulusId::Bn254),
        domain_tag: None,
    });
    let bls_ok_params = build_hash_frame_to_scalar_params(HashFrameToScalarParamsOverrides {
        modulus_id: Some(ScalarFieldModulusId::Bls12381),
        domain_tag: None,
    });
    let bls_err_params = build_hash_frame_to_scalar_params(HashFrameToScalarParamsOverrides {
        modulus_id: Some(ScalarFieldModulusId::Bls12381),
        domain_tag: None,
    });
    let bn254_ok_payload = build_hash_frame_to_scalar_payload(
        &large_schema,
        &exact_frame,
        HashFrameToScalarPayloadOverrides,
    );
    let bn254_err_payload = build_hash_frame_to_scalar_payload(
        &large_schema,
        &oversized_frame,
        HashFrameToScalarPayloadOverrides,
    );
    let bls_ok_payload = build_hash_frame_to_scalar_payload(
        &large_schema,
        &exact_frame,
        HashFrameToScalarPayloadOverrides,
    );
    let bls_err_payload = build_hash_frame_to_scalar_payload(
        &large_schema,
        &oversized_frame,
        HashFrameToScalarPayloadOverrides,
    );
    let expected_err = ScalarHashError::PayloadBytesExceedMax {
        max_bytes: 1_048_576,
        actual_bytes: 1_048_577,
    };

    // Act
    let bn254_admitted = hasher.hash_frame_to_scalar(bn254_ok_params, bn254_ok_payload);
    let bn254_refused = hasher.hash_frame_to_scalar(bn254_err_params, bn254_err_payload);
    let bls_admitted = hasher.hash_frame_to_scalar(bls_ok_params, bls_ok_payload);
    let bls_refused = hasher.hash_frame_to_scalar(bls_err_params, bls_err_payload);

    // Assert
    let bn254_ok = bn254_admitted.expect("1_048_576-byte serialized inner frame succeeds on Bn254");
    assert_eq!(bn254_ok.scalar.modulus_id(), ScalarFieldModulusId::Bn254);
    assert!(*bn254_ok.scalar.as_be_bytes() < ScalarFieldModulusId::Bn254.modulus_be_bytes());
    assert_eq!(bn254_refused, Err(expected_err.clone()));
    let bls_ok = bls_admitted.expect("1_048_576-byte serialized inner frame succeeds on Bls12381");
    assert_eq!(bls_ok.scalar.modulus_id(), ScalarFieldModulusId::Bls12381);
    assert!(*bls_ok.scalar.as_be_bytes() < ScalarFieldModulusId::Bls12381.modulus_be_bytes());
    assert_eq!(bls_refused, Err(expected_err));
} // keccak256_scalar_hasher_hash_frame_to_scalar_refuses_inner_frame_exceeding_max_payload_bytes

/// Covers: CR-08, CR-10, CR-11, E93, BRANCH-HASHER-NEW, BRANCH-ALGORITHM-ID, BRANCH-HASH-BYTES-EXCEED-MAX, BRANCH-HASH-BYTES-SUCCESS, BRANCH-HASH-FRAME-SCHEMA-REFUSAL, BRANCH-HASH-FRAME-EXCEEDS-MAX, BRANCH-HASH-FRAME-SUCCESS
/// Contract: Keccak256ScalarHasher satisfies all ten ScalarHashConformanceCheck::ALL contract checks under run_hash_to_scalar_conformance across persisted regressions, boundary fixtures, modulus sensitivity sweeps, refusal checks, seeded proptest samples, and eight frozen Keccak-256 known-answer vectors.
/// Arrange: built Keccak256ScalarHasher wrapped in ScalarHashConformanceDeps, ScalarHashConformanceParams expecting HashToScalarAlgorithmId::Keccak256, and ScalarHashConformancePayload carrying eight frozen Bn254 and Bls12381 ScalarHashKnownAnswerVector entries.
/// Act: invoke run_hash_to_scalar_conformance(&deps, params, payload).
/// Assert: ScalarHashConformanceCheck::ALL has 10 checks and outcome equals Ok(ScalarHashConformanceSuccessReturn { cases_verified: 125 }).
#[test]
fn keccak256_scalar_hasher_passes_full_hash_to_scalar_conformance_suite_with_frozen_kats() {
    // Arrange
    let hasher = build_keccak256_scalar_hasher(Keccak256ScalarHasherConstructorParamsOverrides);
    let deps = build_scalar_hash_conformance_deps(hasher, ScalarHashConformanceDepsOverrides);
    let params = build_scalar_hash_conformance_params(ScalarHashConformanceParamsOverrides {
        expected_algorithm_id: Some(HashToScalarAlgorithmId::Keccak256),
        proptest_cases: None,
        seed: None,
    });
    let ct_v1_tag = build_scalar_hash_domain_tag(ScalarHashDomainTagConstructorParamsOverrides {
        tag: Some(String::from("ct/v1")),
    });
    let known_answer_vectors = vec![
        build_scalar_hash_known_answer_vector(ScalarHashKnownAnswerVectorOverrides {
            modulus_id: Some(ScalarFieldModulusId::Bn254),
            domain_tag: Some(ct_v1_tag.clone()),
            bytes: Some(Vec::new()),
            expected_scalar: Some(build_scalar_field_element(
                ScalarFieldElementConstructorParamsOverrides {
                    modulus_id: Some(ScalarFieldModulusId::Bn254),
                    canonical_be_bytes: Some([
                        0x0B, 0xCE, 0x63, 0x1A, 0x16, 0xD9, 0x39, 0x48, 0xE1, 0xE2, 0x2D, 0x04,
                        0x84, 0xE1, 0x9B, 0xC2, 0xF8, 0x29, 0x1D, 0x44, 0x1F, 0x0B, 0x0C, 0x8B,
                        0xBE, 0xB2, 0xC8, 0x3D, 0x9C, 0x1D, 0xF1, 0xEB,
                    ]),
                },
            )),
        }),
        build_scalar_hash_known_answer_vector(ScalarHashKnownAnswerVectorOverrides {
            modulus_id: Some(ScalarFieldModulusId::Bls12381),
            domain_tag: Some(ct_v1_tag.clone()),
            bytes: Some(Vec::new()),
            expected_scalar: Some(build_scalar_field_element(
                ScalarFieldElementConstructorParamsOverrides {
                    modulus_id: Some(ScalarFieldModulusId::Bls12381),
                    canonical_be_bytes: Some([
                        0x3C, 0x32, 0xB1, 0x8C, 0xF8, 0x0A, 0xD9, 0x72, 0x9A, 0x32, 0x72, 0xBB,
                        0x06, 0x62, 0xF4, 0x20, 0x20, 0x5D, 0x05, 0x8C, 0x98, 0xC4, 0x7D, 0x1D,
                        0x02, 0x94, 0xBD, 0xD1, 0x8C, 0x1D, 0xF1, 0xEC,
                    ]),
                },
            )),
        }),
        build_scalar_hash_known_answer_vector(ScalarHashKnownAnswerVectorOverrides {
            modulus_id: Some(ScalarFieldModulusId::Bn254),
            domain_tag: Some(ct_v1_tag.clone()),
            bytes: Some(vec![0xAA, 0xBB]),
            expected_scalar: Some(build_scalar_field_element(
                ScalarFieldElementConstructorParamsOverrides {
                    modulus_id: Some(ScalarFieldModulusId::Bn254),
                    canonical_be_bytes: Some([
                        0x19, 0xB8, 0x7B, 0x79, 0xFE, 0xD8, 0xCE, 0x01, 0x1B, 0xA1, 0x97, 0xB2,
                        0xAE, 0x2F, 0x32, 0xC1, 0xE1, 0x1A, 0xF2, 0x3C, 0x17, 0xB1, 0xC0, 0x40,
                        0x9E, 0x2F, 0xCF, 0x5A, 0x72, 0x4E, 0xB5, 0xCA,
                    ]),
                },
            )),
        }),
        build_scalar_hash_known_answer_vector(ScalarHashKnownAnswerVectorOverrides {
            modulus_id: Some(ScalarFieldModulusId::Bls12381),
            domain_tag: Some(ct_v1_tag.clone()),
            bytes: Some(vec![0xAA, 0xBB]),
            expected_scalar: Some(build_scalar_field_element(
                ScalarFieldElementConstructorParamsOverrides {
                    modulus_id: Some(ScalarFieldModulusId::Bls12381),
                    canonical_be_bytes: Some([
                        0x4A, 0x1C, 0xC9, 0xEC, 0xE0, 0x0A, 0x6E, 0x2A, 0xD3, 0xF1, 0xDD, 0x69,
                        0x2F, 0xB0, 0x8B, 0x1F, 0x09, 0x4E, 0xDA, 0x84, 0x91, 0x6B, 0x30, 0xD1,
                        0xE2, 0x11, 0xC4, 0xEE, 0x62, 0x4E, 0xB5, 0xCB,
                    ]),
                },
            )),
        }),
        build_scalar_hash_known_answer_vector(ScalarHashKnownAnswerVectorOverrides {
            modulus_id: Some(ScalarFieldModulusId::Bn254),
            domain_tag: Some(ct_v1_tag.clone()),
            bytes: Some(vec![0x02]),
            expected_scalar: Some(build_scalar_field_element(
                ScalarFieldElementConstructorParamsOverrides {
                    modulus_id: Some(ScalarFieldModulusId::Bn254),
                    canonical_be_bytes: Some([
                        0x06, 0x4C, 0x42, 0x12, 0x2D, 0xA9, 0xC3, 0x8D, 0x2D, 0x18, 0xBF, 0xFA,
                        0x7D, 0xA7, 0x76, 0x9F, 0x48, 0xC3, 0xFE, 0xD7, 0x41, 0x84, 0x91, 0xF1,
                        0x8B, 0x61, 0xA5, 0x1A, 0x45, 0x46, 0x8F, 0x1D,
                    ]),
                },
            )),
        }),
        build_scalar_hash_known_answer_vector(ScalarHashKnownAnswerVectorOverrides {
            modulus_id: Some(ScalarFieldModulusId::Bls12381),
            domain_tag: Some(ct_v1_tag.clone()),
            bytes: Some(vec![0x02]),
            expected_scalar: Some(build_scalar_field_element(
                ScalarFieldElementConstructorParamsOverrides {
                    modulus_id: Some(ScalarFieldModulusId::Bls12381),
                    canonical_be_bytes: Some([
                        0x06, 0x4C, 0x42, 0x12, 0x2D, 0xA9, 0xC3, 0x8D, 0x2D, 0x18, 0xBF, 0xFA,
                        0x7D, 0xA7, 0x76, 0x9F, 0x48, 0xC3, 0xFE, 0xD7, 0x41, 0x84, 0x91, 0xF1,
                        0x8B, 0x61, 0xA5, 0x1A, 0x45, 0x46, 0x8F, 0x1D,
                    ]),
                },
            )),
        }),
        build_scalar_hash_known_answer_vector(ScalarHashKnownAnswerVectorOverrides {
            modulus_id: Some(ScalarFieldModulusId::Bn254),
            domain_tag: Some(ct_v1_tag.clone()),
            bytes: Some(vec![0x67]),
            expected_scalar: Some(build_scalar_field_element(
                ScalarFieldElementConstructorParamsOverrides {
                    modulus_id: Some(ScalarFieldModulusId::Bn254),
                    canonical_be_bytes: Some([
                        0x0D, 0x0B, 0x9F, 0x81, 0xD8, 0x72, 0x9A, 0xE6, 0xE2, 0x68, 0x5C, 0x3D,
                        0xC7, 0x7C, 0xAE, 0xBE, 0x14, 0x79, 0xE8, 0x2C, 0x4B, 0xC6, 0xC6, 0x77,
                        0x09, 0x8A, 0x57, 0xC2, 0x68, 0x7F, 0x01, 0x2B,
                    ]),
                },
            )),
        }),
        build_scalar_hash_known_answer_vector(ScalarHashKnownAnswerVectorOverrides {
            modulus_id: Some(ScalarFieldModulusId::Bls12381),
            domain_tag: Some(ct_v1_tag),
            bytes: Some(vec![0x67]),
            expected_scalar: Some(build_scalar_field_element(
                ScalarFieldElementConstructorParamsOverrides {
                    modulus_id: Some(ScalarFieldModulusId::Bls12381),
                    canonical_be_bytes: Some([
                        0x17, 0x25, 0xD9, 0x19, 0xEB, 0x2F, 0xC1, 0x27, 0x15, 0x86, 0x08, 0xBE,
                        0x3B, 0xBF, 0xB8, 0x85, 0x36, 0x02, 0x29, 0x90, 0xAC, 0x69, 0x41, 0x4F,
                        0x5C, 0xF4, 0x23, 0xA8, 0x18, 0x7F, 0x01, 0x2E,
                    ]),
                },
            )),
        }),
    ];
    let payload = build_scalar_hash_conformance_payload(ScalarHashConformancePayloadOverrides {
        schemas: None,
        regression_cases: None,
        known_answer_vectors: Some(known_answer_vectors),
    });
    let expected_return =
        build_scalar_hash_conformance_success_return(ScalarHashConformanceSuccessReturnOverrides {
            cases_verified: Some(125),
        });

    // Act
    let outcome = run_hash_to_scalar_conformance(&deps, params, payload);

    // Assert
    assert_eq!(ScalarHashConformanceCheck::ALL.len(), 10);
    assert_eq!(outcome, Ok(expected_return));
} // keccak256_scalar_hasher_passes_full_hash_to_scalar_conformance_suite_with_frozen_kats
