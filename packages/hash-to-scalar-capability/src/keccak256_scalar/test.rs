//! Unit tests for `Keccak256ScalarHasher` covering `CR-08`, `CR-10`, `CR-11`, `E93`, constructor and
//! `algorithm_id` surface, frozen `Keccak-256` vs `FIPS 202` `SHA3-256` known-answer vectors, and raw payload
//! ceiling boundaries.

use canonical_codec::field_frame::{
    FieldDescriptor, FieldFrameConstructorParamsOverrides,
    FieldFrameSchemaConstructorParamsOverrides, FieldValue, build_field_frame,
    build_field_frame_schema,
};

use super::{
    Keccak256ScalarHasher, Keccak256ScalarHasherConstructorParamsOverrides,
    build_keccak256_scalar_hasher, build_keccak256_scalar_hasher_constructor_params,
};
use crate::scalar_hash_trait::{
    AlgorithmIdParamsOverrides, AlgorithmIdPayloadOverrides, HashBytesToScalarParams,
    HashBytesToScalarParamsOverrides, HashBytesToScalarPayloadOverrides, HashBytesToScalarReturn,
    HashBytesToScalarSuccessReturn, HashBytesToScalarSuccessReturnOverrides,
    HashFrameToScalarParams, HashFrameToScalarParamsOverrides, HashFrameToScalarPayloadOverrides,
    HashFrameToScalarReturn, HashFrameToScalarSuccessReturn,
    HashFrameToScalarSuccessReturnOverrides, HashToScalarAlgorithmId, IHashToScalarCapability,
    MAX_SCALAR_HASH_PAYLOAD_BYTES, SCALAR_FIELD_BYTE_LENGTH,
    ScalarFieldElementConstructorParamsOverrides, ScalarFieldModulusId,
    ScalarHashDomainTagConstructorParamsOverrides, ScalarHashError, build_algorithm_id_params,
    build_algorithm_id_payload, build_hash_bytes_to_scalar_params,
    build_hash_bytes_to_scalar_payload, build_hash_bytes_to_scalar_success_return,
    build_hash_frame_to_scalar_params, build_hash_frame_to_scalar_payload,
    build_hash_frame_to_scalar_success_return, build_scalar_field_element,
    build_scalar_hash_domain_tag,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: CR-08, CR-10, CR-11, E93, BRANCH-HASHER-NEW, BRANCH-ALGORITHM-ID
/// Contract: Keccak256ScalarHasher::new constructs a stateless Send + Sync + 'static capability whose algorithm_id returns HashToScalarAlgorithmId::Keccak256.
/// Arrange: built Keccak256ScalarHasherConstructorParams, built Keccak256ScalarHasher, and built AlgorithmIdParams and AlgorithmIdPayload.
/// Act: construct Keccak256ScalarHasher via Keccak256ScalarHasher::new, copy and clone the instance, format Debug text, and query algorithm_id.
/// Assert: constructed hasher equals built_hasher, copied_hasher, and cloned_hasher; Debug text is non-empty; Send + Sync + 'static holds; and algorithm equals HashToScalarAlgorithmId::Keccak256 with canonical spelling "keccak256_mod_order" and wire code 0x01.
#[test]
fn keccak256_scalar_hasher_new_and_algorithm_id_report_stateless_keccak256_capability() {
    // Arrange
    assert_send_sync_static::<Keccak256ScalarHasher>();
    let constructor_params = build_keccak256_scalar_hasher_constructor_params(
        Keccak256ScalarHasherConstructorParamsOverrides,
    );
    let built_hasher =
        build_keccak256_scalar_hasher(Keccak256ScalarHasherConstructorParamsOverrides);
    let algorithm_params = build_algorithm_id_params(AlgorithmIdParamsOverrides);
    let algorithm_payload = build_algorithm_id_payload(AlgorithmIdPayloadOverrides);

    // Act
    let hasher = Keccak256ScalarHasher::new(constructor_params);
    let copied_hasher = hasher;
    let cloned_hasher = Clone::clone(&hasher);
    let debug_text = format!("{hasher:?}");
    let algorithm = hasher.algorithm_id(algorithm_params, algorithm_payload);

    // Assert
    assert_eq!(hasher, built_hasher);
    assert_eq!(hasher, copied_hasher);
    assert_eq!(hasher, cloned_hasher);
    assert!(!debug_text.is_empty());
    assert_eq!(algorithm, HashToScalarAlgorithmId::Keccak256);
    assert_eq!(algorithm.name(), "keccak256_mod_order");
    assert_eq!(algorithm.wire_code(), 0x01_u8);
} // keccak256_scalar_hasher_new_and_algorithm_id_report_stateless_keccak256_capability

/// Covers: CR-08, CR-10, CR-11, E93, BRANCH-HASH-BYTES-SUCCESS
/// Contract: Keccak256ScalarHasher::hash_bytes_to_scalar frames bounded raw bytes under mode 0x00, hashes with Keccak-256 (0x01 padding), reduces in constant time modulo params.modulus_id across [0, 2^256), and diverges from FIPS 202 SHA3-256.
/// Arrange: built Keccak256ScalarHasher and eight table rows over domain tag "ct/v1" across Bn254 and Bls12381 covering empty raw bytes, non-empty [0xAA, 0xBB], sub-modulus [0x02], and multi-multiple 0xFF01... digest [0x67] (q = 5 on Bn254, q = 2 on Bls12381), paired with frozen SHA3-256 reduced counterfactuals.
/// Act: invoke hash_bytes_to_scalar on each row's built HashBytesToScalarParams and HashBytesToScalarPayload.
/// Assert: every row equals Ok(expected_return) with exact independent frozen reduced bytes, scalar.modulus_id() matches row modulus, *scalar.as_be_bytes() lies strictly below modulus_be_bytes(), and every SHA3-256 counterfactual differs from the Keccak-256 scalar bytes.
#[test]
fn keccak256_scalar_hasher_hash_bytes_to_scalar_matches_frozen_vectors_and_diverges_from_sha3_256()
{
    // Arrange
    struct RawVectorCase<'a> {
        case_name: &'static str,
        branch_tag: &'static str,
        modulus_id: ScalarFieldModulusId,
        params: HashBytesToScalarParams,
        raw_bytes: &'a [u8],
        expected_return: HashBytesToScalarSuccessReturn,
        sha3_256_reduced_be: Option<[u8; SCALAR_FIELD_BYTE_LENGTH]>,
    }
    let hasher = build_keccak256_scalar_hasher(Keccak256ScalarHasherConstructorParamsOverrides);
    let ct_v1_tag = build_scalar_hash_domain_tag(ScalarHashDomainTagConstructorParamsOverrides {
        tag: Some(String::from("ct/v1")),
    });
    let cases = [
        RawVectorCase {
            case_name: "empty_raw_bn254_q1_reduced",
            branch_tag: "BRANCH-HASH-BYTES-SUCCESS",
            modulus_id: ScalarFieldModulusId::Bn254,
            params: build_hash_bytes_to_scalar_params(HashBytesToScalarParamsOverrides {
                modulus_id: Some(ScalarFieldModulusId::Bn254),
                domain_tag: Some(ct_v1_tag.clone()),
            }),
            raw_bytes: &[],
            expected_return: build_hash_bytes_to_scalar_success_return(
                HashBytesToScalarSuccessReturnOverrides {
                    scalar: Some(build_scalar_field_element(
                        ScalarFieldElementConstructorParamsOverrides {
                            modulus_id: Some(ScalarFieldModulusId::Bn254),
                            canonical_be_bytes: Some([
                                0x0B, 0xCE, 0x63, 0x1A, 0x16, 0xD9, 0x39, 0x48, 0xE1, 0xE2, 0x2D,
                                0x04, 0x84, 0xE1, 0x9B, 0xC2, 0xF8, 0x29, 0x1D, 0x44, 0x1F, 0x0B,
                                0x0C, 0x8B, 0xBE, 0xB2, 0xC8, 0x3D, 0x9C, 0x1D, 0xF1, 0xEB,
                            ]),
                        },
                    )),
                },
            ),
            sha3_256_reduced_be: Some([
                0x16, 0x34, 0xEA, 0x05, 0x3F, 0x00, 0xEA, 0x78, 0x8C, 0xFF, 0xAD, 0x01, 0x39, 0xBD,
                0x0C, 0x4D, 0x13, 0xD4, 0x40, 0x5C, 0x1C, 0x87, 0x75, 0x92, 0x65, 0x94, 0x3E, 0xCC,
                0x2E, 0xA6, 0x4C, 0x44,
            ]),
        },
        RawVectorCase {
            case_name: "empty_raw_bls12_381_q0",
            branch_tag: "BRANCH-HASH-BYTES-SUCCESS",
            modulus_id: ScalarFieldModulusId::Bls12381,
            params: build_hash_bytes_to_scalar_params(HashBytesToScalarParamsOverrides {
                modulus_id: Some(ScalarFieldModulusId::Bls12381),
                domain_tag: Some(ct_v1_tag.clone()),
            }),
            raw_bytes: &[],
            expected_return: build_hash_bytes_to_scalar_success_return(
                HashBytesToScalarSuccessReturnOverrides {
                    scalar: Some(build_scalar_field_element(
                        ScalarFieldElementConstructorParamsOverrides {
                            modulus_id: Some(ScalarFieldModulusId::Bls12381),
                            canonical_be_bytes: Some([
                                0x3C, 0x32, 0xB1, 0x8C, 0xF8, 0x0A, 0xD9, 0x72, 0x9A, 0x32, 0x72,
                                0xBB, 0x06, 0x62, 0xF4, 0x20, 0x20, 0x5D, 0x05, 0x8C, 0x98, 0xC4,
                                0x7D, 0x1D, 0x02, 0x94, 0xBD, 0xD1, 0x8C, 0x1D, 0xF1, 0xEC,
                            ]),
                        },
                    )),
                },
            ),
            sha3_256_reduced_be: Some([
                0x46, 0x99, 0x38, 0x78, 0x20, 0x32, 0x8A, 0xA2, 0x45, 0x4F, 0xF2, 0xB7, 0xBB, 0x3E,
                0x64, 0xAA, 0x3C, 0x08, 0x28, 0xA4, 0x96, 0x40, 0xE6, 0x23, 0xA9, 0x76, 0x34, 0x60,
                0x1E, 0xA6, 0x4C, 0x45,
            ]),
        },
        RawVectorCase {
            case_name: "nonempty_raw_aabb_bn254_q1_reduced",
            branch_tag: "BRANCH-HASH-BYTES-SUCCESS",
            modulus_id: ScalarFieldModulusId::Bn254,
            params: build_hash_bytes_to_scalar_params(HashBytesToScalarParamsOverrides {
                modulus_id: Some(ScalarFieldModulusId::Bn254),
                domain_tag: Some(ct_v1_tag.clone()),
            }),
            raw_bytes: &[0xAA, 0xBB],
            expected_return: build_hash_bytes_to_scalar_success_return(
                HashBytesToScalarSuccessReturnOverrides {
                    scalar: Some(build_scalar_field_element(
                        ScalarFieldElementConstructorParamsOverrides {
                            modulus_id: Some(ScalarFieldModulusId::Bn254),
                            canonical_be_bytes: Some([
                                0x19, 0xB8, 0x7B, 0x79, 0xFE, 0xD8, 0xCE, 0x01, 0x1B, 0xA1, 0x97,
                                0xB2, 0xAE, 0x2F, 0x32, 0xC1, 0xE1, 0x1A, 0xF2, 0x3C, 0x17, 0xB1,
                                0xC0, 0x40, 0x9E, 0x2F, 0xCF, 0x5A, 0x72, 0x4E, 0xB5, 0xCA,
                            ]),
                        },
                    )),
                },
            ),
            sha3_256_reduced_be: Some([
                0x0B, 0x87, 0x58, 0x2B, 0x47, 0x65, 0xE4, 0xFE, 0xF6, 0xA5, 0x6B, 0x3A, 0x94, 0x91,
                0x10, 0x9F, 0xAF, 0xFB, 0xA4, 0x54, 0x3B, 0x93, 0x1D, 0x00, 0xFB, 0x0E, 0x73, 0x6D,
                0x7D, 0xA3, 0x95, 0x27,
            ]),
        },
        RawVectorCase {
            case_name: "nonempty_raw_aabb_bls12_381_q0",
            branch_tag: "BRANCH-HASH-BYTES-SUCCESS",
            modulus_id: ScalarFieldModulusId::Bls12381,
            params: build_hash_bytes_to_scalar_params(HashBytesToScalarParamsOverrides {
                modulus_id: Some(ScalarFieldModulusId::Bls12381),
                domain_tag: Some(ct_v1_tag.clone()),
            }),
            raw_bytes: &[0xAA, 0xBB],
            expected_return: build_hash_bytes_to_scalar_success_return(
                HashBytesToScalarSuccessReturnOverrides {
                    scalar: Some(build_scalar_field_element(
                        ScalarFieldElementConstructorParamsOverrides {
                            modulus_id: Some(ScalarFieldModulusId::Bls12381),
                            canonical_be_bytes: Some([
                                0x4A, 0x1C, 0xC9, 0xEC, 0xE0, 0x0A, 0x6E, 0x2A, 0xD3, 0xF1, 0xDD,
                                0x69, 0x2F, 0xB0, 0x8B, 0x1F, 0x09, 0x4E, 0xDA, 0x84, 0x91, 0x6B,
                                0x30, 0xD1, 0xE2, 0x11, 0xC4, 0xEE, 0x62, 0x4E, 0xB5, 0xCB,
                            ]),
                        },
                    )),
                },
            ),
            sha3_256_reduced_be: Some([
                0x28, 0xC6, 0x9C, 0x30, 0xC1, 0x5D, 0x48, 0x33, 0xEC, 0x5C, 0x64, 0x56, 0x0F, 0x73,
                0x41, 0xB1, 0xD4, 0xD9, 0xB9, 0x2A, 0xA8, 0xC1, 0x12, 0xB5, 0xC6, 0xB4, 0x54, 0x2A,
                0x4D, 0xA3, 0x95, 0x29,
            ]),
        },
        RawVectorCase {
            case_name: "sub_modulus_raw_02_bn254_q0",
            branch_tag: "BRANCH-HASH-BYTES-SUCCESS",
            modulus_id: ScalarFieldModulusId::Bn254,
            params: build_hash_bytes_to_scalar_params(HashBytesToScalarParamsOverrides {
                modulus_id: Some(ScalarFieldModulusId::Bn254),
                domain_tag: Some(ct_v1_tag.clone()),
            }),
            raw_bytes: &[0x02],
            expected_return: build_hash_bytes_to_scalar_success_return(
                HashBytesToScalarSuccessReturnOverrides {
                    scalar: Some(build_scalar_field_element(
                        ScalarFieldElementConstructorParamsOverrides {
                            modulus_id: Some(ScalarFieldModulusId::Bn254),
                            canonical_be_bytes: Some([
                                0x06, 0x4C, 0x42, 0x12, 0x2D, 0xA9, 0xC3, 0x8D, 0x2D, 0x18, 0xBF,
                                0xFA, 0x7D, 0xA7, 0x76, 0x9F, 0x48, 0xC3, 0xFE, 0xD7, 0x41, 0x84,
                                0x91, 0xF1, 0x8B, 0x61, 0xA5, 0x1A, 0x45, 0x46, 0x8F, 0x1D,
                            ]),
                        },
                    )),
                },
            ),
            sha3_256_reduced_be: None,
        },
        RawVectorCase {
            case_name: "sub_modulus_raw_02_bls12_381_q0",
            branch_tag: "BRANCH-HASH-BYTES-SUCCESS",
            modulus_id: ScalarFieldModulusId::Bls12381,
            params: build_hash_bytes_to_scalar_params(HashBytesToScalarParamsOverrides {
                modulus_id: Some(ScalarFieldModulusId::Bls12381),
                domain_tag: Some(ct_v1_tag.clone()),
            }),
            raw_bytes: &[0x02],
            expected_return: build_hash_bytes_to_scalar_success_return(
                HashBytesToScalarSuccessReturnOverrides {
                    scalar: Some(build_scalar_field_element(
                        ScalarFieldElementConstructorParamsOverrides {
                            modulus_id: Some(ScalarFieldModulusId::Bls12381),
                            canonical_be_bytes: Some([
                                0x06, 0x4C, 0x42, 0x12, 0x2D, 0xA9, 0xC3, 0x8D, 0x2D, 0x18, 0xBF,
                                0xFA, 0x7D, 0xA7, 0x76, 0x9F, 0x48, 0xC3, 0xFE, 0xD7, 0x41, 0x84,
                                0x91, 0xF1, 0x8B, 0x61, 0xA5, 0x1A, 0x45, 0x46, 0x8F, 0x1D,
                            ]),
                        },
                    )),
                },
            ),
            sha3_256_reduced_be: None,
        },
        RawVectorCase {
            case_name: "high_multiple_raw_67_bn254_q5_reduced",
            branch_tag: "BRANCH-HASH-BYTES-SUCCESS",
            modulus_id: ScalarFieldModulusId::Bn254,
            params: build_hash_bytes_to_scalar_params(HashBytesToScalarParamsOverrides {
                modulus_id: Some(ScalarFieldModulusId::Bn254),
                domain_tag: Some(ct_v1_tag.clone()),
            }),
            raw_bytes: &[0x67],
            expected_return: build_hash_bytes_to_scalar_success_return(
                HashBytesToScalarSuccessReturnOverrides {
                    scalar: Some(build_scalar_field_element(
                        ScalarFieldElementConstructorParamsOverrides {
                            modulus_id: Some(ScalarFieldModulusId::Bn254),
                            canonical_be_bytes: Some([
                                0x0D, 0x0B, 0x9F, 0x81, 0xD8, 0x72, 0x9A, 0xE6, 0xE2, 0x68, 0x5C,
                                0x3D, 0xC7, 0x7C, 0xAE, 0xBE, 0x14, 0x79, 0xE8, 0x2C, 0x4B, 0xC6,
                                0xC6, 0x77, 0x09, 0x8A, 0x57, 0xC2, 0x68, 0x7F, 0x01, 0x2B,
                            ]),
                        },
                    )),
                },
            ),
            sha3_256_reduced_be: None,
        },
        RawVectorCase {
            case_name: "high_multiple_raw_67_bls12_381_q2_reduced",
            branch_tag: "BRANCH-HASH-BYTES-SUCCESS",
            modulus_id: ScalarFieldModulusId::Bls12381,
            params: build_hash_bytes_to_scalar_params(HashBytesToScalarParamsOverrides {
                modulus_id: Some(ScalarFieldModulusId::Bls12381),
                domain_tag: Some(ct_v1_tag),
            }),
            raw_bytes: &[0x67],
            expected_return: build_hash_bytes_to_scalar_success_return(
                HashBytesToScalarSuccessReturnOverrides {
                    scalar: Some(build_scalar_field_element(
                        ScalarFieldElementConstructorParamsOverrides {
                            modulus_id: Some(ScalarFieldModulusId::Bls12381),
                            canonical_be_bytes: Some([
                                0x17, 0x25, 0xD9, 0x19, 0xEB, 0x2F, 0xC1, 0x27, 0x15, 0x86, 0x08,
                                0xBE, 0x3B, 0xBF, 0xB8, 0x85, 0x36, 0x02, 0x29, 0x90, 0xAC, 0x69,
                                0x41, 0x4F, 0x5C, 0xF4, 0x23, 0xA8, 0x18, 0x7F, 0x01, 0x2E,
                            ]),
                        },
                    )),
                },
            ),
            sha3_256_reduced_be: None,
        },
    ];

    // Act
    struct EvaluatedRawCase {
        case_name: &'static str,
        branch_tag: &'static str,
        modulus_id: ScalarFieldModulusId,
        outcome: HashBytesToScalarReturn,
        expected_return: HashBytesToScalarSuccessReturn,
        sha3_256_reduced_be: Option<[u8; SCALAR_FIELD_BYTE_LENGTH]>,
    }
    let evaluated: Vec<EvaluatedRawCase> = cases
        .into_iter()
        .map(|case| {
            let payload = build_hash_bytes_to_scalar_payload(
                case.raw_bytes,
                HashBytesToScalarPayloadOverrides,
            );
            let outcome = hasher.hash_bytes_to_scalar(case.params, payload);
            EvaluatedRawCase {
                case_name: case.case_name,
                branch_tag: case.branch_tag,
                modulus_id: case.modulus_id,
                outcome,
                expected_return: case.expected_return,
                sha3_256_reduced_be: case.sha3_256_reduced_be,
            }
        })
        .collect();

    // Assert
    for row in evaluated {
        let case_name = row.case_name;
        let branch_tag = row.branch_tag;
        assert_eq!(
            row.outcome,
            Ok(row.expected_return),
            "{case_name} ({branch_tag})"
        );
        let ok = row.outcome.expect("admitted raw vector case returns Ok");
        assert_eq!(
            ok.scalar.modulus_id(),
            row.modulus_id,
            "{case_name} ({branch_tag})"
        );
        assert!(
            *ok.scalar.as_be_bytes() < row.modulus_id.modulus_be_bytes(),
            "{case_name} ({branch_tag})"
        );
        if let Some(sha3_bytes) = row.sha3_256_reduced_be {
            assert_ne!(
                ok.scalar.as_be_bytes(),
                &sha3_bytes,
                "{case_name} ({branch_tag})"
            );
        }
    }
} // keccak256_scalar_hasher_hash_bytes_to_scalar_matches_frozen_vectors_and_diverges_from_sha3_256

/// Covers: CR-08, CR-10, CR-11, E93, BRANCH-HASH-BYTES-EXCEED-MAX, BRANCH-HASH-BYTES-SUCCESS
/// Contract: Keccak256ScalarHasher::hash_bytes_to_scalar admits raw payloads up to MAX_SCALAR_HASH_PAYLOAD_BYTES (1_048_576) and refuses 1_048_577-byte payloads with PayloadBytesExceedMax.
/// Arrange: built Keccak256ScalarHasher, exact-ceiling 1_048_576-byte buffer, oversized 1_048_577-byte buffer, and built HashBytesToScalarParams across Bn254 and Bls12381.
/// Act: invoke hash_bytes_to_scalar on the exact-ceiling and oversized payloads for both moduli.
/// Assert: exact-ceiling calls return Ok with reduced scalars scoped to each modulus, and oversized calls return Err(ScalarHashError::PayloadBytesExceedMax { max_bytes: 1_048_576, actual_bytes: 1_048_577 }).
#[test]
fn keccak256_scalar_hasher_hash_bytes_to_scalar_refuses_oversized_payload_above_max() {
    // Arrange
    let hasher = build_keccak256_scalar_hasher(Keccak256ScalarHasherConstructorParamsOverrides);
    let exact_max_bytes = vec![0x3A_u8; MAX_SCALAR_HASH_PAYLOAD_BYTES];
    let oversized_len = MAX_SCALAR_HASH_PAYLOAD_BYTES.saturating_add(1);
    let oversized_bytes = vec![0x3A_u8; oversized_len];
    let bn254_ok_params = build_hash_bytes_to_scalar_params(HashBytesToScalarParamsOverrides {
        modulus_id: Some(ScalarFieldModulusId::Bn254),
        domain_tag: None,
    });
    let bn254_err_params = build_hash_bytes_to_scalar_params(HashBytesToScalarParamsOverrides {
        modulus_id: Some(ScalarFieldModulusId::Bn254),
        domain_tag: None,
    });
    let bls_ok_params = build_hash_bytes_to_scalar_params(HashBytesToScalarParamsOverrides {
        modulus_id: Some(ScalarFieldModulusId::Bls12381),
        domain_tag: None,
    });
    let bls_err_params = build_hash_bytes_to_scalar_params(HashBytesToScalarParamsOverrides {
        modulus_id: Some(ScalarFieldModulusId::Bls12381),
        domain_tag: None,
    });
    let bn254_ok_payload =
        build_hash_bytes_to_scalar_payload(&exact_max_bytes, HashBytesToScalarPayloadOverrides);
    let bn254_err_payload =
        build_hash_bytes_to_scalar_payload(&oversized_bytes, HashBytesToScalarPayloadOverrides);
    let bls_ok_payload =
        build_hash_bytes_to_scalar_payload(&exact_max_bytes, HashBytesToScalarPayloadOverrides);
    let bls_err_payload =
        build_hash_bytes_to_scalar_payload(&oversized_bytes, HashBytesToScalarPayloadOverrides);
    let expected_err = ScalarHashError::PayloadBytesExceedMax {
        max_bytes: 1_048_576,
        actual_bytes: 1_048_577,
    };

    // Act
    let bn254_admitted = hasher.hash_bytes_to_scalar(bn254_ok_params, bn254_ok_payload);
    let bn254_refused = hasher.hash_bytes_to_scalar(bn254_err_params, bn254_err_payload);
    let bls_admitted = hasher.hash_bytes_to_scalar(bls_ok_params, bls_ok_payload);
    let bls_refused = hasher.hash_bytes_to_scalar(bls_err_params, bls_err_payload);

    // Assert
    let bn254_ok = bn254_admitted.expect("1_048_576-byte raw payload succeeds on Bn254");
    assert_eq!(bn254_ok.scalar.modulus_id(), ScalarFieldModulusId::Bn254);
    assert!(*bn254_ok.scalar.as_be_bytes() < ScalarFieldModulusId::Bn254.modulus_be_bytes());
    assert_eq!(bn254_refused, Err(expected_err.clone()));
    let bls_ok = bls_admitted.expect("1_048_576-byte raw payload succeeds on Bls12381");
    assert_eq!(bls_ok.scalar.modulus_id(), ScalarFieldModulusId::Bls12381);
    assert!(*bls_ok.scalar.as_be_bytes() < ScalarFieldModulusId::Bls12381.modulus_be_bytes());
    assert_eq!(bls_refused, Err(expected_err));
} // keccak256_scalar_hasher_hash_bytes_to_scalar_refuses_oversized_payload_above_max

/// Covers: CR-08, CR-10, CR-11, E93, BRANCH-HASH-FRAME-SUCCESS
/// Contract: Keccak256ScalarHasher::hash_frame_to_scalar frames schema-conforming structured FieldFrames under mode 0x01, reduces their 256-bit Keccak-256 digests modulo params.modulus_id, diverges from FIPS 202 SHA3-256, and never collides with raw bytes equal to the serialized inner frame.
/// Arrange: built Keccak256ScalarHasher, domain tag "ct/v1", 2-field schema [Bool, Uint16], frame [Bool(true), Uint16(0x1234)], serialized inner raw bytes [0x00, 0x02, 0x01, 0x01, 0x03, 0x12, 0x34], and frozen reduced Keccak-256 and SHA3-256 expectations across Bn254 and Bls12381.
/// Act: invoke hash_frame_to_scalar on the structured frame and hash_bytes_to_scalar on the raw inner bytes for Bn254 and Bls12381.
/// Assert: each structured-frame outcome equals Ok(expected_frame_return), binds modulus_id(), lies strictly below modulus_be_bytes(), differs from the SHA3-256 reduced counterfactual, and differs from the raw-bytes scalar over the identical serialized inner bytes.
#[test]
fn keccak256_scalar_hasher_hash_frame_to_scalar_matches_frozen_vectors_and_separates_raw_bytes() {
    // Arrange
    struct FrameVectorCase {
        case_name: &'static str,
        branch_tag: &'static str,
        modulus_id: ScalarFieldModulusId,
        frame_params: HashFrameToScalarParams,
        raw_params: HashBytesToScalarParams,
        expected_frame_return: HashFrameToScalarSuccessReturn,
        sha3_256_reduced_be: [u8; SCALAR_FIELD_BYTE_LENGTH],
    }
    let hasher = build_keccak256_scalar_hasher(Keccak256ScalarHasherConstructorParamsOverrides);
    let ct_v1_tag = build_scalar_hash_domain_tag(ScalarHashDomainTagConstructorParamsOverrides {
        tag: Some(String::from("ct/v1")),
    });
    let schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![FieldDescriptor::Bool, FieldDescriptor::Uint16]),
        max_encoded_bytes: Some(64),
    });
    let frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![FieldValue::Bool(true), FieldValue::Uint16(0x1234)]),
    });
    let raw_inner_bytes: [u8; 7] = [0x00, 0x02, 0x01, 0x01, 0x03, 0x12, 0x34];
    let cases = [
        FrameVectorCase {
            case_name: "structured_frame_1234_bn254_q2_reduced",
            branch_tag: "BRANCH-HASH-FRAME-SUCCESS",
            modulus_id: ScalarFieldModulusId::Bn254,
            frame_params: build_hash_frame_to_scalar_params(HashFrameToScalarParamsOverrides {
                modulus_id: Some(ScalarFieldModulusId::Bn254),
                domain_tag: Some(ct_v1_tag.clone()),
            }),
            raw_params: build_hash_bytes_to_scalar_params(HashBytesToScalarParamsOverrides {
                modulus_id: Some(ScalarFieldModulusId::Bn254),
                domain_tag: Some(ct_v1_tag.clone()),
            }),
            expected_frame_return: build_hash_frame_to_scalar_success_return(
                HashFrameToScalarSuccessReturnOverrides {
                    scalar: Some(build_scalar_field_element(
                        ScalarFieldElementConstructorParamsOverrides {
                            modulus_id: Some(ScalarFieldModulusId::Bn254),
                            canonical_be_bytes: Some([
                                0x2B, 0xDF, 0x4B, 0x8F, 0x4B, 0xE0, 0x31, 0xC5, 0x9E, 0x5B, 0xB9,
                                0x47, 0xDC, 0x1D, 0x0C, 0x7C, 0x1B, 0x80, 0x8F, 0xB1, 0xF9, 0xA0,
                                0x2A, 0xA8, 0x01, 0xA7, 0x16, 0x67, 0x02, 0xA9, 0xF2, 0xDB,
                            ]),
                        },
                    )),
                },
            ),
            sha3_256_reduced_be: [
                0x0F, 0x31, 0x24, 0xE8, 0x56, 0xB3, 0xF5, 0x1C, 0x0C, 0x15, 0xD0, 0xD9, 0x4E, 0x4F,
                0x16, 0x9A, 0x0A, 0x8E, 0x1A, 0x3C, 0x9F, 0x24, 0x18, 0x0C, 0x45, 0x2E, 0x72, 0x64,
                0xDF, 0xB6, 0xCB, 0x0E,
            ],
        },
        FrameVectorCase {
            case_name: "structured_frame_1234_bls12_381_q1_reduced",
            branch_tag: "BRANCH-HASH-FRAME-SUCCESS",
            modulus_id: ScalarFieldModulusId::Bls12381,
            frame_params: build_hash_frame_to_scalar_params(HashFrameToScalarParamsOverrides {
                modulus_id: Some(ScalarFieldModulusId::Bls12381),
                domain_tag: Some(ct_v1_tag.clone()),
            }),
            raw_params: build_hash_bytes_to_scalar_params(HashBytesToScalarParamsOverrides {
                modulus_id: Some(ScalarFieldModulusId::Bls12381),
                domain_tag: Some(ct_v1_tag),
            }),
            expected_frame_return: build_hash_frame_to_scalar_success_return(
                HashFrameToScalarSuccessReturnOverrides {
                    scalar: Some(build_scalar_field_element(
                        ScalarFieldElementConstructorParamsOverrides {
                            modulus_id: Some(ScalarFieldModulusId::Bls12381),
                            canonical_be_bytes: Some([
                                0x18, 0xBA, 0x41, 0x21, 0xE4, 0xA5, 0xF4, 0xD0, 0xDB, 0xC2, 0x6C,
                                0xAC, 0xD5, 0x7D, 0xE5, 0x31, 0x18, 0x2A, 0xBC, 0x3F, 0xED, 0x14,
                                0xAF, 0xCB, 0x89, 0x6B, 0x01, 0x8F, 0xE2, 0xA9, 0xF2, 0xDC,
                            ]),
                        },
                    )),
                },
            ),
            sha3_256_reduced_be: [
                0x5C, 0xD4, 0xB7, 0x60, 0xB1, 0xDC, 0xF8, 0x7A, 0xBA, 0x1D, 0x0F, 0xAB, 0x4A, 0xB2,
                0xA0, 0x09, 0x57, 0xA0, 0x17, 0x5B, 0x86, 0x0B, 0x7E, 0x52, 0x54, 0xB6, 0x48, 0xB5,
                0x9F, 0xB6, 0xCB, 0x11,
            ],
        },
    ];

    // Act
    struct EvaluatedFrameCase {
        case_name: &'static str,
        branch_tag: &'static str,
        modulus_id: ScalarFieldModulusId,
        frame_outcome: HashFrameToScalarReturn,
        raw_outcome: HashBytesToScalarReturn,
        expected_frame_return: HashFrameToScalarSuccessReturn,
        sha3_256_reduced_be: [u8; SCALAR_FIELD_BYTE_LENGTH],
    }
    let evaluated: Vec<EvaluatedFrameCase> = cases
        .into_iter()
        .map(|case| {
            let frame_payload = build_hash_frame_to_scalar_payload(
                &schema,
                &frame,
                HashFrameToScalarPayloadOverrides,
            );
            let raw_payload = build_hash_bytes_to_scalar_payload(
                &raw_inner_bytes,
                HashBytesToScalarPayloadOverrides,
            );
            let frame_outcome = hasher.hash_frame_to_scalar(case.frame_params, frame_payload);
            let raw_outcome = hasher.hash_bytes_to_scalar(case.raw_params, raw_payload);
            EvaluatedFrameCase {
                case_name: case.case_name,
                branch_tag: case.branch_tag,
                modulus_id: case.modulus_id,
                frame_outcome,
                raw_outcome,
                expected_frame_return: case.expected_frame_return,
                sha3_256_reduced_be: case.sha3_256_reduced_be,
            }
        })
        .collect();

    // Assert
    for row in evaluated {
        let case_name = row.case_name;
        let branch_tag = row.branch_tag;
        assert_eq!(
            row.frame_outcome,
            Ok(row.expected_frame_return),
            "{case_name} ({branch_tag})"
        );
        let frame_ok = row.frame_outcome.expect("structured frame case returns Ok");
        let raw_ok = row
            .raw_outcome
            .expect("raw inner byte slice case returns Ok");
        assert_eq!(
            frame_ok.scalar.modulus_id(),
            row.modulus_id,
            "{case_name} ({branch_tag})"
        );
        assert!(
            *frame_ok.scalar.as_be_bytes() < row.modulus_id.modulus_be_bytes(),
            "{case_name} ({branch_tag})"
        );
        assert_ne!(
            frame_ok.scalar.as_be_bytes(),
            &row.sha3_256_reduced_be,
            "{case_name} ({branch_tag})"
        );
        assert_ne!(frame_ok.scalar, raw_ok.scalar, "{case_name} ({branch_tag})");
    }
} // keccak256_scalar_hasher_hash_frame_to_scalar_matches_frozen_vectors_and_separates_raw_bytes
