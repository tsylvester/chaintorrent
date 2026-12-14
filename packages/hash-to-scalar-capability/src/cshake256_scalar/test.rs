//! Unit tests for `CShake256ScalarHasher` construction, sponge-customization constants, `algorithm_id`, and
//! wide `U512` modular-reduction known-answer vectors.

#![allow(clippy::expect_used, clippy::panic)]

use canonical_codec::field_frame::{
    ByteLengthBoundsOverrides, FieldDescriptor, FieldFrameConstructorParamsOverrides,
    FieldFrameSchemaConstructorParamsOverrides, FieldValue, MAX_FIELD_FRAME_BYTES,
    build_byte_length_bounds, build_field_frame, build_field_frame_schema,
};

use crate::scalar_hash_trait::{
    AlgorithmIdParamsOverrides, AlgorithmIdPayloadOverrides, HashBytesToScalarParams,
    HashBytesToScalarParamsOverrides, HashBytesToScalarPayload, HashBytesToScalarPayloadOverrides,
    HashBytesToScalarReturn, HashBytesToScalarSuccessReturn, HashFrameToScalarParams,
    HashFrameToScalarParamsOverrides, HashFrameToScalarPayloadOverrides, HashFrameToScalarReturn,
    HashFrameToScalarSuccessReturn, HashToScalarAlgorithmId, IHashToScalarCapability,
    MAX_SCALAR_HASH_PAYLOAD_BYTES, SCALAR_FIELD_BYTE_LENGTH,
    ScalarFieldElementConstructorParamsOverrides, ScalarFieldModulusId,
    ScalarHashDomainTagConstructorParamsOverrides, build_algorithm_id_params,
    build_algorithm_id_payload, build_hash_bytes_to_scalar_params,
    build_hash_bytes_to_scalar_payload, build_hash_frame_to_scalar_params,
    build_hash_frame_to_scalar_payload, build_scalar_field_element, build_scalar_hash_domain_tag,
};

use super::{
    CSHAKE256_FUNCTION_NAME, CSHAKE256_SCALAR_CUSTOMIZATION, CSHAKE256_WIDE_DIGEST_BYTE_LENGTH,
    CShake256ScalarHasher, CShake256ScalarHasherConstructorParamsOverrides,
    build_cshake256_scalar_hasher, build_cshake256_scalar_hasher_constructor_params,
};

// Frozen independent NIST SP 800-185 cSHAKE256-512 (N = b"", S = b"CT-HASH-TO-SCALAR-V1", 0x04 domain padding)
// 512-bit wide digests reduced modulo BN254_SCALAR_MODULUS_BE and BLS12_381_SCALAR_MODULUS_BE under domain tag "ct/v1".
// Every underlying 64-byte cSHAKE256-512 digest has non-zero leading byte (0x41, 0x72, 0xD7, 0x5F), exceeding 2^504 > 2^256 > r.
pub(super) const KAT_EMPTY_RAW_BN254_BE: [u8; SCALAR_FIELD_BYTE_LENGTH] = [
    0x20, 0x4D, 0x95, 0x5E, 0x1E, 0xAE, 0xC5, 0x71, 0xE8, 0x99, 0xB5, 0x3B, 0x67, 0xFA, 0x43, 0x97,
    0x01, 0xE7, 0x02, 0xCF, 0x8E, 0x49, 0x63, 0x1F, 0xCB, 0x00, 0xA4, 0xE3, 0xE6, 0xD2, 0xE5, 0x91,
];
pub(super) const KAT_EMPTY_RAW_BLS12_381_BE: [u8; SCALAR_FIELD_BYTE_LENGTH] = [
    0x46, 0x30, 0xD4, 0xDC, 0x6B, 0xA2, 0x29, 0x32, 0xAD, 0x51, 0x52, 0xCC, 0x27, 0xBF, 0x8D, 0xE8,
    0x79, 0x64, 0x00, 0x44, 0x46, 0x9F, 0x6A, 0x3A, 0xC7, 0x21, 0x39, 0x02, 0xD9, 0xC7, 0x9D, 0xEB,
];
pub(super) const KAT_AABB_RAW_BN254_BE: [u8; SCALAR_FIELD_BYTE_LENGTH] = [
    0x18, 0x6E, 0x93, 0x75, 0x2C, 0x46, 0x3D, 0x73, 0x10, 0x32, 0x4D, 0x08, 0x9A, 0xCB, 0x14, 0x0A,
    0xF2, 0x0F, 0x5B, 0x4F, 0xA0, 0xF6, 0x79, 0x36, 0xE2, 0x76, 0x02, 0x6E, 0xA8, 0x1D, 0x43, 0xC9,
];
pub(super) const KAT_AABB_RAW_BLS12_381_BE: [u8; SCALAR_FIELD_BYTE_LENGTH] = [
    0x47, 0x6E, 0x53, 0xD4, 0xAE, 0x4B, 0x14, 0x74, 0xBC, 0x4A, 0x5C, 0xDE, 0x12, 0x74, 0x40, 0xA0,
    0xE8, 0x99, 0x95, 0x51, 0x6E, 0x1C, 0x91, 0xB4, 0x75, 0xED, 0x70, 0xDE, 0x31, 0x21, 0x84, 0x30,
];
const KAT_STRUCT_FRAME_BN254_BE: [u8; SCALAR_FIELD_BYTE_LENGTH] = [
    0x0C, 0x70, 0x4D, 0xC0, 0x3A, 0x1E, 0x05, 0xED, 0x2A, 0xAF, 0x56, 0x50, 0xA8, 0x5E, 0x3A, 0x3E,
    0xCE, 0x8D, 0x4E, 0xCF, 0x4B, 0x74, 0xFF, 0x25, 0xD3, 0x13, 0x4A, 0x86, 0x66, 0x55, 0x50, 0xF5,
];
const KAT_STRUCT_FRAME_BLS12_381_BE: [u8; SCALAR_FIELD_BYTE_LENGTH] = [
    0x65, 0x68, 0x6C, 0xCC, 0x67, 0xA3, 0x95, 0xE2, 0x6F, 0xB4, 0x3F, 0x1B, 0x72, 0xA2, 0xA6, 0xE1,
    0x3F, 0xF5, 0x20, 0xAB, 0x60, 0xD4, 0xDA, 0x17, 0xCD, 0x57, 0x94, 0x74, 0x7F, 0xB3, 0x10, 0xF9,
];
pub(super) const KAT_ENCODED_AS_RAW_BN254_BE: [u8; SCALAR_FIELD_BYTE_LENGTH] = [
    0x01, 0xC9, 0x96, 0x0A, 0x82, 0x01, 0x84, 0x72, 0xA2, 0xE9, 0xB4, 0xF1, 0x14, 0x39, 0xB4, 0x45,
    0xFC, 0x6F, 0xFE, 0x22, 0xF9, 0x3D, 0x43, 0x66, 0x55, 0xFB, 0x73, 0x56, 0x96, 0xF7, 0x9B, 0x26,
];
pub(super) const KAT_ENCODED_AS_RAW_BLS12_381_BE: [u8; SCALAR_FIELD_BYTE_LENGTH] = [
    0x2C, 0xB0, 0x58, 0x5D, 0x89, 0x56, 0x85, 0xB2, 0x95, 0xD4, 0xE0, 0x24, 0x6C, 0x02, 0x34, 0x66,
    0xF9, 0x70, 0xB2, 0x8E, 0x4B, 0x0B, 0xF8, 0xCE, 0xE3, 0x1D, 0x26, 0xB5, 0xA8, 0xB2, 0x02, 0x65,
];

// Frozen counterfactual outputs over the identical 21-byte framed "ct/v1" || [0xAA, 0xBB] envelope under
// uncustomized FIPS 202 SHAKE256-512 (0x1F padding, no bytepad block) and Keccak-256 (0x01 padding, 256-bit digest).
const CF_UNCUSTOMIZED_SHAKE256_AABB_BN254_BE: [u8; SCALAR_FIELD_BYTE_LENGTH] = [
    0x1E, 0x71, 0xA2, 0xA9, 0xBA, 0x76, 0x86, 0xEA, 0x67, 0x7E, 0xF9, 0xE9, 0xB2, 0xE3, 0x26, 0x2F,
    0x98, 0x8C, 0xD2, 0xF6, 0xFB, 0x96, 0x7F, 0x88, 0x8F, 0xCA, 0xE9, 0x60, 0xE0, 0xF4, 0xF8, 0x7A,
];
const CF_UNCUSTOMIZED_SHAKE256_AABB_BLS12_381_BE: [u8; SCALAR_FIELD_BYTE_LENGTH] = [
    0x4D, 0x51, 0x59, 0x15, 0x69, 0x7A, 0x9B, 0x00, 0x88, 0x0C, 0xB0, 0xEC, 0xF6, 0xE7, 0xC6, 0xBA,
    0xB1, 0x2C, 0x5F, 0x7B, 0xDF, 0x85, 0xBF, 0x1E, 0xFA, 0x02, 0x2E, 0x60, 0x04, 0xDB, 0x64, 0x70,
];
const CF_KECCAK256_AABB_BN254_BE: [u8; SCALAR_FIELD_BYTE_LENGTH] = [
    0x19, 0xB8, 0x7B, 0x79, 0xFE, 0xD8, 0xCE, 0x01, 0x1B, 0xA1, 0x97, 0xB2, 0xAE, 0x2F, 0x32, 0xC1,
    0xE1, 0x1A, 0xF2, 0x3C, 0x17, 0xB1, 0xC0, 0x40, 0x9E, 0x2F, 0xCF, 0x5A, 0x72, 0x4E, 0xB5, 0xCA,
];
const CF_KECCAK256_AABB_BLS12_381_BE: [u8; SCALAR_FIELD_BYTE_LENGTH] = [
    0x4A, 0x1C, 0xC9, 0xEC, 0xE0, 0x0A, 0x6E, 0x2A, 0xD3, 0xF1, 0xDD, 0x69, 0x2F, 0xB0, 0x8B, 0x1F,
    0x09, 0x4E, 0xDA, 0x84, 0x91, 0x6B, 0x30, 0xD1, 0xE2, 0x11, 0xC4, 0xEE, 0x62, 0x4E, 0xB5, 0xCB,
];

fn assert_send_sync_static<T: Send + Sync + 'static>(value: &T) -> bool {
    std::mem::size_of_val(value) == 0
}

/// Covers: CR-08, CR-10, CR-11, S32, E93, BRANCH-HASHER-NEW, BRANCH-ALGORITHM-ID
/// Contract: CShake256ScalarHasher::new constructs a stateless Send + Sync + 'static capability reporting HashToScalarAlgorithmId::CShake256Wide and owning the declared NIST SP 800-185 cSHAKE256-512 width and customization constants.
/// Arrange: built CShake256ScalarHasherConstructorParams, built CShake256ScalarHasher from build_cshake256_scalar_hasher, and built AlgorithmIdParams and AlgorithmIdPayload.
/// Act: construct CShake256ScalarHasher via CShake256ScalarHasher::new and query IHashToScalarCapability::algorithm_id.
/// Assert: constructed hasher equals the builder instance, satisfies Send + Sync + 'static as a zero-sized stateless value, algorithm_id equals HashToScalarAlgorithmId::CShake256Wide ("cshake256_wide_mod_order", wire tag 0x02), and owned constants equal 64, b"", and b"CT-HASH-TO-SCALAR-V1".
#[test]
fn cshake256_scalar_hasher_new_and_algorithm_id_expose_constants_and_cshake256_wide_id() {
    // Arrange
    let constructor_params = build_cshake256_scalar_hasher_constructor_params(
        CShake256ScalarHasherConstructorParamsOverrides,
    );
    let built_hasher =
        build_cshake256_scalar_hasher(CShake256ScalarHasherConstructorParamsOverrides);
    let alg_params = build_algorithm_id_params(AlgorithmIdParamsOverrides);
    let alg_payload = build_algorithm_id_payload(AlgorithmIdPayloadOverrides);

    // Act
    let hasher = CShake256ScalarHasher::new(constructor_params);
    let algorithm_id = hasher.algorithm_id(alg_params, alg_payload);
    let is_zero_sized_send_sync_static = assert_send_sync_static(&hasher);

    // Assert
    assert_eq!(hasher, built_hasher);
    assert!(is_zero_sized_send_sync_static);
    assert_eq!(algorithm_id, HashToScalarAlgorithmId::CShake256Wide);
    assert_eq!(algorithm_id.name(), "cshake256_wide_mod_order");
    assert_eq!(algorithm_id.wire_code(), 0x02_u8);
    assert_eq!(CSHAKE256_WIDE_DIGEST_BYTE_LENGTH, 64);
    assert_eq!(CSHAKE256_FUNCTION_NAME, b"");
    assert_eq!(CSHAKE256_SCALAR_CUSTOMIZATION, b"CT-HASH-TO-SCALAR-V1");
} // cshake256_scalar_hasher_new_and_algorithm_id_expose_constants_and_cshake256_wide_id

/// Covers: CR-08, CR-10, CR-11, S32, E93, BRANCH-HASH-BYTES-SUCCESS
/// Contract: CShake256ScalarHasher::hash_bytes_to_scalar frames raw byte slices up to MAX_SCALAR_HASH_PAYLOAD_BYTES under DOMAIN_PAYLOAD_MODE_RAW_BYTES, squeezes cSHAKE256-512 with CT-HASH-TO-SCALAR-V1 customization, and reduces the 512-bit digest modulo params.modulus_id.
/// Arrange: built CShake256ScalarHasher, table of frozen NIST SP 800-185 cSHAKE256-512 wide-reduction vectors across Bn254 and Bls12381 for empty raw bytes, [0xAA, 0xBB], and serialized-frame bytes [0x00, 0x02, 0x01, 0x01, 0x03, 0x12, 0x34], plus an exact 1_048_576-byte max-boundary slice across both moduli and frozen uncustomized SHAKE256-512 and Keccak-256 counterfactual scalars.
/// Act: invoke IHashToScalarCapability::hash_bytes_to_scalar on each table row and on the 1_048_576-byte max-boundary slice for Bn254 and Bls12381.
/// Assert: every table row equals its exact frozen Ok(HashBytesToScalarSuccessReturn) literal with canonical bytes strictly below modulus_id.modulus_be_bytes(), [0xAA, 0xBB] outputs diverge from both uncustomized FIPS 202 SHAKE256-512 and Keccak-256 counterfactuals, and exact 1_048_576-byte boundary calls succeed with canonical reduced scalars scoped to Bn254 and Bls12381.
#[test]
fn cshake256_scalar_hasher_hash_bytes_to_scalar_matches_frozen_wide_reduction_kats_and_diverges_from_shake256_and_keccak256()
 {
    // Arrange
    struct KatCase<'a> {
        case_name: &'static str,
        branch_tag: &'static str,
        params: HashBytesToScalarParams,
        payload: HashBytesToScalarPayload<'a>,
        expected: HashBytesToScalarSuccessReturn,
    }
    let hasher = build_cshake256_scalar_hasher(CShake256ScalarHasherConstructorParamsOverrides);
    let raw_serialized_frame: [u8; 7] = [0x00, 0x02, 0x01, 0x01, 0x03, 0x12, 0x34];
    let cases = [
        KatCase {
            case_name: "empty_raw_bn254",
            branch_tag: "BRANCH-HASH-BYTES-SUCCESS",
            params: build_hash_bytes_to_scalar_params(HashBytesToScalarParamsOverrides {
                modulus_id: Some(ScalarFieldModulusId::Bn254),
                domain_tag: Some(build_scalar_hash_domain_tag(
                    ScalarHashDomainTagConstructorParamsOverrides {
                        tag: Some(String::from("ct/v1")),
                    },
                )),
            }),
            payload: build_hash_bytes_to_scalar_payload(&[], HashBytesToScalarPayloadOverrides),
            expected: HashBytesToScalarSuccessReturn {
                scalar: build_scalar_field_element(ScalarFieldElementConstructorParamsOverrides {
                    modulus_id: Some(ScalarFieldModulusId::Bn254),
                    canonical_be_bytes: Some(KAT_EMPTY_RAW_BN254_BE),
                }),
            },
        },
        KatCase {
            case_name: "empty_raw_bls12_381",
            branch_tag: "BRANCH-HASH-BYTES-SUCCESS",
            params: build_hash_bytes_to_scalar_params(HashBytesToScalarParamsOverrides {
                modulus_id: Some(ScalarFieldModulusId::Bls12381),
                domain_tag: Some(build_scalar_hash_domain_tag(
                    ScalarHashDomainTagConstructorParamsOverrides {
                        tag: Some(String::from("ct/v1")),
                    },
                )),
            }),
            payload: build_hash_bytes_to_scalar_payload(&[], HashBytesToScalarPayloadOverrides),
            expected: HashBytesToScalarSuccessReturn {
                scalar: build_scalar_field_element(ScalarFieldElementConstructorParamsOverrides {
                    modulus_id: Some(ScalarFieldModulusId::Bls12381),
                    canonical_be_bytes: Some(KAT_EMPTY_RAW_BLS12_381_BE),
                }),
            },
        },
        KatCase {
            case_name: "aabb_raw_bn254",
            branch_tag: "BRANCH-HASH-BYTES-SUCCESS",
            params: build_hash_bytes_to_scalar_params(HashBytesToScalarParamsOverrides {
                modulus_id: Some(ScalarFieldModulusId::Bn254),
                domain_tag: Some(build_scalar_hash_domain_tag(
                    ScalarHashDomainTagConstructorParamsOverrides {
                        tag: Some(String::from("ct/v1")),
                    },
                )),
            }),
            payload: build_hash_bytes_to_scalar_payload(
                &[0xAA_u8, 0xBB_u8],
                HashBytesToScalarPayloadOverrides,
            ),
            expected: HashBytesToScalarSuccessReturn {
                scalar: build_scalar_field_element(ScalarFieldElementConstructorParamsOverrides {
                    modulus_id: Some(ScalarFieldModulusId::Bn254),
                    canonical_be_bytes: Some(KAT_AABB_RAW_BN254_BE),
                }),
            },
        },
        KatCase {
            case_name: "aabb_raw_bls12_381",
            branch_tag: "BRANCH-HASH-BYTES-SUCCESS",
            params: build_hash_bytes_to_scalar_params(HashBytesToScalarParamsOverrides {
                modulus_id: Some(ScalarFieldModulusId::Bls12381),
                domain_tag: Some(build_scalar_hash_domain_tag(
                    ScalarHashDomainTagConstructorParamsOverrides {
                        tag: Some(String::from("ct/v1")),
                    },
                )),
            }),
            payload: build_hash_bytes_to_scalar_payload(
                &[0xAA_u8, 0xBB_u8],
                HashBytesToScalarPayloadOverrides,
            ),
            expected: HashBytesToScalarSuccessReturn {
                scalar: build_scalar_field_element(ScalarFieldElementConstructorParamsOverrides {
                    modulus_id: Some(ScalarFieldModulusId::Bls12381),
                    canonical_be_bytes: Some(KAT_AABB_RAW_BLS12_381_BE),
                }),
            },
        },
        KatCase {
            case_name: "serialized_frame_bytes_as_raw_bn254",
            branch_tag: "BRANCH-HASH-BYTES-SUCCESS",
            params: build_hash_bytes_to_scalar_params(HashBytesToScalarParamsOverrides {
                modulus_id: Some(ScalarFieldModulusId::Bn254),
                domain_tag: Some(build_scalar_hash_domain_tag(
                    ScalarHashDomainTagConstructorParamsOverrides {
                        tag: Some(String::from("ct/v1")),
                    },
                )),
            }),
            payload: build_hash_bytes_to_scalar_payload(
                &raw_serialized_frame,
                HashBytesToScalarPayloadOverrides,
            ),
            expected: HashBytesToScalarSuccessReturn {
                scalar: build_scalar_field_element(ScalarFieldElementConstructorParamsOverrides {
                    modulus_id: Some(ScalarFieldModulusId::Bn254),
                    canonical_be_bytes: Some(KAT_ENCODED_AS_RAW_BN254_BE),
                }),
            },
        },
        KatCase {
            case_name: "serialized_frame_bytes_as_raw_bls12_381",
            branch_tag: "BRANCH-HASH-BYTES-SUCCESS",
            params: build_hash_bytes_to_scalar_params(HashBytesToScalarParamsOverrides {
                modulus_id: Some(ScalarFieldModulusId::Bls12381),
                domain_tag: Some(build_scalar_hash_domain_tag(
                    ScalarHashDomainTagConstructorParamsOverrides {
                        tag: Some(String::from("ct/v1")),
                    },
                )),
            }),
            payload: build_hash_bytes_to_scalar_payload(
                &raw_serialized_frame,
                HashBytesToScalarPayloadOverrides,
            ),
            expected: HashBytesToScalarSuccessReturn {
                scalar: build_scalar_field_element(ScalarFieldElementConstructorParamsOverrides {
                    modulus_id: Some(ScalarFieldModulusId::Bls12381),
                    canonical_be_bytes: Some(KAT_ENCODED_AS_RAW_BLS12_381_BE),
                }),
            },
        },
    ];
    let max_raw_buf = vec![0x7E_u8; MAX_SCALAR_HASH_PAYLOAD_BYTES];
    let max_bn254_params = build_hash_bytes_to_scalar_params(HashBytesToScalarParamsOverrides {
        modulus_id: Some(ScalarFieldModulusId::Bn254),
        ..HashBytesToScalarParamsOverrides::default()
    });
    let max_bls_params = build_hash_bytes_to_scalar_params(HashBytesToScalarParamsOverrides {
        modulus_id: Some(ScalarFieldModulusId::Bls12381),
        ..HashBytesToScalarParamsOverrides::default()
    });

    struct KatCaseOutcome {
        case_name: &'static str,
        branch_tag: &'static str,
        modulus_id: ScalarFieldModulusId,
        outcome: HashBytesToScalarReturn,
        expected: HashBytesToScalarSuccessReturn,
    }

    // Act
    let outcomes: Vec<KatCaseOutcome> = cases
        .into_iter()
        .map(|case| {
            let modulus_id = case.params.modulus_id;
            let outcome = hasher.hash_bytes_to_scalar(case.params, case.payload);
            KatCaseOutcome {
                case_name: case.case_name,
                branch_tag: case.branch_tag,
                modulus_id,
                outcome,
                expected: case.expected,
            }
        })
        .collect();
    let max_bn254_outcome = hasher.hash_bytes_to_scalar(
        max_bn254_params,
        build_hash_bytes_to_scalar_payload(&max_raw_buf, HashBytesToScalarPayloadOverrides),
    );
    let max_bls_outcome = hasher.hash_bytes_to_scalar(
        max_bls_params,
        build_hash_bytes_to_scalar_payload(&max_raw_buf, HashBytesToScalarPayloadOverrides),
    );

    // Assert
    for row in &outcomes {
        let case_name = row.case_name;
        let branch_tag = row.branch_tag;
        let ok = row
            .outcome
            .as_ref()
            .expect("in-bounds raw payload must hash to scalar");
        assert_eq!(ok, &row.expected, "{case_name} ({branch_tag})");
        assert_eq!(
            ok.scalar.modulus_id(),
            row.modulus_id,
            "{case_name} ({branch_tag})"
        );
        assert!(
            *ok.scalar.as_be_bytes() < row.modulus_id.modulus_be_bytes(),
            "{case_name} ({branch_tag})"
        );
    }
    let aabb_bn254_actual = outcomes[2]
        .outcome
        .as_ref()
        .expect("aabb Bn254 vector must succeed")
        .scalar
        .as_be_bytes();
    let aabb_bls_actual = outcomes[3]
        .outcome
        .as_ref()
        .expect("aabb Bls12381 vector must succeed")
        .scalar
        .as_be_bytes();
    assert_ne!(aabb_bn254_actual, &CF_UNCUSTOMIZED_SHAKE256_AABB_BN254_BE);
    assert_ne!(aabb_bn254_actual, &CF_KECCAK256_AABB_BN254_BE);
    assert_ne!(aabb_bls_actual, &CF_UNCUSTOMIZED_SHAKE256_AABB_BLS12_381_BE);
    assert_ne!(aabb_bls_actual, &CF_KECCAK256_AABB_BLS12_381_BE);

    let max_bn254_ok = max_bn254_outcome.expect("exact 1 MiB raw payload must succeed for Bn254");
    assert_eq!(
        max_bn254_ok.scalar.modulus_id(),
        ScalarFieldModulusId::Bn254
    );
    assert!(*max_bn254_ok.scalar.as_be_bytes() < ScalarFieldModulusId::Bn254.modulus_be_bytes());
    let max_bls_ok = max_bls_outcome.expect("exact 1 MiB raw payload must succeed for Bls12381");
    assert_eq!(
        max_bls_ok.scalar.modulus_id(),
        ScalarFieldModulusId::Bls12381
    );
    assert!(*max_bls_ok.scalar.as_be_bytes() < ScalarFieldModulusId::Bls12381.modulus_be_bytes());
    assert_ne!(
        max_bn254_ok.scalar.as_be_bytes(),
        max_bls_ok.scalar.as_be_bytes()
    );
} // cshake256_scalar_hasher_hash_bytes_to_scalar_matches_frozen_wide_reduction_kats_and_diverges_from_shake256_and_keccak256

/// Covers: CR-08, CR-10, CR-11, S32, E93, BRANCH-HASH-FRAME-SUCCESS
/// Contract: CShake256ScalarHasher::hash_frame_to_scalar validates and frames conforming FieldFrame payloads up to MAX_SCALAR_HASH_PAYLOAD_BYTES under DOMAIN_PAYLOAD_MODE_STRUCTURED_FRAME and reduces the 512-bit cSHAKE256 digest modulo params.modulus_id without colliding with raw bytes.
/// Arrange: built CShake256ScalarHasher, 2-field schema [Bool, Uint16] with frame [Bool(true), Uint16(0x1234)] under "ct/v1" across Bn254 and Bls12381 alongside raw serialized inner frame bytes [0x00, 0x02, 0x01, 0x01, 0x03, 0x12, 0x34], plus an exact 1_048_576-byte serialized inner frame boundary fixture (1_048_569-byte Bytes field + 7 framing bytes).
/// Act: invoke IHashToScalarCapability::hash_frame_to_scalar on the structured KAT fixtures and on the exact 1_048_576-byte serialized inner frame boundary across Bn254 and Bls12381.
/// Assert: structured KAT outputs equal their exact frozen Ok(HashFrameToScalarSuccessReturn) literals, diverge from raw serialized inner bytes under the same domain tag, and exact 1_048_576-byte serialized inner frames succeed with canonical reduced scalars scoped to Bn254 and Bls12381.
#[test]
fn cshake256_scalar_hasher_hash_frame_to_scalar_matches_frozen_wide_reduction_kats_and_separates_from_raw_bytes()
 {
    // Arrange
    struct FrameCase {
        case_name: &'static str,
        branch_tag: &'static str,
        params: HashFrameToScalarParams,
        expected: HashFrameToScalarSuccessReturn,
        raw_counterpart_be: [u8; SCALAR_FIELD_BYTE_LENGTH],
    }
    let hasher = build_cshake256_scalar_hasher(CShake256ScalarHasherConstructorParamsOverrides);
    let kat_schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![FieldDescriptor::Bool, FieldDescriptor::Uint16]),
        max_encoded_bytes: Some(64),
    });
    let kat_frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![FieldValue::Bool(true), FieldValue::Uint16(0x1234)]),
    });
    let cases = [
        FrameCase {
            case_name: "structured_frame_bn254",
            branch_tag: "BRANCH-HASH-FRAME-SUCCESS",
            params: build_hash_frame_to_scalar_params(HashFrameToScalarParamsOverrides {
                modulus_id: Some(ScalarFieldModulusId::Bn254),
                domain_tag: Some(build_scalar_hash_domain_tag(
                    ScalarHashDomainTagConstructorParamsOverrides {
                        tag: Some(String::from("ct/v1")),
                    },
                )),
            }),
            expected: HashFrameToScalarSuccessReturn {
                scalar: build_scalar_field_element(ScalarFieldElementConstructorParamsOverrides {
                    modulus_id: Some(ScalarFieldModulusId::Bn254),
                    canonical_be_bytes: Some(KAT_STRUCT_FRAME_BN254_BE),
                }),
            },
            raw_counterpart_be: KAT_ENCODED_AS_RAW_BN254_BE,
        },
        FrameCase {
            case_name: "structured_frame_bls12_381",
            branch_tag: "BRANCH-HASH-FRAME-SUCCESS",
            params: build_hash_frame_to_scalar_params(HashFrameToScalarParamsOverrides {
                modulus_id: Some(ScalarFieldModulusId::Bls12381),
                domain_tag: Some(build_scalar_hash_domain_tag(
                    ScalarHashDomainTagConstructorParamsOverrides {
                        tag: Some(String::from("ct/v1")),
                    },
                )),
            }),
            expected: HashFrameToScalarSuccessReturn {
                scalar: build_scalar_field_element(ScalarFieldElementConstructorParamsOverrides {
                    modulus_id: Some(ScalarFieldModulusId::Bls12381),
                    canonical_be_bytes: Some(KAT_STRUCT_FRAME_BLS12_381_BE),
                }),
            },
            raw_counterpart_be: KAT_ENCODED_AS_RAW_BLS12_381_BE,
        },
    ];
    let max_inner_schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![FieldDescriptor::Bytes(build_byte_length_bounds(
            ByteLengthBoundsOverrides {
                min_bytes: Some(0),
                max_bytes: Some(MAX_SCALAR_HASH_PAYLOAD_BYTES),
            },
        ))]),
        max_encoded_bytes: Some(MAX_FIELD_FRAME_BYTES),
    });
    let exact_max_inner_frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(vec![FieldValue::Bytes(vec![0x5A_u8; 1_048_569])]),
    });

    struct FrameCaseOutcome {
        case_name: &'static str,
        branch_tag: &'static str,
        modulus_id: ScalarFieldModulusId,
        outcome: HashFrameToScalarReturn,
        expected: HashFrameToScalarSuccessReturn,
        raw_counterpart_be: [u8; SCALAR_FIELD_BYTE_LENGTH],
    }

    // Act
    let outcomes: Vec<FrameCaseOutcome> = cases
        .into_iter()
        .map(|case| {
            let modulus_id = case.params.modulus_id;
            let outcome = hasher.hash_frame_to_scalar(
                case.params,
                build_hash_frame_to_scalar_payload(
                    &kat_schema,
                    &kat_frame,
                    HashFrameToScalarPayloadOverrides,
                ),
            );
            FrameCaseOutcome {
                case_name: case.case_name,
                branch_tag: case.branch_tag,
                modulus_id,
                outcome,
                expected: case.expected,
                raw_counterpart_be: case.raw_counterpart_be,
            }
        })
        .collect();
    let max_bn254_outcome = hasher.hash_frame_to_scalar(
        build_hash_frame_to_scalar_params(HashFrameToScalarParamsOverrides {
            modulus_id: Some(ScalarFieldModulusId::Bn254),
            ..HashFrameToScalarParamsOverrides::default()
        }),
        build_hash_frame_to_scalar_payload(
            &max_inner_schema,
            &exact_max_inner_frame,
            HashFrameToScalarPayloadOverrides,
        ),
    );
    let max_bls_outcome = hasher.hash_frame_to_scalar(
        build_hash_frame_to_scalar_params(HashFrameToScalarParamsOverrides {
            modulus_id: Some(ScalarFieldModulusId::Bls12381),
            ..HashFrameToScalarParamsOverrides::default()
        }),
        build_hash_frame_to_scalar_payload(
            &max_inner_schema,
            &exact_max_inner_frame,
            HashFrameToScalarPayloadOverrides,
        ),
    );

    // Assert
    for row in outcomes {
        let case_name = row.case_name;
        let branch_tag = row.branch_tag;
        let ok = row
            .outcome
            .expect("conforming structured frame must hash to scalar");
        assert_eq!(ok, row.expected, "{case_name} ({branch_tag})");
        assert_eq!(
            ok.scalar.modulus_id(),
            row.modulus_id,
            "{case_name} ({branch_tag})"
        );
        assert!(
            *ok.scalar.as_be_bytes() < row.modulus_id.modulus_be_bytes(),
            "{case_name} ({branch_tag})"
        );
        assert_ne!(
            ok.scalar.as_be_bytes(),
            &row.raw_counterpart_be,
            "{case_name} ({branch_tag})"
        );
    }
    let max_bn254_ok =
        max_bn254_outcome.expect("exact 1_048_576-byte serialized inner frame must succeed");
    assert_eq!(
        max_bn254_ok.scalar.modulus_id(),
        ScalarFieldModulusId::Bn254
    );
    assert!(*max_bn254_ok.scalar.as_be_bytes() < ScalarFieldModulusId::Bn254.modulus_be_bytes());
    let max_bls_ok =
        max_bls_outcome.expect("exact 1_048_576-byte serialized inner frame must succeed");
    assert_eq!(
        max_bls_ok.scalar.modulus_id(),
        ScalarFieldModulusId::Bls12381
    );
    assert!(*max_bls_ok.scalar.as_be_bytes() < ScalarFieldModulusId::Bls12381.modulus_be_bytes());
    assert_ne!(
        max_bn254_ok.scalar.as_be_bytes(),
        max_bls_ok.scalar.as_be_bytes()
    );
} // cshake256_scalar_hasher_hash_frame_to_scalar_matches_frozen_wide_reduction_kats_and_separates_from_raw_bytes
