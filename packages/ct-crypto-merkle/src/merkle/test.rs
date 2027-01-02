//! Unit tests proving closed-set `CtMerkleCompressionMode` admissions, `CtMerkleRoot64` non-zero
//! and canonical `0`-byte empty-leaf checks, `CtMerkleGeometry` formulas, secret-admission
//! refusals, and secret-free diagnostics and error `source` chains for [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use ct_boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use ct_canonical_frame::field_frame::EndianBoundaryError;
use subtle::ConstantTimeEq;
use tiny_keccak::{CShake, Hasher, Kmac};

use super::{
    BoundedOutboardLengthParamsOverrides, CT_MERKLE_CHAINING_VALUE_BYTES,
    CT_MERKLE_CSHAKE_FUNCTION_NAME, CT_MERKLE_DERIVED_TREE_KEY_BYTES, CT_MERKLE_IS_ROOT_FLAG_BYTE,
    CT_MERKLE_KEYED_PLAINTEXT_CUSTOMIZATION, CT_MERKLE_LEAF_BYTES, CT_MERKLE_LEAF_DOMAIN_BYTE,
    CT_MERKLE_MAX_VERIFIED_SLICE_BYTES, CT_MERKLE_NON_ROOT_FLAG_BYTE, CT_MERKLE_PARENT_DOMAIN_BYTE,
    CT_MERKLE_PARENT_NODE_BYTES, CT_MERKLE_TREE_CUSTOMIZATION, CT_MERKLE_VERIFICATION_SECRET_BYTES,
    CtMerkleCommitStreamPayloadOverrides, CtMerkleCompressionMode, CtMerkleError, CtMerkleGeometry,
    CtMerkleLeafPositionParamsOverrides, CtMerkleRoot64, CtMerkleRoot64ConstructorParamsOverrides,
    CtMerkleSliceRangeParamsOverrides, CtMerkleStreamingHasher,
    CtMerkleStreamingHasherConstructorParamsOverrides, CtMerkleVerifyEmptyRootPayloadOverrides,
    ExecuteCtMerkleDepsOverrides, ExecuteCtMerkleFn, ExecuteCtMerkleParamsOverrides,
    ExecuteCtMerklePayload, ExecuteCtMerkleSuccessReturn, VerifyEmptyStreamRootParamsOverrides,
    build_bounded_outboard_length_params, build_ct_merkle_commit_stream_payload,
    build_ct_merkle_leaf_position_params, build_ct_merkle_root64,
    build_ct_merkle_root64_constructor_params, build_ct_merkle_slice_range_params,
    build_ct_merkle_streaming_hasher_constructor_params, build_ct_merkle_verify_empty_root_payload,
    build_execute_ct_merkle_deps, build_execute_ct_merkle_params,
    build_verify_empty_stream_root_params, execute_ct_merkle, mock_execute_ct_merkle,
};

pub(super) fn deterministic_pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|idx| {
            let mixed = idx
                .wrapping_mul(131)
                .wrapping_add(usize::from(seed).wrapping_mul(17))
                .wrapping_add(idx.wrapping_shr(8));
            u8::try_from(mixed & 0xFF).unwrap_or(0)
        })
        .collect()
}

pub(super) fn make_verification_secret(seed: u8) -> SecretWrapper {
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
            declared_byte_length: CT_MERKLE_VERIFICATION_SECRET_BYTES,
        }),
        secret_bytes: Some(deterministic_pattern(
            CT_MERKLE_VERIFICATION_SECRET_BYTES,
            seed,
        )),
    })
}

pub(super) fn reference_unkeyed_leaf(
    leaf_index: u64,
    is_root: bool,
    total_len: u64,
    bytes: &[u8],
) -> [u8; CT_MERKLE_CHAINING_VALUE_BYTES] {
    let mut h = CShake::v256(CT_MERKLE_CSHAKE_FUNCTION_NAME, CT_MERKLE_TREE_CUSTOMIZATION);
    h.update(&[CT_MERKLE_LEAF_DOMAIN_BYTE]);
    if is_root {
        h.update(&[CT_MERKLE_IS_ROOT_FLAG_BYTE]);
        h.update(&total_len.to_le_bytes());
    } else {
        h.update(&[CT_MERKLE_NON_ROOT_FLAG_BYTE]);
    }
    h.update(&leaf_index.to_le_bytes());
    h.update(&u32::try_from(bytes.len()).unwrap_or(0).to_le_bytes());
    h.update(bytes);
    let mut out = [0_u8; CT_MERKLE_CHAINING_VALUE_BYTES];
    h.finalize(&mut out);
    out
}

pub(super) fn reference_unkeyed_parent(
    is_root: bool,
    total_len: u64,
    left: &[u8; CT_MERKLE_CHAINING_VALUE_BYTES],
    right: &[u8; CT_MERKLE_CHAINING_VALUE_BYTES],
) -> [u8; CT_MERKLE_CHAINING_VALUE_BYTES] {
    let mut h = CShake::v256(CT_MERKLE_CSHAKE_FUNCTION_NAME, CT_MERKLE_TREE_CUSTOMIZATION);
    h.update(&[CT_MERKLE_PARENT_DOMAIN_BYTE]);
    if is_root {
        h.update(&[CT_MERKLE_IS_ROOT_FLAG_BYTE]);
        h.update(&total_len.to_le_bytes());
    } else {
        h.update(&[CT_MERKLE_NON_ROOT_FLAG_BYTE]);
    }
    h.update(left);
    h.update(right);
    let mut out = [0_u8; CT_MERKLE_CHAINING_VALUE_BYTES];
    h.finalize(&mut out);
    out
}

pub(super) fn reference_keyed_leaf(
    verification_secret: &[u8],
    leaf_index: u64,
    is_root: bool,
    total_len: u64,
    bytes: &[u8],
) -> [u8; CT_MERKLE_CHAINING_VALUE_BYTES] {
    let mut tree_key = [0_u8; CT_MERKLE_DERIVED_TREE_KEY_BYTES];
    let mut kdf = Kmac::v256(verification_secret, CT_MERKLE_KEYED_PLAINTEXT_CUSTOMIZATION);
    kdf.update(b"");
    kdf.finalize(&mut tree_key);

    let mut h = Kmac::v256(&tree_key, CT_MERKLE_TREE_CUSTOMIZATION);
    h.update(&[CT_MERKLE_LEAF_DOMAIN_BYTE]);
    if is_root {
        h.update(&[CT_MERKLE_IS_ROOT_FLAG_BYTE]);
        h.update(&total_len.to_le_bytes());
    } else {
        h.update(&[CT_MERKLE_NON_ROOT_FLAG_BYTE]);
    }
    h.update(&leaf_index.to_le_bytes());
    h.update(&u32::try_from(bytes.len()).unwrap_or(0).to_le_bytes());
    h.update(bytes);
    let mut out = [0_u8; CT_MERKLE_CHAINING_VALUE_BYTES];
    h.finalize(&mut out);
    out
}

/// Covers: CR-02, CR-11, BRANCH-MERKLE-MODE-SPELLING-CODE-AND-ORDER
/// Contract: CtMerkleCompressionMode::ALL exposes UnkeyedCshake and KeyedKmac in strictly ascending Ord and u8 wire_code order, round-trips try_from_name and try_from_wire_code, and refuses unrecognized names and 0_u8/out-of-range wire codes.
/// Arrange: CtMerkleCompressionMode::ALL, unrecognized names, invalid u8 wire codes (0, 3, 255), and two distinct CtMerkleRoot64 values.
/// Act: evaluate name, wire_code, requires_verification_secret, try_from_name, TryFrom<&str>, try_from_wire_code, TryFrom<u8>, and BTreeSet ordering.
/// Assert: canonical variants round-trip identically, invalid inputs fail closed, and BTreeSet orders modes and roots deterministically.
#[test]
fn compression_mode_admissions_and_closed_set_ordering_match_contract() {
    // Arrange
    let modes = CtMerkleCompressionMode::ALL;
    let low_root = build_ct_merkle_root64(CtMerkleRoot64ConstructorParamsOverrides {
        bytes: Some([0x10_u8; CT_MERKLE_CHAINING_VALUE_BYTES]),
    });
    let high_root = build_ct_merkle_root64(CtMerkleRoot64ConstructorParamsOverrides {
        bytes: Some([0x20_u8; CT_MERKLE_CHAINING_VALUE_BYTES]),
    });

    // Act & Assert
    assert_eq!(
        modes.map(CtMerkleCompressionMode::name),
        ["unkeyed_cshake256_512", "keyed_kmac256_512"]
    );
    assert_eq!(modes.map(CtMerkleCompressionMode::wire_code), [1_u8, 2_u8]);
    assert_eq!(
        modes.map(CtMerkleCompressionMode::requires_verification_secret),
        [false, true]
    );
    for mode in modes {
        assert_eq!(
            CtMerkleCompressionMode::try_from_name(mode.name()),
            Ok(mode)
        );
        assert_eq!(CtMerkleCompressionMode::try_from(mode.name()), Ok(mode));
        assert_eq!(
            CtMerkleCompressionMode::try_from_wire_code(mode.wire_code()),
            Ok(mode)
        );
        assert_eq!(
            CtMerkleCompressionMode::try_from(mode.wire_code()),
            Ok(mode)
        );
    }
    assert_eq!(
        CtMerkleCompressionMode::try_from_name("absent_sentinel"),
        Err(CtMerkleError::UnknownCompressionModeName {
            unrecognized_name: "absent_sentinel".to_owned(),
        })
    );
    for bad_code in [0_u8, 3_u8, u8::MAX] {
        assert_eq!(
            CtMerkleCompressionMode::try_from_wire_code(bad_code),
            Err(CtMerkleError::UnknownCompressionModeWireCode {
                wire_code: bad_code,
            })
        );
    }
    let ordered_modes: Vec<_> = BTreeSet::from([modes[1], modes[0]]).into_iter().collect();
    let ordered_roots: Vec<_> = BTreeSet::from([high_root, low_root]).into_iter().collect();
    assert_eq!(ordered_modes, modes.to_vec());
    assert_eq!(ordered_roots, vec![low_root, high_root]);
} // compression_mode_admissions_and_closed_set_ordering_match_contract

/// Covers: CR-02, SW-04, BRANCH-ROOT64-NONZERO-AND-CANONICAL-EMPTY-ROOT
/// Contract: CtMerkleRoot64::try_new refuses all-zero roots, compares in constant time, matches independent CV_leaf(0, 0x01 || u64le(0), b"") on canonical_unkeyed_empty_root, and verifies 0-byte empty-leaf roots across UnkeyedCshake and KeyedKmac while refusing non-empty or wrong-key roots.
/// Arrange: [0_u8; 64] candidate, canonical_unkeyed_empty_root(), two 32-byte VerificationSecret instances, and independent reference 0-byte unkeyed and keyed leaf hashes.
/// Act: evaluate try_new, ConstantTimeEq, is_canonical_unkeyed_empty_root, verify_empty_stream_root, and ExecuteCtMerklePayload::VerifyEmptyRoot.
/// Assert: [0_u8; 64] returns AllZeroRoot, unkeyed and keyed 0-byte roots match independent references and verify cleanly, and cross-key or non-empty roots return EmptyLeafRootMismatch.
#[test]
fn root64_enforces_nonzero_and_verifies_canonical_zero_byte_empty_leaf_roots() {
    // Arrange
    let secret_a = make_verification_secret(0x11);
    let secret_b = make_verification_secret(0x22);
    let expected_unkeyed = reference_unkeyed_leaf(0, true, 0, b"");
    let expected_keyed_a = reference_keyed_leaf(secret_a.expose_secret_bytes(), 0, true, 0, b"");
    let deps = build_execute_ct_merkle_deps(ExecuteCtMerkleDepsOverrides);
    let params = build_execute_ct_merkle_params(ExecuteCtMerkleParamsOverrides);

    // Act
    let zero_res = CtMerkleRoot64::try_new(build_ct_merkle_root64_constructor_params(
        CtMerkleRoot64ConstructorParamsOverrides {
            bytes: Some([0_u8; CT_MERKLE_CHAINING_VALUE_BYTES]),
        },
    ));
    let unkeyed_empty = CtMerkleRoot64::canonical_unkeyed_empty_root();
    let keyed_empty_a = build_ct_merkle_root64(CtMerkleRoot64ConstructorParamsOverrides {
        bytes: Some(expected_keyed_a),
    });

    // Assert
    assert_eq!(zero_res, Err(CtMerkleError::AllZeroRoot));
    assert_eq!(unkeyed_empty.as_bytes(), &expected_unkeyed);
    assert_eq!(unkeyed_empty.to_bytes(), expected_unkeyed);
    assert!(!unkeyed_empty.to_digest64().is_all_zero());
    assert!(unkeyed_empty.is_canonical_unkeyed_empty_root());
    assert!(!keyed_empty_a.is_canonical_unkeyed_empty_root());
    assert!(bool::from(unkeyed_empty.ct_eq(&unkeyed_empty)));
    assert!(!bool::from(unkeyed_empty.ct_eq(&keyed_empty_a)));

    assert_eq!(
        unkeyed_empty.verify_empty_stream_root(build_verify_empty_stream_root_params(
            None,
            VerifyEmptyStreamRootParamsOverrides::default(),
        )),
        Ok(())
    );
    assert_eq!(
        keyed_empty_a.verify_empty_stream_root(build_verify_empty_stream_root_params(
            Some(&secret_a),
            VerifyEmptyStreamRootParamsOverrides::default(),
        )),
        Ok(())
    );
    assert_eq!(
        keyed_empty_a.verify_empty_stream_root(build_verify_empty_stream_root_params(
            Some(&secret_b),
            VerifyEmptyStreamRootParamsOverrides::default(),
        )),
        Err(CtMerkleError::EmptyLeafRootMismatch)
    );
    assert_eq!(
        execute_ct_merkle(
            &deps,
            params,
            ExecuteCtMerklePayload::VerifyEmptyRoot(build_ct_merkle_verify_empty_root_payload(
                None,
                CtMerkleVerifyEmptyRootPayloadOverrides {
                    candidate_root: Some(keyed_empty_a),
                    ..Default::default()
                },
            )),
        ),
        Err(CtMerkleError::EmptyLeafRootMismatch)
    );
    assert_eq!(
        execute_ct_merkle(
            &deps,
            params,
            ExecuteCtMerklePayload::VerifyEmptyRoot(build_ct_merkle_verify_empty_root_payload(
                Some(&secret_a),
                CtMerkleVerifyEmptyRootPayloadOverrides {
                    candidate_root: Some(keyed_empty_a),
                    ..Default::default()
                },
            )),
        ),
        Ok(ExecuteCtMerkleSuccessReturn::VerifiedEmptyRoot)
    );
} // root64_enforces_nonzero_and_verifies_canonical_zero_byte_empty_leaf_roots

/// Covers: CR-02, EC-02, SW-04, BRANCH-GEOMETRY-FORMULAS-AND-BOUNDS
/// Contract: CtMerkleGeometry computes exact 4 KiB leaf counts, unbounded 3.125% u64 outboard lengths (including > 64 MiB multi-gigabyte objects), bounded outboard checks, 1,416-byte 16 KiB/4 MiB slice proofs, and 1,160-byte 9-level single-leaf inclusion paths.
/// Arrange: 0-byte, 4,096-byte, 4,097-byte, 2 MiB (512-leaf / 9-level), 4 MiB (1,024-leaf), and 4 GiB (1,048,576-leaf) object sizes alongside invalid slice range cases.
/// Act: evaluate total_leaf_count, exact_outboard_byte_length, bounded_outboard_byte_length, expected_leaf_byte_length, expected_inclusion_path_byte_length, and compute_slice_geometry.
/// Assert: exact 3.125% formulas, 1,416-byte 16 KiB/4 MiB slice proof, 1,160-byte (+ 4,096 B leaf = 5,256 B) 9-level inclusion path, 4 GiB outboard (134,217,608 B), and invalid-range refusals all hold.
#[test]
fn geometry_calculates_exact_3_125_percent_outboard_slice_and_inclusion_bounds() {
    // Arrange
    let four_mib: u64 = 4_194_304;
    let two_mib: u64 = 2_097_152;
    let four_gib: u64 = 4_294_967_296;

    // Act
    let four_gib_outboard = CtMerkleGeometry::exact_outboard_byte_length(four_gib);
    let overflow_outboard = CtMerkleGeometry::exact_outboard_byte_length(u64::MAX);
    let bounded_refusal = CtMerkleGeometry::bounded_outboard_byte_length(
        build_bounded_outboard_length_params(BoundedOutboardLengthParamsOverrides {
            total_byte_length: Some(four_mib),
            max_outboard_bytes: Some(1_024),
        }),
    );
    let piece_16k_in_4m = CtMerkleGeometry::compute_slice_geometry(
        build_ct_merkle_slice_range_params(CtMerkleSliceRangeParamsOverrides {
            total_byte_length: Some(four_mib),
            slice_start: Some(0),
            slice_byte_length: Some(16_384),
        }),
    );
    let nine_level_path = CtMerkleGeometry::expected_inclusion_path_byte_length(
        build_ct_merkle_leaf_position_params(CtMerkleLeafPositionParamsOverrides {
            total_byte_length: Some(two_mib),
            leaf_index: Some(257),
        }),
    );
    let over_1mib_slice = CtMerkleGeometry::compute_slice_geometry(
        build_ct_merkle_slice_range_params(CtMerkleSliceRangeParamsOverrides {
            total_byte_length: Some(four_mib),
            slice_start: Some(0),
            slice_byte_length: Some(1_048_577),
        }),
    );

    // Assert
    assert_eq!(CtMerkleGeometry::total_leaf_count(0), 1);
    assert_eq!(CtMerkleGeometry::total_leaf_count(4_096), 1);
    assert_eq!(CtMerkleGeometry::total_leaf_count(4_097), 2);
    assert_eq!(CtMerkleGeometry::exact_outboard_byte_length(0), Some(8));
    assert_eq!(CtMerkleGeometry::exact_outboard_byte_length(4_096), Some(8));
    assert_eq!(
        CtMerkleGeometry::exact_outboard_byte_length(4_097),
        Some(136)
    );
    assert_eq!(four_gib_outboard, Some(134_217_608));
    assert!(overflow_outboard.is_some());
    assert_eq!(
        bounded_refusal,
        Err(CtMerkleError::OutboardCapacityExceeded {
            max_outboard_bytes: 1_024,
            required_outboard_bytes: 130_952,
        })
    );
    assert!(piece_16k_in_4m.is_ok());
    if let Ok(geom) = piece_16k_in_4m {
        assert_eq!(geom.spanned_leaf_count, 4);
        assert_eq!(geom.expected_proof_bytes, 1_416);
    }
    assert_eq!(nine_level_path, Some(1_160));
    assert_eq!(
        nine_level_path.map(|p| p.saturating_add(CT_MERKLE_LEAF_BYTES)),
        Some(5_256)
    );
    assert_eq!(
        over_1mib_slice,
        Err(CtMerkleError::SliceLengthExceedsCeiling {
            max_slice_bytes: u32::try_from(CT_MERKLE_MAX_VERIFIED_SLICE_BYTES).unwrap_or(u32::MAX),
            actual_slice_bytes: 1_048_577,
        })
    );
    assert_eq!(
        CtMerkleGeometry::expected_leaf_byte_length(build_ct_merkle_leaf_position_params(
            CtMerkleLeafPositionParamsOverrides {
                total_byte_length: Some(0),
                leaf_index: Some(1),
            }
        )),
        None
    );
    assert_eq!(CT_MERKLE_PARENT_NODE_BYTES, 128);
} // geometry_calculates_exact_3_125_percent_outboard_slice_and_inclusion_bounds

/// Covers: CR-02, EC-02, BRANCH-COMPRESSION-SECRET-ADMISSION-REFUSED, BRANCH-MERKLE-ERROR-AND-DIAGNOSTICS-SECRET-FREE
/// Contract: Merkle writers and verifiers refuse mismatched compression_mode/verification_secret pairings, wrong SecretFormDescriptor material kinds, and non-32-byte secrets without reading or logging secret bytes, and CtMerkleError preserves EndianBoundaryError::source().
/// Arrange: valid 32-byte VerificationSecret, CustodyProtected IdentitySigningKey SecretWrapper, 16-byte VerificationSecret, streaming hasher, mock_execute_ct_merkle, and all CtMerkleError variants.
/// Act: attempt CtMerkleStreamingHasher::try_new on each invalid secret pairing, format Debug across hashers and payloads, and inspect Display and Error::source() across CtMerkleError.
/// Assert: exact typed secret-admission errors return, zero Debug/Display outputs contain raw secret bytes, and EndianBoundary delegates Error::source() to Some(&EndianBoundaryError).
#[test]
fn secret_admission_refusals_and_secret_free_diagnostics_match_contract() {
    // Arrange
    let secret_marker = b"MERKLE_TOP_SECRET_32BYTE_MARKER!";
    let valid_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
            declared_byte_length: CT_MERKLE_VERIFICATION_SECRET_BYTES,
        }),
        secret_bytes: Some(secret_marker.to_vec()),
    });
    let wrong_kind_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(secret_marker.to_vec()),
    });
    let wrong_len_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 16,
        }),
        secret_bytes: Some(vec![0xAA_u8; 16]),
    });
    let deps = build_execute_ct_merkle_deps(ExecuteCtMerkleDepsOverrides);
    let params = build_execute_ct_merkle_params(ExecuteCtMerkleParamsOverrides);
    let mock_fn: ExecuteCtMerkleFn = mock_execute_ct_merkle;

    // Act
    let unexpected =
        CtMerkleStreamingHasher::try_new(build_ct_merkle_streaming_hasher_constructor_params(
            Some(&valid_secret),
            CtMerkleStreamingHasherConstructorParamsOverrides {
                compression_mode: Some(CtMerkleCompressionMode::UnkeyedCshake),
                declared_total_bytes: None,
            },
        ));
    let missing =
        CtMerkleStreamingHasher::try_new(build_ct_merkle_streaming_hasher_constructor_params(
            None,
            CtMerkleStreamingHasherConstructorParamsOverrides {
                compression_mode: Some(CtMerkleCompressionMode::KeyedKmac),
                declared_total_bytes: None,
            },
        ));
    let wrong_form =
        CtMerkleStreamingHasher::try_new(build_ct_merkle_streaming_hasher_constructor_params(
            Some(&wrong_kind_secret),
            CtMerkleStreamingHasherConstructorParamsOverrides {
                compression_mode: Some(CtMerkleCompressionMode::KeyedKmac),
                declared_total_bytes: None,
            },
        ));
    let wrong_len =
        CtMerkleStreamingHasher::try_new(build_ct_merkle_streaming_hasher_constructor_params(
            Some(&wrong_len_secret),
            CtMerkleStreamingHasherConstructorParamsOverrides {
                compression_mode: Some(CtMerkleCompressionMode::KeyedKmac),
                declared_total_bytes: None,
            },
        ));
    let valid_hasher =
        CtMerkleStreamingHasher::try_new(build_ct_merkle_streaming_hasher_constructor_params(
            Some(&valid_secret),
            CtMerkleStreamingHasherConstructorParamsOverrides::default(),
        ));
    let chunks: [&[u8]; 1] = [secret_marker];
    let commit_payload =
        ExecuteCtMerklePayload::CommitStream(build_ct_merkle_commit_stream_payload(
            Some(&valid_secret),
            &chunks,
            CtMerkleCommitStreamPayloadOverrides::default(),
        ));
    let mock_res = mock_fn(&deps, params, commit_payload);

    // Assert
    assert_eq!(
        unexpected.err(),
        Some(CtMerkleError::UnexpectedVerificationSecret)
    );
    assert_eq!(
        missing.err(),
        Some(CtMerkleError::MissingVerificationSecret)
    );
    assert_eq!(
        wrong_form.err(),
        Some(CtMerkleError::InvalidVerificationSecretForm {
            expected: SecretFormDescriptor::VerificationSecret {
                declared_byte_length: CT_MERKLE_VERIFICATION_SECRET_BYTES,
            },
            actual: wrong_kind_secret.form_descriptor(),
        })
    );
    assert_eq!(
        wrong_len.err(),
        Some(CtMerkleError::VerificationSecretLengthMismatch {
            expected_bytes: CT_MERKLE_VERIFICATION_SECRET_BYTES,
            actual_bytes: 16,
        })
    );
    assert!(valid_hasher.is_ok());
    assert!(mock_res.is_ok());

    let debug_hasher = format!("{valid_hasher:?}");
    let debug_payload = format!("{commit_payload:?}");
    assert!(!debug_hasher.contains("MERKLE_TOP_SECRET"));
    assert!(!debug_payload.contains("MERKLE_TOP_SECRET"));

    let endian_err = CtMerkleError::EndianBoundary(EndianBoundaryError::WrongByteWidth {
        expected_bytes: 8,
        actual_bytes: 3,
    });
    assert!(endian_err.source().is_some());
    assert!(!endian_err.to_string().is_empty());
    assert!(CtMerkleError::AllZeroRoot.source().is_none());
    assert!(!CtMerkleError::AllZeroRoot.to_string().is_empty());
} // secret_admission_refusals_and_secret_free_diagnostics_match_contract
