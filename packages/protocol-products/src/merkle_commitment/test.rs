//! Unit tests for closed commitment identifiers and Bao binary-tree geometry sizing.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use canonical_codec::field_frame::MERKLE_U64LE_BYTES;

use super::{
    BLAKE3_BAO_1K_LEAF_BYTES, BLAKE3_BAO_CHAINING_VALUE_BYTES, BLAKE3_BAO_PARENT_NODE_BYTES,
    CT_MERKLE_512_4K_LEAF_BYTES, CT_MERKLE_512_CHAINING_VALUE_BYTES,
    CT_MERKLE_512_PARENT_NODE_BYTES, CommitmentSchemeId, LeafGeometryParamsOverrides,
    MAX_OUTBOARD_PAYLOAD_BYTES, MAX_SLICE_PROOF_BYTES, MerkleCodecKind,
    MerkleCommitmentEncodingVersion, MerkleCommitmentError, MerkleObjectRole,
    PlaintextRootDisclosureMode, SliceGeometryParamsOverrides, build_leaf_geometry_params,
    build_slice_geometry_params,
};

/// Covers: CR-02@v4, XA-01@v4, BRANCH-SCHEME-ID-NAME, BRANCH-SCHEME-ID-WIRE-CODE, BRANCH-SCHEME-ID-GEOMETRY-CONSTANTS
/// Contract: CommitmentSchemeId::ALL exposes both schemes with distinct canonical spellings, wire codes, and Bao widths.
/// Arrange: CommitmentSchemeId::ALL.
/// Act: project name, wire_code, leaf_byte_length, chaining_value_byte_length, and parent_node_byte_length for each variant.
/// Assert: exact values match declared constants and all spellings and wire codes are distinct.
#[test]
fn commitment_scheme_id_projects_distinct_names_wire_codes_and_geometry_widths() {
    // Arrange
    let schemes = CommitmentSchemeId::ALL;

    // Act
    let names: Vec<&'static str> = schemes
        .iter()
        .copied()
        .map(CommitmentSchemeId::name)
        .collect();
    let codes: Vec<u8> = schemes
        .iter()
        .copied()
        .map(CommitmentSchemeId::wire_code)
        .collect();
    let ct_geom = (
        CommitmentSchemeId::CtMerkle512_4kV1.leaf_byte_length(),
        CommitmentSchemeId::CtMerkle512_4kV1.chaining_value_byte_length(),
        CommitmentSchemeId::CtMerkle512_4kV1.parent_node_byte_length(),
    );
    let bao_geom = (
        CommitmentSchemeId::Blake3Bao1k.leaf_byte_length(),
        CommitmentSchemeId::Blake3Bao1k.chaining_value_byte_length(),
        CommitmentSchemeId::Blake3Bao1k.parent_node_byte_length(),
    );

    // Assert
    assert_eq!(names, vec!["ct_merkle_512_4k_v1", "blake3_bao_1k"]);
    assert_eq!(names.iter().copied().collect::<BTreeSet<_>>().len(), 2);
    assert_eq!(codes, vec![1_u8, 2_u8]);
    assert_eq!(codes.iter().copied().collect::<BTreeSet<_>>().len(), 2);
    assert_eq!(
        ct_geom,
        (
            CT_MERKLE_512_4K_LEAF_BYTES,
            CT_MERKLE_512_CHAINING_VALUE_BYTES,
            CT_MERKLE_512_PARENT_NODE_BYTES,
        )
    );
    assert_eq!(
        bao_geom,
        (
            BLAKE3_BAO_1K_LEAF_BYTES,
            BLAKE3_BAO_CHAINING_VALUE_BYTES,
            BLAKE3_BAO_PARENT_NODE_BYTES,
        )
    );
} // commitment_scheme_id_projects_distinct_names_wire_codes_and_geometry_widths

/// Covers: CR-02@v4, XA-01@v4, BRANCH-SCHEME-ID-ADMIT-KNOWN-NAME, BRANCH-SCHEME-ID-REFUSE-UNKNOWN-NAME, BRANCH-SCHEME-ID-ADMIT-KNOWN-WIRE-CODE, BRANCH-SCHEME-ID-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: CommitmentSchemeId admits known spellings and wire codes via try_from_* and TryFrom and refuses unknown values.
/// Arrange: table of known and unknown boundary names and wire codes.
/// Act: evaluate try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8>.
/// Assert: known inputs admit their owning CommitmentSchemeId and unknown inputs return exact UnknownCommitmentScheme* errors.
#[test]
fn commitment_scheme_id_admits_known_and_refuses_unknown_names_and_wire_codes() {
    // Arrange
    let name_cases = [
        (
            "ct_merkle_512_4k_v1",
            Ok(CommitmentSchemeId::CtMerkle512_4kV1),
        ),
        ("blake3_bao_1k", Ok(CommitmentSchemeId::Blake3Bao1k)),
        (
            "sha256_tree",
            Err(MerkleCommitmentError::UnknownCommitmentSchemeName {
                unrecognized_name: String::from("sha256_tree"),
            }),
        ),
    ];
    let code_cases = [
        (1_u8, Ok(CommitmentSchemeId::CtMerkle512_4kV1)),
        (2_u8, Ok(CommitmentSchemeId::Blake3Bao1k)),
        (
            0_u8,
            Err(MerkleCommitmentError::UnknownCommitmentSchemeWireCode {
                unrecognized_wire_code: 0_u8,
            }),
        ),
        (
            3_u8,
            Err(MerkleCommitmentError::UnknownCommitmentSchemeWireCode {
                unrecognized_wire_code: 3_u8,
            }),
        ),
    ];

    // Act & Assert
    for (raw_name, expected) in name_cases {
        // Act
        let via_method = CommitmentSchemeId::try_from_name(raw_name);
        let via_trait = CommitmentSchemeId::try_from(raw_name);

        // Assert
        assert_eq!(via_method, expected, "name={raw_name}");
        assert_eq!(via_trait, expected, "try_from name={raw_name}");
    }
    for (raw_code, expected) in code_cases {
        // Act
        let via_method = CommitmentSchemeId::try_from_wire_code(raw_code);
        let via_trait = CommitmentSchemeId::try_from(raw_code);

        // Assert
        assert_eq!(via_method, expected, "code={raw_code}");
        assert_eq!(via_trait, expected, "try_from code={raw_code}");
    }
} // commitment_scheme_id_admits_known_and_refuses_unknown_names_and_wire_codes

/// Covers: CR-02@v4, BRANCH-TOTAL-LEAF-COUNT-EMPTY-OBJECT, BRANCH-TOTAL-LEAF-COUNT-NON-EMPTY-OBJECT
/// Contract: total_leaf_count returns 1 for 0-byte objects and overflow-free div_ceil leaf counts including u64::MAX.
/// Arrange: boundary byte lengths 0, 1, 4096, 4097, and u64::MAX across CtMerkle512_4kV1 and Blake3Bao1k.
/// Act: compute CommitmentSchemeId::total_leaf_count for each case.
/// Assert: exact leaf counts match 1 for 0 bytes, exact boundaries, and overflow-free u64::MAX ceiling division.
#[test]
fn total_leaf_count_handles_zero_boundary_and_u64_max_without_overflow() {
    // Arrange
    let cases = [
        (CommitmentSchemeId::CtMerkle512_4kV1, 0_u64, 1_u64),
        (CommitmentSchemeId::CtMerkle512_4kV1, 1_u64, 1_u64),
        (CommitmentSchemeId::CtMerkle512_4kV1, 4_096_u64, 1_u64),
        (CommitmentSchemeId::CtMerkle512_4kV1, 4_097_u64, 2_u64),
        (
            CommitmentSchemeId::CtMerkle512_4kV1,
            u64::MAX,
            4_503_599_627_370_496_u64,
        ),
        (CommitmentSchemeId::Blake3Bao1k, 0_u64, 1_u64),
        (CommitmentSchemeId::Blake3Bao1k, 1_024_u64, 1_u64),
        (CommitmentSchemeId::Blake3Bao1k, 1_025_u64, 2_u64),
    ];

    // Act & Assert
    for (scheme, total_bytes, expected_leaves) in cases {
        // Act
        let actual = scheme.total_leaf_count(total_bytes);

        // Assert
        assert_eq!(
            actual, expected_leaves,
            "scheme={scheme:?} len={total_bytes}"
        );
    }
} // total_leaf_count_handles_zero_boundary_and_u64_max_without_overflow

/// Covers: CR-02@v4, BRANCH-EXPECTED-OUTBOARD-BYTES-IN-BOUNDS@v2, BRANCH-EXPECTED-OUTBOARD-BYTES-OVERFLOW@v2
/// Contract: expected_outboard_byte_length computes MERKLE_U64LE_BYTES + (leaves - 1) * parent_node_bytes within MAX_OUTBOARD_PAYLOAD_BYTES and None past it.
/// Arrange: 0-byte, 1-leaf, 2-leaf, exact max admissible leaf count (16,376 leaves), and over-ceiling (16,377 leaves and u64::MAX) lengths.
/// Act: evaluate expected_outboard_byte_length on each total_byte_length.
/// Assert: in-bounds inputs return Some(expected) <= MAX_OUTBOARD_PAYLOAD_BYTES and over-ceiling/overflow inputs return None.
#[test]
fn expected_outboard_byte_length_enforces_exact_preorder_width_and_payload_ceiling() {
    // Arrange
    let ct = CommitmentSchemeId::CtMerkle512_4kV1;
    let max_admissible_len = 16_376_u64 * 4_096_u64;
    let just_over_len = 16_377_u64 * 4_096_u64;

    // Act
    let zero_len = ct.expected_outboard_byte_length(0);
    let one_leaf = ct.expected_outboard_byte_length(4_096);
    let two_leaves = ct.expected_outboard_byte_length(4_097);
    let at_ceiling = ct.expected_outboard_byte_length(max_admissible_len);
    let over_ceiling = ct.expected_outboard_byte_length(just_over_len);
    let u64_max = ct.expected_outboard_byte_length(u64::MAX);

    // Assert
    assert_eq!(zero_len, Some(MERKLE_U64LE_BYTES));
    assert_eq!(one_leaf, Some(MERKLE_U64LE_BYTES));
    assert_eq!(two_leaves, Some(MERKLE_U64LE_BYTES + 128));
    assert_eq!(at_ceiling, Some(2_096_008));
    assert!(at_ceiling.expect("at_ceiling is in bounds") <= MAX_OUTBOARD_PAYLOAD_BYTES);
    assert_eq!(over_ceiling, None);
    assert_eq!(u64_max, None);
} // expected_outboard_byte_length_enforces_exact_preorder_width_and_payload_ceiling

/// Covers: CR-02@v4, BRANCH-EXPECTED-LEAF-BYTES-OUT-OF-BOUNDS, BRANCH-EXPECTED-LEAF-BYTES-ZERO-LENGTH-OBJECT, BRANCH-EXPECTED-LEAF-BYTES-NON-EMPTY-OBJECT@v2
/// Contract: expected_leaf_byte_length returns None out of bounds, Some(0) on leaf 0 of a 0-byte object, and full or tail leaf length otherwise.
/// Arrange: LeafGeometryParams fixtures for 0-byte leaf 0, 0-byte leaf 1, interior full leaf, final tail leaf, and out-of-bounds leaf.
/// Act: evaluate CommitmentSchemeId::expected_leaf_byte_length on each fixture.
/// Assert: outcomes match Some(0), None, Some(4096), Some(1), and None respectively.
#[test]
fn expected_leaf_byte_length_distinguishes_empty_root_full_interior_tail_and_out_of_bounds() {
    // Arrange
    let ct = CommitmentSchemeId::CtMerkle512_4kV1;
    let empty_root = build_leaf_geometry_params(LeafGeometryParamsOverrides {
        total_byte_length: Some(0),
        leaf_index: Some(0),
    });
    let empty_oob = build_leaf_geometry_params(LeafGeometryParamsOverrides {
        total_byte_length: Some(0),
        leaf_index: Some(1),
    });
    let interior = build_leaf_geometry_params(LeafGeometryParamsOverrides {
        total_byte_length: Some(4_097),
        leaf_index: Some(0),
    });
    let final_tail = build_leaf_geometry_params(LeafGeometryParamsOverrides {
        total_byte_length: Some(4_097),
        leaf_index: Some(1),
    });
    let non_empty_oob = build_leaf_geometry_params(LeafGeometryParamsOverrides {
        total_byte_length: Some(4_097),
        leaf_index: Some(2),
    });

    // Act
    let r_empty_root = ct.expected_leaf_byte_length(empty_root);
    let r_empty_oob = ct.expected_leaf_byte_length(empty_oob);
    let r_interior = ct.expected_leaf_byte_length(interior);
    let r_final_tail = ct.expected_leaf_byte_length(final_tail);
    let r_non_empty_oob = ct.expected_leaf_byte_length(non_empty_oob);

    // Assert
    assert_eq!(r_empty_root, Some(0_u32));
    assert_eq!(r_empty_oob, None);
    assert_eq!(r_interior, Some(4_096_u32));
    assert_eq!(r_final_tail, Some(1_u32));
    assert_eq!(r_non_empty_oob, None);
} // expected_leaf_byte_length_distinguishes_empty_root_full_interior_tail_and_out_of_bounds

/// Covers: CR-02@v4, SW-04@v3, BRANCH-SINGLE-LEAF-PATH-OUT-OF-BOUNDS, BRANCH-SINGLE-LEAF-PATH-VALID@v2
/// Contract: expected_single_leaf_path_byte_length counts exact left-balanced Bao ancestors (including 1,160B path for 5,256B 9-level audit packet) and refuses OOB.
/// Arrange: 1-leaf, asymmetric 3-leaf (leaf 0 depth 2 vs leaf 2 depth 1), 512-leaf 9-level 2 MiB tree, and out-of-bounds leaf index.
/// Act: invoke expected_single_leaf_path_byte_length on each LeafGeometryParams fixture.
/// Assert: 1-leaf yields 8B, 3-leaf yields 264B (leaf 0) and 136B (leaf 2), 9-level yields 1,160B (+ 4,096B = 5,256B), and OOB yields None.
#[test]
fn expected_single_leaf_path_byte_length_tracks_left_balanced_bao_depth_and_refuses_oob() {
    // Arrange
    let ct = CommitmentSchemeId::CtMerkle512_4kV1;
    let single = build_leaf_geometry_params(LeafGeometryParamsOverrides {
        total_byte_length: Some(4_096),
        leaf_index: Some(0),
    });
    let three_left = build_leaf_geometry_params(LeafGeometryParamsOverrides {
        total_byte_length: Some(4_096 * 3),
        leaf_index: Some(0),
    });
    let three_right = build_leaf_geometry_params(LeafGeometryParamsOverrides {
        total_byte_length: Some(4_096 * 3),
        leaf_index: Some(2),
    });
    let nine_level = build_leaf_geometry_params(LeafGeometryParamsOverrides {
        total_byte_length: Some(4_096 * 512),
        leaf_index: Some(19),
    });
    let oob = build_leaf_geometry_params(LeafGeometryParamsOverrides {
        total_byte_length: Some(4_096 * 3),
        leaf_index: Some(3),
    });

    // Act
    let single_len = ct.expected_single_leaf_path_byte_length(single);
    let left_len = ct.expected_single_leaf_path_byte_length(three_left);
    let right_len = ct.expected_single_leaf_path_byte_length(three_right);
    let nine_len = ct.expected_single_leaf_path_byte_length(nine_level);
    let oob_len = ct.expected_single_leaf_path_byte_length(oob);

    // Assert
    assert_eq!(single_len, Some(8));
    assert_eq!(left_len, Some(8 + 2 * 128));
    assert_eq!(right_len, Some(8 + 128));
    assert_eq!(nine_len, Some(1_160));
    assert_eq!(1_160 + CT_MERKLE_512_4K_LEAF_BYTES, 5_256);
    assert_eq!(oob_len, None);
} // expected_single_leaf_path_byte_length_tracks_left_balanced_bao_depth_and_refuses_oob

/// Covers: CR-02@v4, BRANCH-SLICE-PROOF-BYTES-INVALID-RANGE@v2, BRANCH-SLICE-PROOF-BYTES-VALID@v2
/// Contract: expected_slice_proof_byte_length computes exact Bao pre-order parent nodes (including 1,416B for 16 KiB in 4 MiB) and refuses inverted, OOB, or >MAX_SLICE_PROOF_BYTES ranges.
/// Arrange: 16 KiB (leaves 0..=3) inside 4 MiB (1024 leaves), inverted range (2..=1), OOB range (0..=1024), and over-ceiling full-tree range (5000 leaves).
/// Act: evaluate expected_slice_proof_byte_length on each SliceGeometryParams fixture.
/// Assert: 16 KiB/4 MiB returns Some(1_416) <= MAX_SLICE_PROOF_BYTES and inverted, OOB, and over-ceiling ranges return None.
#[test]
fn expected_slice_proof_byte_length_computes_exact_1416_byte_piece_proof_and_refuses_invalid_ranges()
 {
    // Arrange
    let ct = CommitmentSchemeId::CtMerkle512_4kV1;
    let piece_16k_in_4m = build_slice_geometry_params(SliceGeometryParamsOverrides {
        total_byte_length: Some(4 * 1_048_576),
        first_leaf_index: Some(0),
        last_leaf_index: Some(3),
    });
    let inverted = build_slice_geometry_params(SliceGeometryParamsOverrides {
        total_byte_length: Some(4 * 1_048_576),
        first_leaf_index: Some(2),
        last_leaf_index: Some(1),
    });
    let oob = build_slice_geometry_params(SliceGeometryParamsOverrides {
        total_byte_length: Some(4 * 1_048_576),
        first_leaf_index: Some(0),
        last_leaf_index: Some(1_024),
    });
    let over_ceiling = build_slice_geometry_params(SliceGeometryParamsOverrides {
        total_byte_length: Some(5_000 * 4_096),
        first_leaf_index: Some(0),
        last_leaf_index: Some(4_999),
    });

    // Act
    let piece_proof = ct.expected_slice_proof_byte_length(piece_16k_in_4m);
    let inverted_proof = ct.expected_slice_proof_byte_length(inverted);
    let oob_proof = ct.expected_slice_proof_byte_length(oob);
    let over_ceiling_proof = ct.expected_slice_proof_byte_length(over_ceiling);

    // Assert
    assert_eq!(piece_proof, Some(1_416));
    assert!(piece_proof.expect("piece_proof is in bounds") <= MAX_SLICE_PROOF_BYTES);
    assert_eq!(inverted_proof, None);
    assert_eq!(oob_proof, None);
    assert_eq!(over_ceiling_proof, None);
} // expected_slice_proof_byte_length_computes_exact_1416_byte_piece_proof_and_refuses_invalid_ranges

/// Covers: EC-02@v3, XA-01@v4, BRANCH-DISCLOSURE-MODE-NAME-AND-WIRE-CODE, BRANCH-DISCLOSURE-MODE-ADMIT-KNOWN, BRANCH-DISCLOSURE-MODE-REFUSE-UNKNOWN-NAME, BRANCH-DISCLOSURE-MODE-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: PlaintextRootDisclosureMode maps Public/Keyed/Absent to distinct spellings and wire codes, admits known values, and refuses unknowns.
/// Arrange: PlaintextRootDisclosureMode::ALL plus unknown name "sealed" and unknown wire codes 0 and 4.
/// Act: evaluate name, wire_code, try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8>.
/// Assert: ALL projects ("public",1), ("keyed",2), ("absent",3), knowns round-trip, and unknowns return UnknownDisclosureMode*.
#[test]
fn plaintext_root_disclosure_mode_projects_admits_and_refuses_names_and_wire_codes() {
    // Arrange
    let all = PlaintextRootDisclosureMode::ALL;

    // Act
    let projected: Vec<(&'static str, u8)> =
        all.iter().map(|m| (m.name(), m.wire_code())).collect();
    let bad_name = PlaintextRootDisclosureMode::try_from_name("sealed");
    let bad_zero = PlaintextRootDisclosureMode::try_from_wire_code(0_u8);
    let bad_four = PlaintextRootDisclosureMode::try_from(4_u8);

    // Assert
    assert_eq!(
        projected,
        vec![("public", 1_u8), ("keyed", 2_u8), ("absent", 3_u8)]
    );
    for mode in all {
        assert_eq!(PlaintextRootDisclosureMode::try_from(mode.name()), Ok(mode));
        assert_eq!(
            PlaintextRootDisclosureMode::try_from(mode.wire_code()),
            Ok(mode)
        );
    }
    assert_eq!(
        bad_name,
        Err(MerkleCommitmentError::UnknownDisclosureModeName {
            unrecognized_name: String::from("sealed"),
        })
    );
    assert_eq!(
        bad_zero,
        Err(MerkleCommitmentError::UnknownDisclosureModeWireCode {
            unrecognized_wire_code: 0_u8,
        })
    );
    assert_eq!(
        bad_four,
        Err(MerkleCommitmentError::UnknownDisclosureModeWireCode {
            unrecognized_wire_code: 4_u8,
        })
    );
} // plaintext_root_disclosure_mode_projects_admits_and_refuses_names_and_wire_codes

/// Covers: XA-01@v4, BRANCH-CODEC-KIND-AND-ROLE-PROJECTION, BRANCH-CODEC-KIND-ADMIT-KNOWN, BRANCH-CODEC-KIND-REFUSE-UNKNOWN-NAME, BRANCH-CODEC-KIND-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: MerkleCodecKind and MerkleObjectRole project distinct spellings and wire codes, and MerkleCodecKind admits knowns and refuses unknowns.
/// Arrange: MerkleCodecKind::ALL, MerkleObjectRole::ALL, and unrecognized codec name "rlp" and wire code 9.
/// Act: project name and wire_code and invoke MerkleCodecKind::try_from_name and try_from_wire_code.
/// Assert: exact projections match canonical spellings/codes, known codecs round-trip, and unknowns return UnknownCodecKind*.
#[test]
fn merkle_codec_kind_and_object_role_project_and_admit_boundary_identifiers() {
    // Arrange
    let codecs = MerkleCodecKind::ALL;
    let roles = MerkleObjectRole::ALL;

    // Act
    let codec_proj: Vec<(&'static str, u8)> =
        codecs.iter().map(|c| (c.name(), c.wire_code())).collect();
    let role_proj: Vec<(&'static str, u8)> =
        roles.iter().map(|r| (r.name(), r.wire_code())).collect();
    let bad_name = MerkleCodecKind::try_from("rlp");
    let bad_code = MerkleCodecKind::try_from_wire_code(9_u8);

    // Assert
    assert_eq!(codec_proj, vec![("field_frame", 1_u8), ("evm_abi", 2_u8)]);
    assert_eq!(
        role_proj,
        vec![
            ("plaintext", 1_u8),
            ("ciphertext", 2_u8),
            ("sidecar", 3_u8),
            ("claim_set", 4_u8),
        ]
    );
    for codec in codecs {
        assert_eq!(MerkleCodecKind::try_from_name(codec.name()), Ok(codec));
        assert_eq!(MerkleCodecKind::try_from(codec.wire_code()), Ok(codec));
    }
    assert_eq!(
        bad_name,
        Err(MerkleCommitmentError::UnknownCodecKindName {
            unrecognized_name: String::from("rlp"),
        })
    );
    assert_eq!(
        bad_code,
        Err(MerkleCommitmentError::UnknownCodecKindWireCode {
            unrecognized_wire_code: 9_u8,
        })
    );
} // merkle_codec_kind_and_object_role_project_and_admit_boundary_identifiers

/// Covers: XA-01@v4, BRANCH-ENCODING-VERSION-PROJECTION@v2, BRANCH-ENCODING-VERSION-ADMIT-KNOWN@v2, BRANCH-ENCODING-VERSION-REFUSE-UNSUPPORTED@v2
/// Contract: MerkleCommitmentEncodingVersion projects ALL=[V1, V2] with ("v1", 1_u8) and ("v2", 2_u8), admits 1_u8 and 2_u8 via try_from_wire_tag and TryFrom<u8>, and refuses 0_u8 and >2_u8.
/// Arrange: MerkleCommitmentEncodingVersion::ALL and wire tags 0_u8, 1_u8, 2_u8, 3_u8, and u8::MAX.
/// Act: project name and wire_tag and evaluate try_from_wire_tag and TryFrom<u8> across all wire tags.
/// Assert: V1 projects ("v1", 1_u8), V2 projects ("v2", 2_u8), 1_u8/2_u8 admit Ok(V1)/Ok(V2), and 0_u8/3_u8/u8::MAX return UnsupportedEncodingVersion.
#[test]
fn merkle_commitment_encoding_version_projects_admits_v1_v2_and_refuses_unsupported_tags() {
    // Arrange
    let all = MerkleCommitmentEncodingVersion::ALL;

    // Act
    let projected: Vec<(&'static str, u8)> = all.iter().map(|v| (v.name(), v.wire_tag())).collect();
    let admit_v1_method = MerkleCommitmentEncodingVersion::try_from_wire_tag(1_u8);
    let admit_v1_trait = MerkleCommitmentEncodingVersion::try_from(1_u8);
    let admit_v2_method = MerkleCommitmentEncodingVersion::try_from_wire_tag(2_u8);
    let admit_v2_trait = MerkleCommitmentEncodingVersion::try_from(2_u8);
    let refuse_zero = MerkleCommitmentEncodingVersion::try_from_wire_tag(0_u8);
    let refuse_three = MerkleCommitmentEncodingVersion::try_from(3_u8);
    let refuse_max = MerkleCommitmentEncodingVersion::try_from_wire_tag(u8::MAX);

    // Assert
    assert_eq!(
        all,
        [
            MerkleCommitmentEncodingVersion::V1,
            MerkleCommitmentEncodingVersion::V2
        ]
    );
    assert_eq!(projected, vec![("v1", 1_u8), ("v2", 2_u8)]);
    assert_eq!(admit_v1_method, Ok(MerkleCommitmentEncodingVersion::V1));
    assert_eq!(admit_v1_trait, Ok(MerkleCommitmentEncodingVersion::V1));
    assert_eq!(admit_v2_method, Ok(MerkleCommitmentEncodingVersion::V2));
    assert_eq!(admit_v2_trait, Ok(MerkleCommitmentEncodingVersion::V2));
    assert_eq!(
        refuse_zero,
        Err(MerkleCommitmentError::UnsupportedEncodingVersion {
            unsupported_wire_tag: 0_u8,
        })
    );
    assert_eq!(
        refuse_three,
        Err(MerkleCommitmentError::UnsupportedEncodingVersion {
            unsupported_wire_tag: 3_u8,
        })
    );
    assert_eq!(
        refuse_max,
        Err(MerkleCommitmentError::UnsupportedEncodingVersion {
            unsupported_wire_tag: u8::MAX,
        })
    );
} // merkle_commitment_encoding_version_projects_admits_v1_v2_and_refuses_unsupported_tags
