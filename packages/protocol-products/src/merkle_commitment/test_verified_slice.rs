//! Unit tests for [`MerkleVerifiedSliceProduct`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use canonical_codec::field_frame::{CanonicalCodecError, EndianBoundaryError, FieldValue};

use super::codec_framing::{encode_versioned_canonical_frame, slice_v1_frame_schema};
use super::{
    CommitmentSchemeId, DecodeMerkleVerifiedSliceParamsOverrides, MerkleCodecKind,
    MerkleCommitmentEncodingVersion, MerkleCommitmentError, MerkleRootConstructorParamsOverrides,
    MerkleVerifiedSliceForm, MerkleVerifiedSliceProduct,
    MerkleVerifiedSliceProductConstructorParamsOverrides, MerkleVerifiedSliceViewOverrides,
    PlaintextRootDisclosureMode, build_decode_merkle_verified_slice_params, build_merkle_root,
    build_merkle_verified_slice_product, build_merkle_verified_slice_product_constructor_params,
    build_merkle_verified_slice_view,
};

/// Covers: CR-02@v4, EC-02@v3, BRANCH-SLICE-PRODUCT-VALIDATION-REFUSAL@v3
/// Contract: MerkleVerifiedSliceProduct::try_new refuses Option C1 violations, OOB ranges, leaf geometry mismatch, pre-EOF final-leaf mismatch, boundary-leaf witness length mismatch, <8B proof header, and proof prefix/length errors.
/// Arrange: eight invalid slice constructor fixtures targeting each distinct slice refusal variant including SliceBoundaryWitnessLengthMismatch.
/// Act: invoke MerkleVerifiedSliceProduct::try_new on each fixture.
/// Assert: exact errors match PublicPlaintextRequiresCtMerkle512, SliceRangeOutOfBounds, SliceLeafGeometryMismatch, SliceFinalLeafLengthMismatch, SliceBoundaryWitnessLengthMismatch, EndianBoundary, SliceProofLengthPrefixMismatch, and SliceProofByteLengthMismatch.
#[test]
fn merkle_verified_slice_product_try_new_refuses_range_geometry_final_leaf_and_proof_mismatches() {
    // Arrange
    let pub_form = MerkleVerifiedSliceForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let bao_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        bytes: None,
    });
    let bad_c1 = build_merkle_verified_slice_product_constructor_params(
        MerkleVerifiedSliceProductConstructorParamsOverrides {
            form: Some(pub_form),
            view: Some(build_merkle_verified_slice_view(
                MerkleVerifiedSliceViewOverrides {
                    scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
                    root: Some(bao_root),
                    ..Default::default()
                },
            )),
        },
    );
    let bad_range = build_merkle_verified_slice_product_constructor_params(
        MerkleVerifiedSliceProductConstructorParamsOverrides {
            form: Some(pub_form),
            view: Some(build_merkle_verified_slice_view(
                MerkleVerifiedSliceViewOverrides {
                    total_byte_length: Some(4_096),
                    slice_start: Some(4_096),
                    slice_bytes: Some(vec![0x11_u8; 16]),
                    ..Default::default()
                },
            )),
        },
    );
    let bad_geom = build_merkle_verified_slice_product_constructor_params(
        MerkleVerifiedSliceProductConstructorParamsOverrides {
            form: Some(pub_form),
            view: Some(build_merkle_verified_slice_view(
                MerkleVerifiedSliceViewOverrides {
                    total_byte_length: Some(8_192),
                    slice_start: Some(0),
                    slice_bytes: Some(vec![0x11_u8; 4_096]),
                    spanned_leaf_count: Some(2),
                    ..Default::default()
                },
            )),
        },
    );
    let bad_final = build_merkle_verified_slice_product_constructor_params(
        MerkleVerifiedSliceProductConstructorParamsOverrides {
            form: Some(pub_form),
            view: Some(build_merkle_verified_slice_view(
                MerkleVerifiedSliceViewOverrides {
                    total_byte_length: Some(4_097),
                    slice_start: Some(4_096),
                    slice_bytes: Some(vec![0x11_u8; 1]),
                    final_leaf_byte_length: Some(4_096),
                    ..Default::default()
                },
            )),
        },
    );
    let mut bad_prefix_proof = vec![0x33_u8; 8 + 128];
    bad_prefix_proof[..8].copy_from_slice(&9_999_u64.to_le_bytes());
    let bad_prefix = build_merkle_verified_slice_product_constructor_params(
        MerkleVerifiedSliceProductConstructorParamsOverrides {
            form: Some(pub_form),
            view: Some(build_merkle_verified_slice_view(
                MerkleVerifiedSliceViewOverrides {
                    total_byte_length: Some(8_192),
                    slice_start: Some(0),
                    slice_bytes: Some(vec![0x11_u8; 4_096]),
                    proof_bytes: Some(bad_prefix_proof),
                    ..Default::default()
                },
            )),
        },
    );
    let bad_proof_len = build_merkle_verified_slice_product_constructor_params(
        MerkleVerifiedSliceProductConstructorParamsOverrides {
            form: Some(pub_form),
            view: Some(build_merkle_verified_slice_view(
                MerkleVerifiedSliceViewOverrides {
                    total_byte_length: Some(8_192),
                    slice_start: Some(0),
                    slice_bytes: Some(vec![0x11_u8; 4_096]),
                    proof_bytes: Some(8_192_u64.to_le_bytes().to_vec()),
                    ..Default::default()
                },
            )),
        },
    );

    let short_proof = build_merkle_verified_slice_product_constructor_params(
        MerkleVerifiedSliceProductConstructorParamsOverrides {
            form: Some(pub_form),
            view: Some(build_merkle_verified_slice_view(
                MerkleVerifiedSliceViewOverrides {
                    total_byte_length: Some(8_192),
                    slice_start: Some(0),
                    slice_bytes: Some(vec![0x11_u8; 4_096]),
                    proof_bytes: Some(vec![0x33_u8; 3]),
                    ..Default::default()
                },
            )),
        },
    );
    let bad_witness = build_merkle_verified_slice_product_constructor_params(
        MerkleVerifiedSliceProductConstructorParamsOverrides {
            form: Some(pub_form),
            view: Some(build_merkle_verified_slice_view(
                MerkleVerifiedSliceViewOverrides {
                    total_byte_length: Some(8_192),
                    slice_start: Some(17),
                    slice_bytes: Some(vec![0x11_u8; 4_096]),
                    leading_leaf_prefix_bytes: Some(Vec::new()),
                    trailing_leaf_suffix_bytes: Some(Vec::new()),
                    ..Default::default()
                },
            )),
        },
    );

    // Act
    let r_c1 = MerkleVerifiedSliceProduct::try_new(bad_c1);
    let r_range = MerkleVerifiedSliceProduct::try_new(bad_range);
    let r_geom = MerkleVerifiedSliceProduct::try_new(bad_geom);
    let r_final = MerkleVerifiedSliceProduct::try_new(bad_final);
    let r_witness = MerkleVerifiedSliceProduct::try_new(bad_witness);
    let r_short = MerkleVerifiedSliceProduct::try_new(short_proof);
    let r_prefix = MerkleVerifiedSliceProduct::try_new(bad_prefix);
    let r_proof_len = MerkleVerifiedSliceProduct::try_new(bad_proof_len);

    // Assert
    assert_eq!(
        r_c1,
        Err(MerkleCommitmentError::PublicPlaintextRequiresCtMerkle512 {
            actual_scheme_id: CommitmentSchemeId::Blake3Bao1k,
        })
    );
    assert_eq!(
        r_range,
        Err(MerkleCommitmentError::SliceRangeOutOfBounds {
            total_byte_length: 4_096,
            slice_start: 4_096,
            slice_byte_length: 16,
        })
    );
    assert_eq!(
        r_geom,
        Err(MerkleCommitmentError::SliceLeafGeometryMismatch {
            expected_first_leaf_index: 0,
            actual_first_leaf_index: 0,
            expected_spanned_leaves: 1,
            actual_spanned_leaves: 2,
        })
    );
    assert_eq!(
        r_final,
        Err(MerkleCommitmentError::SliceFinalLeafLengthMismatch {
            expected_final_leaf_bytes: 1,
            actual_final_leaf_bytes: 4_096,
        })
    );
    assert_eq!(
        r_witness,
        Err(MerkleCommitmentError::SliceBoundaryWitnessLengthMismatch {
            expected_leading_prefix_bytes: 17,
            actual_leading_prefix_bytes: 0,
            expected_trailing_suffix_bytes: 4_079,
            actual_trailing_suffix_bytes: 0,
        })
    );
    assert_eq!(
        r_short,
        Err(MerkleCommitmentError::EndianBoundary(
            EndianBoundaryError::WrongByteWidth {
                expected_bytes: 8,
                actual_bytes: 3,
            }
        ))
    );
    assert_eq!(
        r_prefix,
        Err(MerkleCommitmentError::SliceProofLengthPrefixMismatch {
            declared_total_bytes: 8_192,
            prefix_total_bytes: 9_999,
        })
    );
    assert_eq!(
        r_proof_len,
        Err(MerkleCommitmentError::SliceProofByteLengthMismatch {
            expected_proof_bytes: 136,
            actual_proof_bytes: 8,
        })
    );
} // merkle_verified_slice_product_try_new_refuses_range_geometry_final_leaf_and_proof_mismatches

/// Covers: CR-02@v4, EC-02@v3, XA-01@v4, BRANCH-SLICE-PRODUCT-ENCODE-SUCCESS@v3, BRANCH-SLICE-PRODUCT-DECODE-SUCCESS@v3, BRANCH-SLICE-PRODUCT-DECODE-EMPTY-ENCODING, BRANCH-SLICE-PRODUCT-DECODE-UNSUPPORTED-VERSION@v2, BRANCH-SLICE-PRODUCT-DECODE-FORM-OR-CODEC-REFUSAL@v3
/// Contract: MerkleVerifiedSliceProduct round-trips V2 frames across all 14 closed forms (including 0-byte root-leaf, non-leaf-aligned slices with boundary witnesses, and 1,416B 16 KiB/4 MiB proofs), decodes legacy V1 leaf-aligned slices, and refuses non-leaf-aligned V1 slices, form, empty, unsupported-version (0 and 3), and codec mismatches.
/// Arrange: valid V2 slices across all 14 forms, a non-leaf-aligned V2 slice, a 16 KiB slice in a 4 MiB CtMerkle512_4kV1 object, legacy V1 leaf-aligned and non-leaf-aligned frames, and empty, unsupported-version (wire tags 0 and 3), and V2-prefixed truncated slice wrappers.
/// Act: encode and decode valid V2 slices, decode legacy V1 slices, inspect 16 KiB/4 MiB proof_bytes.len(), and decode form-mismatched, empty, unsupported-version, and truncated wrappers.
/// Assert: all 14 forms and non-leaf-aligned V2 slice round-trip, V1 leaf-aligned decodes with empty witnesses, V1 non-leaf-aligned refuses with SliceBoundaryWitnessLengthMismatch, 16 KiB/4 MiB slice has 1,416B proof, and refusals return FormDescriptorMismatch, EmptyCanonicalEncoding, UnsupportedEncodingVersion (0 and 3), and CanonicalCodec.
#[test]
fn merkle_verified_slice_product_round_trips_all_forms_including_1416_byte_proof() {
    // Arrange
    let forms = MerkleVerifiedSliceForm::ALL;
    let piece_form = MerkleVerifiedSliceForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::EvmAbi,
    };
    let piece_params = build_merkle_verified_slice_product_constructor_params(
        MerkleVerifiedSliceProductConstructorParamsOverrides {
            form: Some(piece_form),
            view: Some(build_merkle_verified_slice_view(
                MerkleVerifiedSliceViewOverrides {
                    scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                    disclosure_mode: Some(Some(PlaintextRootDisclosureMode::Public)),
                    total_byte_length: Some(4 * 1_048_576),
                    slice_start: Some(0),
                    slice_bytes: Some(vec![0x7E_u8; 16_384]),
                    ..Default::default()
                },
            )),
        },
    );
    let non_aligned_params = build_merkle_verified_slice_product_constructor_params(
        MerkleVerifiedSliceProductConstructorParamsOverrides {
            form: Some(forms[0]),
            view: Some(build_merkle_verified_slice_view(
                MerkleVerifiedSliceViewOverrides {
                    scheme_id: Some(forms[0].scheme_id()),
                    disclosure_mode: Some(forms[0].disclosure_mode()),
                    total_byte_length: Some(8_200),
                    slice_start: Some(17),
                    slice_bytes: Some(vec![0x5C_u8; 4_096]),
                    ..Default::default()
                },
            )),
        },
    );
    let v1_aligned_view = build_merkle_verified_slice_view(MerkleVerifiedSliceViewOverrides {
        scheme_id: Some(forms[0].scheme_id()),
        disclosure_mode: Some(forms[0].disclosure_mode()),
        total_byte_length: Some(8_192),
        slice_start: Some(0),
        slice_bytes: Some(vec![0x22_u8; 4_096]),
        ..Default::default()
    });
    let v1_aligned_bytes = encode_versioned_canonical_frame(
        MerkleCommitmentEncodingVersion::V1,
        forms[0].codec_kind(),
        slice_v1_frame_schema().expect("v1 slice schema valid"),
        vec![
            FieldValue::Uint8(forms[0].role().wire_code()),
            FieldValue::Uint8(forms[0].scheme_id().wire_code()),
            FieldValue::Uint8(
                forms[0]
                    .disclosure_mode()
                    .map_or(0_u8, PlaintextRootDisclosureMode::wire_code),
            ),
            FieldValue::Bytes64(v1_aligned_view.root.to_bytes()),
            FieldValue::Uint64(v1_aligned_view.total_byte_length),
            FieldValue::Uint64(v1_aligned_view.slice_start),
            FieldValue::Uint64(v1_aligned_view.first_leaf_index),
            FieldValue::Uint32(v1_aligned_view.spanned_leaf_count),
            FieldValue::Uint32(v1_aligned_view.final_leaf_byte_length),
            FieldValue::Bytes(v1_aligned_view.proof_bytes.clone()),
            FieldValue::Bytes(v1_aligned_view.slice_bytes.clone()),
        ],
    )
    .expect("v1 aligned encodes");
    let v1_aligned_wrapper = MerkleVerifiedSliceProduct {
        form: forms[0],
        canonical_bytes: v1_aligned_bytes,
    };
    let v1_non_aligned_bytes = encode_versioned_canonical_frame(
        MerkleCommitmentEncodingVersion::V1,
        forms[0].codec_kind(),
        slice_v1_frame_schema().expect("v1 slice schema valid"),
        vec![
            FieldValue::Uint8(forms[0].role().wire_code()),
            FieldValue::Uint8(forms[0].scheme_id().wire_code()),
            FieldValue::Uint8(
                forms[0]
                    .disclosure_mode()
                    .map_or(0_u8, PlaintextRootDisclosureMode::wire_code),
            ),
            FieldValue::Bytes64(v1_aligned_view.root.to_bytes()),
            FieldValue::Uint64(8_192),
            FieldValue::Uint64(1),
            FieldValue::Uint64(0),
            FieldValue::Uint32(1),
            FieldValue::Uint32(4_096),
            FieldValue::Bytes(v1_aligned_view.proof_bytes.clone()),
            FieldValue::Bytes(vec![0x22_u8; 4_095]),
        ],
    )
    .expect("v1 non-aligned encodes");
    let v1_non_aligned_wrapper = MerkleVerifiedSliceProduct {
        form: forms[0],
        canonical_bytes: v1_non_aligned_bytes,
    };
    let empty_wrapper = MerkleVerifiedSliceProduct {
        form: forms[0],
        canonical_bytes: Vec::new(),
    };
    let bad_version = MerkleVerifiedSliceProduct {
        form: forms[0],
        canonical_bytes: vec![0_u8, 0xAA_u8],
    };
    let bad_v3_version = MerkleVerifiedSliceProduct {
        form: forms[0],
        canonical_bytes: vec![3_u8, 0xAA_u8],
    };
    let truncated = MerkleVerifiedSliceProduct {
        form: forms[0],
        canonical_bytes: vec![2_u8, 0x00_u8],
    };

    // Act & Assert
    for (idx, form) in forms.into_iter().enumerate() {
        // Arrange
        let total = if idx == 0 { 0_u64 } else { 8_192_u64 };
        let params = build_merkle_verified_slice_product_constructor_params(
            MerkleVerifiedSliceProductConstructorParamsOverrides {
                form: Some(form),
                view: Some(build_merkle_verified_slice_view(
                    MerkleVerifiedSliceViewOverrides {
                        scheme_id: Some(form.scheme_id()),
                        disclosure_mode: Some(form.disclosure_mode()),
                        total_byte_length: Some(total),
                        ..Default::default()
                    },
                )),
            },
        );

        // Act
        let product = MerkleVerifiedSliceProduct::try_new(params.clone()).expect("slice encodes");
        let decoded = product
            .decode_receipt(build_decode_merkle_verified_slice_params(
                DecodeMerkleVerifiedSliceParamsOverrides {
                    accepted_form: Some(form),
                },
            ))
            .expect("slice decodes");

        // Assert
        assert_eq!(product.form(), form);
        assert_eq!(decoded.view, params.view);
    }

    // Act
    let piece_product =
        MerkleVerifiedSliceProduct::try_new(piece_params.clone()).expect("16 KiB slice encodes");
    let piece_decoded = piece_product
        .decode_receipt(build_decode_merkle_verified_slice_params(
            DecodeMerkleVerifiedSliceParamsOverrides {
                accepted_form: Some(piece_form),
            },
        ))
        .expect("16 KiB slice decodes");
    let non_aligned_product = MerkleVerifiedSliceProduct::try_new(non_aligned_params.clone())
        .expect("non-leaf-aligned V2 slice encodes");
    let non_aligned_decoded = non_aligned_product
        .decode_receipt(build_decode_merkle_verified_slice_params(
            DecodeMerkleVerifiedSliceParamsOverrides {
                accepted_form: Some(forms[0]),
            },
        ))
        .expect("non-leaf-aligned V2 slice decodes");
    let v1_aligned_decoded = v1_aligned_wrapper
        .decode_receipt(build_decode_merkle_verified_slice_params(
            DecodeMerkleVerifiedSliceParamsOverrides {
                accepted_form: Some(forms[0]),
            },
        ))
        .expect("legacy V1 leaf-aligned slice decodes");
    let v1_non_aligned_err = v1_non_aligned_wrapper.decode_receipt(
        build_decode_merkle_verified_slice_params(DecodeMerkleVerifiedSliceParamsOverrides {
            accepted_form: Some(forms[0]),
        }),
    );
    let form_err =
        build_merkle_verified_slice_product(MerkleVerifiedSliceProductConstructorParamsOverrides {
            form: Some(forms[0]),
            view: None,
        })
        .decode_receipt(build_decode_merkle_verified_slice_params(
            DecodeMerkleVerifiedSliceParamsOverrides {
                accepted_form: Some(forms[1]),
            },
        ));
    let empty_err = empty_wrapper.decode_receipt(build_decode_merkle_verified_slice_params(
        DecodeMerkleVerifiedSliceParamsOverrides {
            accepted_form: Some(forms[0]),
        },
    ));
    let ver_err = bad_version.decode_receipt(build_decode_merkle_verified_slice_params(
        DecodeMerkleVerifiedSliceParamsOverrides {
            accepted_form: Some(forms[0]),
        },
    ));
    let v3_ver_err = bad_v3_version.decode_receipt(build_decode_merkle_verified_slice_params(
        DecodeMerkleVerifiedSliceParamsOverrides {
            accepted_form: Some(forms[0]),
        },
    ));
    let codec_err = truncated.decode_receipt(build_decode_merkle_verified_slice_params(
        DecodeMerkleVerifiedSliceParamsOverrides {
            accepted_form: Some(forms[0]),
        },
    ));

    // Assert
    assert_eq!(piece_decoded.view.proof_bytes.len(), 1_416);
    assert_eq!(piece_decoded.view, piece_params.view);
    assert_eq!(non_aligned_decoded.view, non_aligned_params.view);
    assert_eq!(non_aligned_decoded.view.leading_leaf_prefix_bytes.len(), 17);
    assert_eq!(
        non_aligned_decoded.view.trailing_leaf_suffix_bytes.len(),
        4_079
    );
    assert_eq!(v1_aligned_decoded.view, v1_aligned_view);
    assert!(v1_aligned_decoded.view.leading_leaf_prefix_bytes.is_empty());
    assert!(
        v1_aligned_decoded
            .view
            .trailing_leaf_suffix_bytes
            .is_empty()
    );
    assert_eq!(
        v1_non_aligned_err,
        Err(MerkleCommitmentError::SliceBoundaryWitnessLengthMismatch {
            expected_leading_prefix_bytes: 1,
            actual_leading_prefix_bytes: 0,
            expected_trailing_suffix_bytes: 0,
            actual_trailing_suffix_bytes: 0,
        })
    );
    assert_eq!(form_err, Err(MerkleCommitmentError::FormDescriptorMismatch));
    assert_eq!(
        empty_err,
        Err(MerkleCommitmentError::EmptyCanonicalEncoding)
    );
    assert_eq!(
        ver_err,
        Err(MerkleCommitmentError::UnsupportedEncodingVersion {
            unsupported_wire_tag: 0_u8,
        })
    );
    assert_eq!(
        v3_ver_err,
        Err(MerkleCommitmentError::UnsupportedEncodingVersion {
            unsupported_wire_tag: 3_u8,
        })
    );
    assert_eq!(
        codec_err,
        Err(MerkleCommitmentError::CanonicalCodec(
            CanonicalCodecError::TruncatedHeader {
                needed_bytes: 2,
                actual_bytes: 1,
            }
        ))
    );
} // merkle_verified_slice_product_round_trips_all_forms_including_1416_byte_proof
