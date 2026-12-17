//! Unit tests for [`MerkleOutboardProduct`], [`MerkleVerifiedSliceProduct`], and [`MerkleCustodyChallengeProduct`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use canonical_codec::field_frame::{CanonicalCodecError, EndianBoundaryError};

use super::{
    CommitmentSchemeId, DecodeMerkleOutboardParamsOverrides,
    DecodeMerkleVerifiedSliceParamsOverrides, MAX_OUTBOARD_PAYLOAD_BYTES, MerkleCodecKind,
    MerkleCommitmentError, MerkleOutboardForm, MerkleOutboardProduct,
    MerkleOutboardProductConstructorParamsOverrides, MerkleOutboardViewOverrides,
    MerkleRootConstructorParamsOverrides, MerkleVerifiedSliceForm, MerkleVerifiedSliceProduct,
    MerkleVerifiedSliceProductConstructorParamsOverrides, MerkleVerifiedSliceViewOverrides,
    PlaintextRootDisclosureMode, build_decode_merkle_outboard_params,
    build_decode_merkle_verified_slice_params, build_merkle_outboard_product,
    build_merkle_outboard_product_constructor_params, build_merkle_outboard_view,
    build_merkle_root, build_merkle_verified_slice_product,
    build_merkle_verified_slice_product_constructor_params, build_merkle_verified_slice_view,
};

/// Covers: CR-02@v3, EC-02@v2, BRANCH-OUTBOARD-PRODUCT-VALIDATION-REFUSAL@v2
/// Contract: MerkleOutboardProduct::try_new refuses Option C1 non-CtMerkle512 Public scheme, view mismatch, <8B short header, prefix mismatch, >MAX_OUTBOARD_PAYLOAD_BYTES, and wrong outboard length.
/// Arrange: Blake3Bao1k Public outboard, disclosure mismatch, 3-byte short header, wrong u64le prefix, 16,377-leaf over-ceiling length, and wrong byte length.
/// Act: invoke MerkleOutboardProduct::try_new on each invalid fixture.
/// Assert: exact errors match PublicPlaintextRequiresCtMerkle512, ViewDoesNotMatchForm, EndianBoundary, OutboardLengthPrefixMismatch, OutboardExceedsMaxPayloadBytes, and OutboardByteLengthMismatch.
#[test]
fn merkle_outboard_product_try_new_refuses_invalid_option_c1_prefix_ceiling_and_length() {
    // Arrange
    let pub_form = MerkleOutboardForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let bao_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        bytes: None,
    });
    let bad_c1 = build_merkle_outboard_product_constructor_params(
        MerkleOutboardProductConstructorParamsOverrides {
            form: Some(pub_form),
            view: Some(build_merkle_outboard_view(MerkleOutboardViewOverrides {
                scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
                root: Some(bao_root),
                ..Default::default()
            })),
        },
    );
    let bad_disc = build_merkle_outboard_product_constructor_params(
        MerkleOutboardProductConstructorParamsOverrides {
            form: Some(pub_form),
            view: Some(build_merkle_outboard_view(MerkleOutboardViewOverrides {
                disclosure_mode: Some(None),
                ..Default::default()
            })),
        },
    );
    let mut wrong_prefix_bytes = vec![0x11_u8; 8 + 128];
    wrong_prefix_bytes[..8].copy_from_slice(&4_096_u64.to_le_bytes());
    let bad_prefix = build_merkle_outboard_product_constructor_params(
        MerkleOutboardProductConstructorParamsOverrides {
            form: Some(pub_form),
            view: Some(build_merkle_outboard_view(MerkleOutboardViewOverrides {
                total_byte_length: Some(8_192),
                outboard_bytes: Some(wrong_prefix_bytes),
                ..Default::default()
            })),
        },
    );
    let over_total = 16_377_u64 * 4_096_u64;
    let bad_ceiling = build_merkle_outboard_product_constructor_params(
        MerkleOutboardProductConstructorParamsOverrides {
            form: Some(pub_form),
            view: Some(build_merkle_outboard_view(MerkleOutboardViewOverrides {
                total_byte_length: Some(over_total),
                outboard_bytes: Some(over_total.to_le_bytes().to_vec()),
                ..Default::default()
            })),
        },
    );
    let bad_len = build_merkle_outboard_product_constructor_params(
        MerkleOutboardProductConstructorParamsOverrides {
            form: Some(pub_form),
            view: Some(build_merkle_outboard_view(MerkleOutboardViewOverrides {
                total_byte_length: Some(8_192),
                outboard_bytes: Some(8_192_u64.to_le_bytes().to_vec()),
                ..Default::default()
            })),
        },
    );

    let short_header = build_merkle_outboard_product_constructor_params(
        MerkleOutboardProductConstructorParamsOverrides {
            form: Some(pub_form),
            view: Some(build_merkle_outboard_view(MerkleOutboardViewOverrides {
                total_byte_length: Some(8_192),
                outboard_bytes: Some(vec![0x11_u8; 3]),
                ..Default::default()
            })),
        },
    );

    // Act
    let r_c1 = MerkleOutboardProduct::try_new(bad_c1);
    let r_disc = MerkleOutboardProduct::try_new(bad_disc);
    let r_short = MerkleOutboardProduct::try_new(short_header);
    let r_prefix = MerkleOutboardProduct::try_new(bad_prefix);
    let r_ceiling = MerkleOutboardProduct::try_new(bad_ceiling);
    let r_len = MerkleOutboardProduct::try_new(bad_len);

    // Assert
    assert_eq!(
        r_c1,
        Err(MerkleCommitmentError::PublicPlaintextRequiresCtMerkle512 {
            actual_scheme_id: CommitmentSchemeId::Blake3Bao1k,
        })
    );
    assert_eq!(r_disc, Err(MerkleCommitmentError::ViewDoesNotMatchForm));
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
        Err(MerkleCommitmentError::OutboardLengthPrefixMismatch {
            declared_total_bytes: 8_192,
            prefix_total_bytes: 4_096,
        })
    );
    assert_eq!(
        r_ceiling,
        Err(MerkleCommitmentError::OutboardExceedsMaxPayloadBytes {
            max_payload_bytes: MAX_OUTBOARD_PAYLOAD_BYTES,
            required_payload_bytes: 8 + 16_376 * 128,
        })
    );
    assert_eq!(
        r_len,
        Err(MerkleCommitmentError::OutboardByteLengthMismatch {
            expected_bytes: 136,
            actual_bytes: 8,
        })
    );
} // merkle_outboard_product_try_new_refuses_invalid_option_c1_prefix_ceiling_and_length

/// Covers: CR-02@v3, EC-02@v2, XA-01@v3, BRANCH-OUTBOARD-PRODUCT-ENCODE-SUCCESS@v2, BRANCH-OUTBOARD-PRODUCT-DECODE-SUCCESS@v2, BRANCH-OUTBOARD-PRODUCT-DECODE-EMPTY-ENCODING, BRANCH-OUTBOARD-PRODUCT-DECODE-UNSUPPORTED-VERSION, BRANCH-OUTBOARD-PRODUCT-DECODE-FORM-OR-CODEC-REFUSAL@v2
/// Contract: MerkleOutboardProduct round-trips all 14 closed forms (including 0-byte objects) and refuses mismatched forms, empty encodings, unsupported versions, and corrupt V1 wire bytes.
/// Arrange: valid outboard products across all 14 MerkleOutboardForm::ALL variants plus mismatched form, empty, unsupported-version, and V1-prefixed truncated wrappers.
/// Act: encode and decode each valid product, decode with wrong form, and decode empty, unsupported-version, and truncated wrappers.
/// Assert: all 14 forms round-trip identically, wrong form returns FormDescriptorMismatch, empty returns EmptyCanonicalEncoding, bad version returns UnsupportedEncodingVersion, and truncated wire returns CanonicalCodec.
#[test]
fn merkle_outboard_product_round_trips_all_forms_and_refuses_form_or_codec_errors() {
    // Arrange
    let forms = MerkleOutboardForm::ALL;
    let first = forms[0];
    let second = forms[1];
    let empty_wrapper = MerkleOutboardProduct {
        form: first,
        canonical_bytes: Vec::new(),
    };
    let bad_version = MerkleOutboardProduct {
        form: first,
        canonical_bytes: vec![9_u8, 0xAA_u8],
    };
    let truncated = MerkleOutboardProduct {
        form: first,
        canonical_bytes: vec![1_u8, 0x00_u8],
    };

    // Act & Assert
    for (idx, form) in forms.into_iter().enumerate() {
        // Arrange
        let total = if idx % 2 == 0 { 0_u64 } else { 8_192_u64 };
        let params = build_merkle_outboard_product_constructor_params(
            MerkleOutboardProductConstructorParamsOverrides {
                form: Some(form),
                view: Some(build_merkle_outboard_view(MerkleOutboardViewOverrides {
                    scheme_id: Some(form.scheme_id()),
                    disclosure_mode: Some(form.disclosure_mode()),
                    total_byte_length: Some(total),
                    ..Default::default()
                })),
            },
        );

        // Act
        let product = MerkleOutboardProduct::try_new(params.clone()).expect("outboard encodes");
        let decoded = product
            .decode_receipt(build_decode_merkle_outboard_params(
                DecodeMerkleOutboardParamsOverrides {
                    accepted_form: Some(form),
                },
            ))
            .expect("outboard decodes");

        // Assert
        assert_eq!(product.form(), form);
        assert_eq!(decoded.view, params.view);
    }

    // Act
    let form_err = build_merkle_outboard_product(MerkleOutboardProductConstructorParamsOverrides {
        form: Some(first),
        view: None,
    })
    .decode_receipt(build_decode_merkle_outboard_params(
        DecodeMerkleOutboardParamsOverrides {
            accepted_form: Some(second),
        },
    ));
    let empty_err = empty_wrapper.decode_receipt(build_decode_merkle_outboard_params(
        DecodeMerkleOutboardParamsOverrides {
            accepted_form: Some(first),
        },
    ));
    let ver_err = bad_version.decode_receipt(build_decode_merkle_outboard_params(
        DecodeMerkleOutboardParamsOverrides {
            accepted_form: Some(first),
        },
    ));
    let codec_err = truncated.decode_receipt(build_decode_merkle_outboard_params(
        DecodeMerkleOutboardParamsOverrides {
            accepted_form: Some(first),
        },
    ));

    // Assert
    assert_eq!(form_err, Err(MerkleCommitmentError::FormDescriptorMismatch));
    assert_eq!(
        empty_err,
        Err(MerkleCommitmentError::EmptyCanonicalEncoding)
    );
    assert_eq!(
        ver_err,
        Err(MerkleCommitmentError::UnsupportedEncodingVersion {
            unsupported_wire_tag: 9_u8,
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
} // merkle_outboard_product_round_trips_all_forms_and_refuses_form_or_codec_errors

/// Covers: CR-02@v3, EC-02@v2, BRANCH-SLICE-PRODUCT-VALIDATION-REFUSAL@v2
/// Contract: MerkleVerifiedSliceProduct::try_new refuses Option C1 violations, OOB ranges, leaf geometry mismatch, pre-EOF final-leaf mismatch, <8B proof header, and proof prefix/length errors.
/// Arrange: seven invalid slice constructor fixtures targeting each distinct slice refusal variant.
/// Act: invoke MerkleVerifiedSliceProduct::try_new on each fixture.
/// Assert: exact errors match PublicPlaintextRequiresCtMerkle512, SliceRangeOutOfBounds, SliceLeafGeometryMismatch, SliceFinalLeafLengthMismatch, EndianBoundary, SliceProofLengthPrefixMismatch, and SliceProofByteLengthMismatch.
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

    // Act
    let r_c1 = MerkleVerifiedSliceProduct::try_new(bad_c1);
    let r_range = MerkleVerifiedSliceProduct::try_new(bad_range);
    let r_geom = MerkleVerifiedSliceProduct::try_new(bad_geom);
    let r_final = MerkleVerifiedSliceProduct::try_new(bad_final);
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

/// Covers: CR-02@v3, EC-02@v2, XA-01@v3, BRANCH-SLICE-PRODUCT-ENCODE-SUCCESS@v2, BRANCH-SLICE-PRODUCT-DECODE-SUCCESS@v2, BRANCH-SLICE-PRODUCT-DECODE-EMPTY-ENCODING, BRANCH-SLICE-PRODUCT-DECODE-UNSUPPORTED-VERSION, BRANCH-SLICE-PRODUCT-DECODE-FORM-OR-CODEC-REFUSAL@v2
/// Contract: MerkleVerifiedSliceProduct round-trips all 14 closed forms (including 0-byte root-leaf and 1,416B 16 KiB/4 MiB proofs) and refuses form, empty, unsupported-version, and codec mismatches.
/// Arrange: valid slices across all 14 forms, a 16 KiB slice in a 4 MiB CtMerkle512_4kV1 object, and empty, unsupported-version, and V1-prefixed truncated slice wrappers.
/// Act: encode and decode each valid slice, inspect 16 KiB/4 MiB proof_bytes.len(), and decode form-mismatched, empty, unsupported-version, and truncated wrappers.
/// Assert: all 14 forms round-trip, 16 KiB/4 MiB slice has 1,416B proof, and refusals return FormDescriptorMismatch, EmptyCanonicalEncoding, UnsupportedEncodingVersion, and CanonicalCodec.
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
    let empty_wrapper = MerkleVerifiedSliceProduct {
        form: forms[0],
        canonical_bytes: Vec::new(),
    };
    let bad_version = MerkleVerifiedSliceProduct {
        form: forms[0],
        canonical_bytes: vec![0_u8, 0xAA_u8],
    };
    let truncated = MerkleVerifiedSliceProduct {
        form: forms[0],
        canonical_bytes: vec![1_u8, 0x00_u8],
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
    let codec_err = truncated.decode_receipt(build_decode_merkle_verified_slice_params(
        DecodeMerkleVerifiedSliceParamsOverrides {
            accepted_form: Some(forms[0]),
        },
    ));

    // Assert
    assert_eq!(piece_decoded.view.proof_bytes.len(), 1_416);
    assert_eq!(piece_decoded.view, piece_params.view);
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
        codec_err,
        Err(MerkleCommitmentError::CanonicalCodec(
            CanonicalCodecError::TruncatedHeader {
                needed_bytes: 2,
                actual_bytes: 1,
            }
        ))
    );
} // merkle_verified_slice_product_round_trips_all_forms_including_1416_byte_proof
