//! Unit tests for [`MerkleOutboardProduct`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use canonical_codec::field_frame::{CanonicalCodecError, EndianBoundaryError};

use super::{
    CommitmentSchemeId, DecodeMerkleOutboardParamsOverrides, MAX_OUTBOARD_PAYLOAD_BYTES,
    MerkleCodecKind, MerkleCommitmentError, MerkleOutboardForm, MerkleOutboardProduct,
    MerkleOutboardProductConstructorParamsOverrides, MerkleOutboardViewOverrides,
    MerkleRootConstructorParamsOverrides, build_decode_merkle_outboard_params,
    build_merkle_outboard_product, build_merkle_outboard_product_constructor_params,
    build_merkle_outboard_view, build_merkle_root,
};

/// Covers: CR-02@v4, EC-02@v3, BRANCH-OUTBOARD-PRODUCT-VALIDATION-REFUSAL@v2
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

/// Covers: CR-02@v4, EC-02@v3, XA-01@v4, BRANCH-OUTBOARD-PRODUCT-ENCODE-SUCCESS@v2, BRANCH-OUTBOARD-PRODUCT-DECODE-SUCCESS@v2, BRANCH-OUTBOARD-PRODUCT-DECODE-EMPTY-ENCODING, BRANCH-OUTBOARD-PRODUCT-DECODE-UNSUPPORTED-VERSION@v2, BRANCH-OUTBOARD-PRODUCT-DECODE-FORM-OR-CODEC-REFUSAL@v2
/// Contract: MerkleOutboardProduct round-trips all 14 closed forms (including 0-byte objects) and refuses mismatched forms, empty encodings, unsupported versions (including V2=2 and 9), and corrupt V1 wire bytes.
/// Arrange: valid outboard products across all 14 MerkleOutboardForm::ALL variants plus mismatched form, empty, unsupported-version (wire tags 2 and 9), and V1-prefixed truncated wrappers.
/// Act: encode and decode each valid product, decode with wrong form, and decode empty, unsupported-version, and truncated wrappers.
/// Assert: all 14 forms round-trip identically, wrong form returns FormDescriptorMismatch, empty returns EmptyCanonicalEncoding, bad versions return UnsupportedEncodingVersion (2 and 9), and truncated wire returns CanonicalCodec.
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
    let bad_v2_version = MerkleOutboardProduct {
        form: first,
        canonical_bytes: vec![2_u8, 0xAA_u8],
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
    let v2_ver_err = bad_v2_version.decode_receipt(build_decode_merkle_outboard_params(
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
        v2_ver_err,
        Err(MerkleCommitmentError::UnsupportedEncodingVersion {
            unsupported_wire_tag: 2_u8,
        })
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
