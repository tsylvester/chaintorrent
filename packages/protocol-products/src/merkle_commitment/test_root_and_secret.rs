//! Unit tests for [`MerkleRootProduct`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};

use super::codec_framing::{encode_canonical_frame, root_frame_schema};
use super::{
    CommitmentSchemeId, DecodeMerkleRootParamsOverrides, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind,
    MerkleCommitmentError, MerkleRootConstructorParamsOverrides, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParamsOverrides, MerkleRootView, build_decode_merkle_root_params,
    build_merkle_root, build_merkle_root_product, build_merkle_root_product_constructor_params,
};

/// Covers: CR-02@v4, EC-02@v3, BRANCH-ROOT-PRODUCT-ENCODE-VIEW-MISMATCH
/// Contract: MerkleRootProduct::try_new refuses Option C1 non-CtMerkle512_4kV1 Public roots and mismatched (form, view) pairs.
/// Arrange: Blake3Bao1k root paired with PlaintextPublic, Blake3Bao1k root paired with ClaimSet, and PlaintextAbsent view paired with Ciphertext form.
/// Act: invoke MerkleRootProduct::try_new on each mismatched parameter set.
/// Assert: PlaintextPublic returns PublicPlaintextRequiresCtMerkle512 and ClaimSet/variant mismatches return ViewDoesNotMatchForm.
#[test]
fn merkle_root_product_try_new_refuses_option_c1_and_form_view_mismatches() {
    // Arrange
    let bao_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        bytes: None,
    });
    let pub_bad =
        build_merkle_root_product_constructor_params(MerkleRootProductConstructorParamsOverrides {
            form: Some(MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            }),
            view: Some(MerkleRootView::PlaintextPublic { root: bao_root }),
        });
    let claim_bad =
        build_merkle_root_product_constructor_params(MerkleRootProductConstructorParamsOverrides {
            form: Some(MerkleRootForm::ClaimSet {
                codec_kind: MerkleCodecKind::EvmAbi,
            }),
            view: Some(MerkleRootView::ClaimSet { root: bao_root }),
        });
    let variant_bad =
        build_merkle_root_product_constructor_params(MerkleRootProductConstructorParamsOverrides {
            form: Some(MerkleRootForm::Ciphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            }),
            view: Some(MerkleRootView::PlaintextAbsent),
        });

    // Act
    let pub_res = MerkleRootProduct::try_new(pub_bad);
    let claim_res = MerkleRootProduct::try_new(claim_bad);
    let variant_res = MerkleRootProduct::try_new(variant_bad);

    // Assert
    assert_eq!(
        pub_res,
        Err(MerkleCommitmentError::PublicPlaintextRequiresCtMerkle512 {
            actual_scheme_id: CommitmentSchemeId::Blake3Bao1k,
        })
    );
    assert_eq!(claim_res, Err(MerkleCommitmentError::ViewDoesNotMatchForm));
    assert_eq!(
        variant_res,
        Err(MerkleCommitmentError::ViewDoesNotMatchForm)
    );
} // merkle_root_product_try_new_refuses_option_c1_and_form_view_mismatches

/// Covers: CR-02@v4, EC-02@v3, XA-01@v4, BRANCH-ROOT-PRODUCT-ENCODE-SUCCESS@v2, BRANCH-ROOT-PRODUCT-DECODE-SUCCESS@v2, BRANCH-ROOT-PRODUCT-DECODE-FORM-MISMATCH, BRANCH-ROOT-PRODUCT-DECODE-EMPTY-ENCODING, BRANCH-ROOT-PRODUCT-DECODE-UNSUPPORTED-VERSION@v2, BRANCH-ROOT-PRODUCT-DECODE-CODEC-ERROR@v2
/// Contract: MerkleRootProduct round-trips all 18 closed forms across FieldFrame and EvmAbi and refuses mismatched forms, empty encodings, unsupported version tags, and truncated V1 wire bytes.
/// Arrange: valid built MerkleRootProduct for every variant in MerkleRootForm::ALL plus empty, unsupported-version (wire tag 2), and V1-prefixed truncated wrappers.
/// Act: decode each valid wrapper against its form, decode against a distinct form, and decode empty, unsupported-version, and truncated wrappers.
/// Assert: every valid wrapper round-trips its form and view, form mismatch returns FormDescriptorMismatch, empty returns EmptyCanonicalEncoding, bad version returns UnsupportedEncodingVersion, and truncated V1 wire returns CanonicalCodec.
#[test]
fn merkle_root_product_round_trips_all_forms_and_refuses_form_and_codec_errors() {
    // Arrange
    let forms = MerkleRootForm::ALL;
    let first_form = forms[0];
    let second_form = forms[1];
    let empty_wrapper = MerkleRootProduct {
        form: first_form,
        canonical_bytes: Vec::new(),
    };
    let bad_version = MerkleRootProduct {
        form: first_form,
        canonical_bytes: vec![2_u8, 0xAA_u8],
    };
    let truncated = MerkleRootProduct {
        form: first_form,
        canonical_bytes: vec![1_u8, 0x00_u8],
    };

    // Act & Assert
    for form in forms {
        // Arrange
        let params = build_merkle_root_product_constructor_params(
            MerkleRootProductConstructorParamsOverrides {
                form: Some(form),
                view: None,
            },
        );

        // Act
        let product = MerkleRootProduct::try_new(params).expect("valid root form encodes");
        let decoded = product
            .decode_receipt(build_decode_merkle_root_params(
                DecodeMerkleRootParamsOverrides {
                    accepted_form: Some(form),
                },
            ))
            .expect("valid root product decodes");

        // Assert
        assert_eq!(product.form(), form);
        assert_eq!(decoded.view, params.view);
    }

    // Act
    let mismatch = build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
        form: Some(first_form),
        view: None,
    })
    .decode_receipt(build_decode_merkle_root_params(
        DecodeMerkleRootParamsOverrides {
            accepted_form: Some(second_form),
        },
    ));
    let empty_err = empty_wrapper.decode_receipt(build_decode_merkle_root_params(
        DecodeMerkleRootParamsOverrides {
            accepted_form: Some(first_form),
        },
    ));
    let ver_err = bad_version.decode_receipt(build_decode_merkle_root_params(
        DecodeMerkleRootParamsOverrides {
            accepted_form: Some(first_form),
        },
    ));
    let codec_err = truncated.decode_receipt(build_decode_merkle_root_params(
        DecodeMerkleRootParamsOverrides {
            accepted_form: Some(first_form),
        },
    ));

    // Assert
    assert_eq!(mismatch, Err(MerkleCommitmentError::FormDescriptorMismatch));
    assert_eq!(
        empty_err,
        Err(MerkleCommitmentError::EmptyCanonicalEncoding)
    );
    assert_eq!(
        ver_err,
        Err(MerkleCommitmentError::UnsupportedEncodingVersion {
            unsupported_wire_tag: 2_u8,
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
} // merkle_root_product_round_trips_all_forms_and_refuses_form_and_codec_errors

/// Covers: CR-02@v4, EC-02@v3, XA-01@v4, BRANCH-ROOT-PRODUCT-DECODE-DOMAIN-OR-CANONICAL-REFUSAL@v2
/// Contract: MerkleRootProduct::decode_receipt refuses mismatched wire header tags, non-zero PlaintextAbsent roots, and all-zero or dirty-padded roots.
/// Arrange: 4-field FieldFrame wrappers carrying altered role tag, non-zero PlaintextAbsent root, all-zero CtMerkle512 root, and dirty-padded Blake3Bao1k root.
/// Act: invoke decode_receipt on each domain-corrupted MerkleRootProduct.
/// Assert: exact refusals match EncodedHeaderTagMismatch, AbsentPlaintextCarriesNonZeroRoot, AllZeroMerkleRoot, and NonCanonicalBlake3RootPadding.
#[test]
fn merkle_root_product_decode_receipt_refuses_domain_corrupted_frames() {
    // Arrange
    let encode = |r: u8, s: u8, d: u8, root_bytes: [u8; MERKLE_ROOT_BYTE_LENGTH]| {
        encode_canonical_frame(
            MerkleCodecKind::FieldFrame,
            root_frame_schema().expect("root schema valid"),
            vec![
                FieldValue::Uint8(r),
                FieldValue::Uint8(s),
                FieldValue::Uint8(d),
                FieldValue::Bytes64(root_bytes),
            ],
        )
        .expect("4-field frame encodes")
    };
    let pub_form = MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let absent_form = MerkleRootForm::PlaintextAbsent {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let bao_form = MerkleRootForm::Ciphertext {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let bad_tag = MerkleRootProduct {
        form: pub_form,
        canonical_bytes: encode(2_u8, 1_u8, 1_u8, [0x44_u8; MERKLE_ROOT_BYTE_LENGTH]),
    };
    let absent_nonzero = MerkleRootProduct {
        form: absent_form,
        canonical_bytes: encode(1_u8, 0_u8, 3_u8, [0x01_u8; MERKLE_ROOT_BYTE_LENGTH]),
    };
    let zero_root = MerkleRootProduct {
        form: pub_form,
        canonical_bytes: encode(1_u8, 1_u8, 1_u8, [0_u8; MERKLE_ROOT_BYTE_LENGTH]),
    };
    let dirty_bao = MerkleRootProduct {
        form: bao_form,
        canonical_bytes: encode(2_u8, 2_u8, 0_u8, [0x99_u8; MERKLE_ROOT_BYTE_LENGTH]),
    };

    // Act
    let r_tag = bad_tag.decode_receipt(build_decode_merkle_root_params(
        DecodeMerkleRootParamsOverrides {
            accepted_form: Some(pub_form),
        },
    ));
    let r_absent = absent_nonzero.decode_receipt(build_decode_merkle_root_params(
        DecodeMerkleRootParamsOverrides {
            accepted_form: Some(absent_form),
        },
    ));
    let r_zero = zero_root.decode_receipt(build_decode_merkle_root_params(
        DecodeMerkleRootParamsOverrides {
            accepted_form: Some(pub_form),
        },
    ));
    let r_bao = dirty_bao.decode_receipt(build_decode_merkle_root_params(
        DecodeMerkleRootParamsOverrides {
            accepted_form: Some(bao_form),
        },
    ));

    // Assert
    assert_eq!(r_tag, Err(MerkleCommitmentError::EncodedHeaderTagMismatch));
    assert_eq!(
        r_absent,
        Err(MerkleCommitmentError::AbsentPlaintextCarriesNonZeroRoot)
    );
    assert_eq!(
        r_zero,
        Err(MerkleCommitmentError::AllZeroMerkleRoot {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        })
    );
    assert_eq!(
        r_bao,
        Err(MerkleCommitmentError::NonCanonicalBlake3RootPadding)
    );
} // merkle_root_product_decode_receipt_refuses_domain_corrupted_frames
