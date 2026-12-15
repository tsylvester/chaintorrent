//! Unit tests for [`DeploymentHashCardProduct`] standalone and `IC-09@v2` release-admitted `decode_receipt` conformance checks.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use canonical_codec::field_frame::{
    ByteLengthBoundsOverrides, CanonicalCodecError, FieldDescriptor,
    FieldFrameSchemaConstructorParamsOverrides, FieldValue, build_byte_length_bounds,
    build_field_frame_schema,
};

use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdentityError, MAX_CONTENT_TERMS_ENCODED_BYTES,
    PrincipalIdFormDescriptor,
};
use crate::piece_geometry::PieceGeometryError;

use super::mock::{default_statement_view_for_form_and_chain, make_suite_id_with_fill};
use super::mock_malformed::{
    decode_raw_evm_fields, decode_v1_raw_evm_fields, encode_raw_evm_fields,
    encode_v1_raw_evm_fields, prepend_encoding_version,
};
use super::{
    AdvisoryBacklinkPresence, CompatibilityStatementConstructorParamsOverrides,
    CompatibilityStatementFormDescriptor, CompatibilitySuiteEncodingVersion,
    CompatibilitySuiteError, DeploymentHashCardConstructorParamsOverrides,
    DeploymentHashCardFormDescriptor, DeploymentHashCardProduct,
    DeploymentHashCardReceiptParamsOverrides, DeploymentHashCardViewOverrides,
    MIN_CONTENT_TERMS_SUBFRAME_ENCODED_BYTES, RelatedReleaseAndHashCardPairOverrides,
    ReleaseCompatibilitySetConstructorParamsOverrides, ReleaseCompatibilitySetFormDescriptor,
    ReleaseCompatibilitySetViewOverrides, SuiteChainFormsIdentifier,
    build_compatibility_statement_product, build_deployment_hash_card_constructor_params,
    build_deployment_hash_card_product, build_deployment_hash_card_receipt_params,
    build_deployment_hash_card_view, build_related_release_and_hash_card_pair,
    build_release_compatibility_set_product, build_release_compatibility_set_view,
};

/// Covers: CR-06@v2, IC-05@v2, IC-09@v2, LI-01@v2, XA-01@v2, BRANCH-HASH-CARD-ENCODE-VALID@v2, BRANCH-HASH-CARD-DECODE-FORM-MISMATCH@v2, BRANCH-HASH-CARD-DECODE-EMPTY-ENCODING, BRANCH-HASH-CARD-DECODE-UNSUPPORTED-VERSION, BRANCH-HASH-CARD-DECODE-CODEC-REFUSAL@v2, BRANCH-HASH-CARD-DECODE-HEADER-SUBFRAME-OR-INVARIANT-REFUSAL@v2, BRANCH-HASH-CARD-DECODE-RELEASE-ADMISSION-REFUSAL@v2, BRANCH-HASH-CARD-DECODE-VALID@v2
/// Contract: DeploymentHashCardProduct encodes and round-trips all four DeploymentHashCardFormDescriptor variants standalone and under admitted ReleaseCompatibilitySetProduct sets, while refusing unaccepted descriptors, empty 0B buffers, unsupported V1 version tags, 1B [1_u8] empty-ABI frames, interior 21..=63B principal slices, non-zero Unanchored advisory bytes, unsupported embedded sub-frame version bytes, non-canonical sub-frames, and unadmitted compatibility statements.
/// Arrange: valid hash cards across all 4 DeploymentHashCardFormDescriptor variants, an admitting release set, an unadmitted release set, and synthetic wire corruptions (empty 0B, 2_u8 outer version, 1B [1_u8] empty ABI, 32B principal slice, non-zero Unanchored advisory root, unsupported embedded statement/geometry/terms versions, and trailing word in statement_subframe).
/// Act: decode valid hash cards standalone and with Some(&admitted_release_set), and decode each mismatched, wire-corrupted, or unadmitted hash card.
/// Assert: all 4 forms round-trip their exact views, form mismatch returns DeploymentHashCardFormMismatch, empty bytes returns EmptyProductEncoding, unsupported version returns UnsupportedEncodingVersion, [1_u8] returns CanonicalCodec, 32B principal returns InvalidPrincipalByteWidth, dirty Unanchored advisory returns NonZeroUnanchoredAdvisoryRoot, embedded version corruptions return their typed version refusals, padded sub-frame returns NonCanonicalEmbeddedSubframe, and unadmitted release set returns StatementNotAdmittedByRelease.
#[test]
fn deployment_hash_card_encode_and_decode_receipt_enforce_standalone_and_release_conformance() {
    // Arrange
    let built_products: Vec<DeploymentHashCardProduct> = DeploymentHashCardFormDescriptor::ALL
        .into_iter()
        .map(|form| {
            build_deployment_hash_card_product(DeploymentHashCardConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: None,
            })
        })
        .collect();

    let pair =
        build_related_release_and_hash_card_pair(RelatedReleaseAndHashCardPairOverrides::default());
    let other_pq =
        build_compatibility_statement_product(CompatibilityStatementConstructorParamsOverrides {
            form_descriptor: Some(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
            view: Some(default_statement_view_for_form_and_chain(
                CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                Some(SuiteChainFormsIdentifier::ChainPq),
                Some(0xEE),
            )),
        });
    let unadmitting_release = build_release_compatibility_set_product(
        ReleaseCompatibilitySetConstructorParamsOverrides {
            form_descriptor: Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
            view: Some(build_release_compatibility_set_view(
                ReleaseCompatibilitySetViewOverrides {
                    release_form: Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
                    admitted_statements: Some(vec![other_pq]),
                    ..ReleaseCompatibilitySetViewOverrides::default()
                },
            )),
        },
    );

    let hc_schema = DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic
        .schema()
        .expect("hc schema");
    let base_fields = decode_v1_raw_evm_fields(&hc_schema, &pair.hash_card.encoding);

    let mut interior_principal_fields = base_fields.clone();
    interior_principal_fields[19] = FieldValue::Bytes(vec![0x42_u8; 32]);

    let mut padded_stmt_fields = base_fields.clone();
    if let FieldValue::Bytes(mut raw_stmt) = padded_stmt_fields[4].clone() {
        raw_stmt.extend_from_slice(&[0_u8; 32]);
        padded_stmt_fields[4] = FieldValue::Bytes(raw_stmt);
    }

    let mut bad_stmt_ver_fields = base_fields.clone();
    if let FieldValue::Bytes(mut raw_stmt) = bad_stmt_ver_fields[4].clone() {
        raw_stmt[0] = 2_u8;
        bad_stmt_ver_fields[4] = FieldValue::Bytes(raw_stmt);
    }

    let mut bad_geom_ver_fields = base_fields.clone();
    if let FieldValue::Bytes(mut raw_geom) = bad_geom_ver_fields[9].clone() {
        raw_geom[0] = 2_u8;
        bad_geom_ver_fields[9] = FieldValue::Bytes(raw_geom);
    }

    let ext_schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes(build_byte_length_bounds(ByteLengthBoundsOverrides {
                min_bytes: Some(MIN_CONTENT_TERMS_SUBFRAME_ENCODED_BYTES),
                max_bytes: Some(MAX_CONTENT_TERMS_ENCODED_BYTES),
            })),
            FieldDescriptor::Bytes(build_byte_length_bounds(ByteLengthBoundsOverrides {
                min_bytes: Some(32),
                max_bytes: Some(9_120),
            })),
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Bytes(build_byte_length_bounds(ByteLengthBoundsOverrides {
                min_bytes: Some(512),
                max_bytes: Some(1_210_048),
            })),
        ]),
        max_encoded_bytes: Some(1_236_992),
    });

    let mut bad_terms_ver_outer = base_fields.clone();
    if let FieldValue::Bytes(raw_ext) = bad_terms_ver_outer[23].clone() {
        let mut ext_fields = decode_raw_evm_fields(&ext_schema, &raw_ext);
        if let FieldValue::Bytes(mut raw_terms) = ext_fields[1].clone() {
            raw_terms[0] = 2_u8;
            ext_fields[1] = FieldValue::Bytes(raw_terms);
        }
        bad_terms_ver_outer[23] = FieldValue::Bytes(encode_raw_evm_fields(&ext_schema, ext_fields));
    }

    let mut dirty_adv_outer = base_fields;
    if let FieldValue::Bytes(raw_ext) = dirty_adv_outer[23].clone() {
        let mut ext_fields = decode_raw_evm_fields(&ext_schema, &raw_ext);
        ext_fields[3] = FieldValue::Uint8(AdvisoryBacklinkPresence::Unanchored.wire_code());
        ext_fields[4] = FieldValue::Bytes64([0x11_u8; BYTES64_IDENTIFIER_BYTES]);
        dirty_adv_outer[23] = FieldValue::Bytes(encode_raw_evm_fields(&ext_schema, ext_fields));
    }

    let empty_hc = DeploymentHashCardProduct {
        form_descriptor: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
        encoding: Vec::new(),
    };
    let bad_ver_hc = DeploymentHashCardProduct {
        form_descriptor: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
        encoding: prepend_encoding_version(2_u8, pair.hash_card.encoding[1..].to_vec()),
    };
    let empty_abi_hc = DeploymentHashCardProduct {
        form_descriptor: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
        encoding: vec![CompatibilitySuiteEncodingVersion::V1.wire_code()],
    };
    let interior_principal_hc = DeploymentHashCardProduct {
        form_descriptor: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
        encoding: encode_v1_raw_evm_fields(&hc_schema, interior_principal_fields),
    };
    let padded_stmt_hc = DeploymentHashCardProduct {
        form_descriptor: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
        encoding: encode_v1_raw_evm_fields(&hc_schema, padded_stmt_fields),
    };
    let bad_stmt_ver_hc = DeploymentHashCardProduct {
        form_descriptor: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
        encoding: encode_v1_raw_evm_fields(&hc_schema, bad_stmt_ver_fields),
    };
    let bad_geom_ver_hc = DeploymentHashCardProduct {
        form_descriptor: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
        encoding: encode_v1_raw_evm_fields(&hc_schema, bad_geom_ver_fields),
    };
    let bad_terms_ver_hc = DeploymentHashCardProduct {
        form_descriptor: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
        encoding: encode_v1_raw_evm_fields(&hc_schema, bad_terms_ver_outer),
    };
    let dirty_adv_hc = DeploymentHashCardProduct {
        form_descriptor: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
        encoding: encode_v1_raw_evm_fields(&hc_schema, dirty_adv_outer),
    };

    // Act
    let admitted_decode = pair
        .hash_card
        .decode_receipt(build_deployment_hash_card_receipt_params(
            Some(&pair.release_set),
            DeploymentHashCardReceiptParamsOverrides {
                accepted_form: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
            },
        ));
    let unadmitted_decode =
        pair.hash_card
            .decode_receipt(build_deployment_hash_card_receipt_params(
                Some(&unadmitting_release),
                DeploymentHashCardReceiptParamsOverrides {
                    accepted_form: Some(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic),
                },
            ));
    let form_mismatch = pair
        .hash_card
        .decode_receipt(build_deployment_hash_card_receipt_params(
            None,
            DeploymentHashCardReceiptParamsOverrides {
                accepted_form: Some(
                    DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
                ),
            },
        ));
    let empty_err = empty_hc.decode_receipt(build_deployment_hash_card_receipt_params(
        None,
        DeploymentHashCardReceiptParamsOverrides::default(),
    ));
    let ver_err = bad_ver_hc.decode_receipt(build_deployment_hash_card_receipt_params(
        None,
        DeploymentHashCardReceiptParamsOverrides::default(),
    ));
    let codec_err = empty_abi_hc.decode_receipt(build_deployment_hash_card_receipt_params(
        None,
        DeploymentHashCardReceiptParamsOverrides::default(),
    ));
    let width_err =
        interior_principal_hc.decode_receipt(build_deployment_hash_card_receipt_params(
            None,
            DeploymentHashCardReceiptParamsOverrides::default(),
        ));
    let subframe_err = padded_stmt_hc.decode_receipt(build_deployment_hash_card_receipt_params(
        None,
        DeploymentHashCardReceiptParamsOverrides::default(),
    ));
    let stmt_ver_err = bad_stmt_ver_hc.decode_receipt(build_deployment_hash_card_receipt_params(
        None,
        DeploymentHashCardReceiptParamsOverrides::default(),
    ));
    let geom_ver_err = bad_geom_ver_hc.decode_receipt(build_deployment_hash_card_receipt_params(
        None,
        DeploymentHashCardReceiptParamsOverrides::default(),
    ));
    let terms_ver_err = bad_terms_ver_hc.decode_receipt(build_deployment_hash_card_receipt_params(
        None,
        DeploymentHashCardReceiptParamsOverrides::default(),
    ));
    let adv_err = dirty_adv_hc.decode_receipt(build_deployment_hash_card_receipt_params(
        None,
        DeploymentHashCardReceiptParamsOverrides::default(),
    ));

    // Assert
    for product in built_products {
        let form = product.form_descriptor();
        let view = product
            .decode_receipt(build_deployment_hash_card_receipt_params(
                None,
                DeploymentHashCardReceiptParamsOverrides {
                    accepted_form: Some(form),
                },
            ))
            .expect("valid hash card decodes");
        let reencoded =
            DeploymentHashCardProduct::try_new(build_deployment_hash_card_constructor_params(
                DeploymentHashCardConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: Some(view),
                },
            ))
            .expect("reencoded hash card");
        assert_eq!(reencoded, product);
    }
    assert_eq!(
        admitted_decode,
        Ok(build_deployment_hash_card_view(
            DeploymentHashCardViewOverrides::default()
        ))
    );
    assert_eq!(
        unadmitted_decode,
        Err(CompatibilitySuiteError::StatementNotAdmittedByRelease {
            rejected_suite_id: make_suite_id_with_fill(0x31),
            statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        })
    );
    assert_eq!(
        form_mismatch,
        Err(CompatibilitySuiteError::DeploymentHashCardFormMismatch {
            expected_form: DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
            actual_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
        })
    );
    assert_eq!(
        empty_err,
        Err(CompatibilitySuiteError::EmptyProductEncoding)
    );
    assert_eq!(
        ver_err,
        Err(CompatibilitySuiteError::UnsupportedEncodingVersion { wire_code: 2 })
    );
    assert_eq!(
        codec_err,
        Err(CompatibilitySuiteError::CanonicalCodec(
            CanonicalCodecError::TruncatedHeader {
                needed_bytes: 896,
                actual_bytes: 0,
            }
        ))
    );
    assert_eq!(
        width_err,
        Err(CompatibilitySuiteError::InvalidPrincipalByteWidth {
            form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
            actual_bytes: 32,
        })
    );
    assert_eq!(
        subframe_err,
        Err(CompatibilitySuiteError::NonCanonicalEmbeddedSubframe)
    );
    assert_eq!(
        stmt_ver_err,
        Err(CompatibilitySuiteError::UnsupportedEncodingVersion { wire_code: 2 })
    );
    assert_eq!(
        geom_ver_err,
        Err(CompatibilitySuiteError::PieceGeometry(
            PieceGeometryError::UnsupportedEncodingVersion { wire_tag: 2 }
        ))
    );
    assert_eq!(
        terms_ver_err,
        Err(CompatibilitySuiteError::DeploymentIdentity(
            DeploymentIdentityError::UnsupportedEncodingVersion { wire_code: 2 }
        ))
    );
    assert_eq!(
        adv_err,
        Err(CompatibilitySuiteError::NonZeroUnanchoredAdvisoryRoot)
    );
} // deployment_hash_card_encode_and_decode_receipt_enforce_standalone_and_release_conformance
