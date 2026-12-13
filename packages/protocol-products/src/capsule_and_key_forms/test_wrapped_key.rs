//! Unit tests for `WrappedPieceGroupKeyProduct::try_new`, `WrappedPieceGroupKeyProduct::form_descriptor`, and `WrappedPieceGroupKeyProduct::decode_receipt` (`CR-06`, `XA-01`).

#![allow(clippy::expect_used, clippy::panic)]

use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};

use crate::deployment_identity::DeploymentIdentityError;
use crate::piece_geometry::{CounterLayout, MAX_GROUP_INDEX, PieceGeometryError};

use super::mock_malformed::{
    NON_ZERO_DEPLOYMENT_BYTES, NON_ZERO_DIGEST_BYTES, ZERO_BYTES64, encode_raw_evm_frame,
};
use super::{
    AES_256_PIECE_GROUP_KEY_BYTES, CapsuleAndKeyFormsDomain, CapsuleAndKeyFormsError,
    SidecarWrapSuiteIdentifier, WrappedPieceGroupKeyFormDescriptor, WrappedPieceGroupKeyProduct,
    WrappedPieceGroupKeyProductConstructorParamsOverrides,
    WrappedPieceGroupKeyProductReceiptParamsOverrides, WrappedPieceGroupKeyViewOverrides,
    build_wrapped_piece_group_key_product,
    build_wrapped_piece_group_key_product_constructor_params,
    build_wrapped_piece_group_key_product_receipt_params, build_wrapped_piece_group_key_view,
};

/// Covers: CR-06, XA-01, BRANCH-WRAPPED-KEY-ENCODE-FORM-MISMATCH, BRANCH-WRAPPED-KEY-ENCODE-ZERO-KEY, BRANCH-WRAPPED-KEY-ENCODE-VALID, BRANCH-WRAPPED-KEY-DECODE-VALID, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR
/// Contract: WrappedPieceGroupKeyProduct::try_new refuses descriptor/view suite-or-layout mismatch and all-zero wrapped_key_bytes, and canonically encodes all 4 WrappedPieceGroupKeyFormDescriptor variants round-tripping through decode_receipt.
/// Arrange: mismatched wrap_suite view, all-zero 32-byte wrapped_key_bytes view, and valid views across all 4 WrappedPieceGroupKeyFormDescriptor variants.
/// Act: invoke WrappedPieceGroupKeyProduct::try_new on invalid inputs and encode/inspect/decode across all 4 valid forms.
/// Assert: mismatched form returns WrappedPieceGroupKeyFormMismatch, zero wrapped key returns ZeroWrappedPieceGroupKey, and all 4 valid forms round-trip with exact form_descriptor() and WrappedPieceGroupKeyView equality.
#[test]
fn wrapped_piece_group_key_try_new_enforces_form_and_nonzero_key_and_round_trips_all_four_forms() {
    // Arrange
    let mismatch_params = build_wrapped_piece_group_key_product_constructor_params(
        WrappedPieceGroupKeyProductConstructorParamsOverrides {
            form_descriptor: Some(WrappedPieceGroupKeyFormDescriptor::Kmac256Aes256Ctr64Iv64Block),
            view: Some(build_wrapped_piece_group_key_view(
                WrappedPieceGroupKeyViewOverrides {
                    wrap_suite: Some(SidecarWrapSuiteIdentifier::Blake3KeyedClassical),
                    ..WrappedPieceGroupKeyViewOverrides::default()
                },
            )),
        },
    );
    let zero_key_params = build_wrapped_piece_group_key_product_constructor_params(
        WrappedPieceGroupKeyProductConstructorParamsOverrides {
            form_descriptor: Some(WrappedPieceGroupKeyFormDescriptor::Kmac256Aes256Ctr64Iv64Block),
            view: Some(build_wrapped_piece_group_key_view(
                WrappedPieceGroupKeyViewOverrides {
                    wrapped_key_bytes: Some([0_u8; AES_256_PIECE_GROUP_KEY_BYTES]),
                    ..WrappedPieceGroupKeyViewOverrides::default()
                },
            )),
        },
    );

    // Act
    let mismatch_err = WrappedPieceGroupKeyProduct::try_new(mismatch_params);
    let zero_key_err = WrappedPieceGroupKeyProduct::try_new(zero_key_params);

    // Assert
    assert_eq!(
        mismatch_err,
        Err(CapsuleAndKeyFormsError::WrappedPieceGroupKeyFormMismatch {
            expected_form: WrappedPieceGroupKeyFormDescriptor::Kmac256Aes256Ctr64Iv64Block,
            actual_form: WrappedPieceGroupKeyFormDescriptor::Blake3KeyedAes256Ctr64Iv64Block,
        })
    );
    assert_eq!(
        zero_key_err,
        Err(CapsuleAndKeyFormsError::ZeroWrappedPieceGroupKey)
    );

    for form in WrappedPieceGroupKeyFormDescriptor::ALL {
        let params = build_wrapped_piece_group_key_product_constructor_params(
            WrappedPieceGroupKeyProductConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: None,
            },
        );
        let expected_view = params.view.clone();
        let product = WrappedPieceGroupKeyProduct::try_new(params).expect("valid wrapped key");
        assert_eq!(product.form_descriptor(), form);
        let decoded = product
            .decode_receipt(build_wrapped_piece_group_key_product_receipt_params(
                WrappedPieceGroupKeyProductReceiptParamsOverrides {
                    accepted_form: Some(form),
                },
            ))
            .expect("valid wrapped key decodes");
        assert_eq!(decoded, expected_view);
    }
} // wrapped_piece_group_key_try_new_enforces_form_and_nonzero_key_and_round_trips_all_four_forms

/// Covers: CR-06, XA-01, BRANCH-WRAPPED-KEY-DECODE-FORM-MISMATCH, BRANCH-WRAPPED-KEY-DECODE-CODEC-REFUSAL, BRANCH-WRAPPED-KEY-DECODE-HEADER-OR-GEOMETRY-REFUSAL, BRANCH-WRAPPED-KEY-DECODE-ZERO-KEY
/// Contract: WrappedPieceGroupKeyProduct::decode_receipt refuses form mismatch, empty 0-byte wire slices, unknown or mismatched wrap_suite and counter_layout wire codes, zero deployment_id or parameter_set_digest, group_index > MAX_GROUP_INDEX, and all-zero wrapped_key_bytes.
/// Arrange: valid Kmac256Aes256Ctr64Iv64Block WrappedPieceGroupKeyProduct alongside empty-wire, unknown-suite, mismatched-suite, unknown-layout, mismatched-layout, zero-deployment, zero-digest, overflow-group, and zero-key instances.
/// Act: invoke decode_receipt across the mismatched accepted_form and all nine corrupted instances.
/// Assert: each decode_receipt call returns the exact expected CapsuleAndKeyFormsError variant.
#[test]
fn wrapped_piece_group_key_decode_receipt_refuses_form_wire_suite_layout_identity_geometry_and_zero_key_corruptions()
 {
    // Arrange
    let form = WrappedPieceGroupKeyFormDescriptor::Kmac256Aes256Ctr64Iv64Block;
    let schema = form.schema().expect("wrapped key schema");
    let receipt_params = build_wrapped_piece_group_key_product_receipt_params(
        WrappedPieceGroupKeyProductReceiptParamsOverrides {
            accepted_form: Some(form),
        },
    );
    let valid_product = build_wrapped_piece_group_key_product(
        WrappedPieceGroupKeyProductConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: None,
        },
    );
    let valid_key = [0x91_u8; AES_256_PIECE_GROUP_KEY_BYTES];
    let suite_code = SidecarWrapSuiteIdentifier::Kmac256OptionH1.wire_code();
    let layout_code = CounterLayout::AesCtr64Iv64Block.wire_code();

    let empty_wire = WrappedPieceGroupKeyProduct {
        form_descriptor: form,
        encoding: Vec::new(),
    };
    let unknown_suite = WrappedPieceGroupKeyProduct {
        form_descriptor: form,
        encoding: encode_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint8(0_u8),
                FieldValue::Uint8(layout_code),
                FieldValue::Bytes64(NON_ZERO_DEPLOYMENT_BYTES),
                FieldValue::Bytes64(NON_ZERO_DIGEST_BYTES),
                FieldValue::Uint64(0),
                FieldValue::Bytes32(valid_key),
            ],
        ),
    };
    let mismatched_suite = WrappedPieceGroupKeyProduct {
        form_descriptor: form,
        encoding: encode_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint8(SidecarWrapSuiteIdentifier::Blake3KeyedClassical.wire_code()),
                FieldValue::Uint8(layout_code),
                FieldValue::Bytes64(NON_ZERO_DEPLOYMENT_BYTES),
                FieldValue::Bytes64(NON_ZERO_DIGEST_BYTES),
                FieldValue::Uint64(0),
                FieldValue::Bytes32(valid_key),
            ],
        ),
    };
    let unknown_layout = WrappedPieceGroupKeyProduct {
        form_descriptor: form,
        encoding: encode_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint8(suite_code),
                FieldValue::Uint8(0_u8),
                FieldValue::Bytes64(NON_ZERO_DEPLOYMENT_BYTES),
                FieldValue::Bytes64(NON_ZERO_DIGEST_BYTES),
                FieldValue::Uint64(0),
                FieldValue::Bytes32(valid_key),
            ],
        ),
    };
    let mismatched_layout = WrappedPieceGroupKeyProduct {
        form_descriptor: form,
        encoding: encode_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint8(suite_code),
                FieldValue::Uint8(CounterLayout::AesCtr96Iv32Block.wire_code()),
                FieldValue::Bytes64(NON_ZERO_DEPLOYMENT_BYTES),
                FieldValue::Bytes64(NON_ZERO_DIGEST_BYTES),
                FieldValue::Uint64(0),
                FieldValue::Bytes32(valid_key),
            ],
        ),
    };
    let zero_dep = WrappedPieceGroupKeyProduct {
        form_descriptor: form,
        encoding: encode_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint8(suite_code),
                FieldValue::Uint8(layout_code),
                FieldValue::Bytes64(ZERO_BYTES64),
                FieldValue::Bytes64(NON_ZERO_DIGEST_BYTES),
                FieldValue::Uint64(0),
                FieldValue::Bytes32(valid_key),
            ],
        ),
    };
    let zero_digest = WrappedPieceGroupKeyProduct {
        form_descriptor: form,
        encoding: encode_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint8(suite_code),
                FieldValue::Uint8(layout_code),
                FieldValue::Bytes64(NON_ZERO_DEPLOYMENT_BYTES),
                FieldValue::Bytes64(ZERO_BYTES64),
                FieldValue::Uint64(0),
                FieldValue::Bytes32(valid_key),
            ],
        ),
    };
    let overflow_group = WrappedPieceGroupKeyProduct {
        form_descriptor: form,
        encoding: encode_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint8(suite_code),
                FieldValue::Uint8(layout_code),
                FieldValue::Bytes64(NON_ZERO_DEPLOYMENT_BYTES),
                FieldValue::Bytes64(NON_ZERO_DIGEST_BYTES),
                FieldValue::Uint64(MAX_GROUP_INDEX + 1),
                FieldValue::Bytes32(valid_key),
            ],
        ),
    };
    let zero_key = WrappedPieceGroupKeyProduct {
        form_descriptor: form,
        encoding: encode_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint8(suite_code),
                FieldValue::Uint8(layout_code),
                FieldValue::Bytes64(NON_ZERO_DEPLOYMENT_BYTES),
                FieldValue::Bytes64(NON_ZERO_DIGEST_BYTES),
                FieldValue::Uint64(0),
                FieldValue::Bytes32([0_u8; AES_256_PIECE_GROUP_KEY_BYTES]),
            ],
        ),
    };

    // Act
    let form_mismatch =
        valid_product.decode_receipt(build_wrapped_piece_group_key_product_receipt_params(
            WrappedPieceGroupKeyProductReceiptParamsOverrides {
                accepted_form: Some(
                    WrappedPieceGroupKeyFormDescriptor::Kmac256Aes256Ctr96Iv32Block,
                ),
            },
        ));
    let empty_err = empty_wire.decode_receipt(receipt_params);
    let unknown_suite_err = unknown_suite.decode_receipt(receipt_params);
    let mismatched_suite_err = mismatched_suite.decode_receipt(receipt_params);
    let unknown_layout_err = unknown_layout.decode_receipt(receipt_params);
    let mismatched_layout_err = mismatched_layout.decode_receipt(receipt_params);
    let zero_dep_err = zero_dep.decode_receipt(receipt_params);
    let zero_digest_err = zero_digest.decode_receipt(receipt_params);
    let overflow_group_err = overflow_group.decode_receipt(receipt_params);
    let zero_key_err = zero_key.decode_receipt(receipt_params);

    // Assert
    assert_eq!(
        form_mismatch,
        Err(CapsuleAndKeyFormsError::WrappedPieceGroupKeyFormMismatch {
            expected_form: WrappedPieceGroupKeyFormDescriptor::Kmac256Aes256Ctr96Iv32Block,
            actual_form: form,
        })
    );
    assert_eq!(
        empty_err,
        Err(CapsuleAndKeyFormsError::CanonicalCodec(
            CanonicalCodecError::TruncatedHeader {
                needed_bytes: 256,
                actual_bytes: 0,
            }
        ))
    );
    assert_eq!(
        unknown_suite_err,
        Err(CapsuleAndKeyFormsError::UnknownWireCode {
            domain: CapsuleAndKeyFormsDomain::SidecarWrapSuite,
            wire_code: 0,
        })
    );
    assert_eq!(
        mismatched_suite_err,
        Err(CapsuleAndKeyFormsError::WrapSuiteMismatch {
            expected_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
            actual_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
        })
    );
    assert_eq!(
        unknown_layout_err,
        Err(CapsuleAndKeyFormsError::PieceGeometry(
            PieceGeometryError::UnknownCounterLayoutWireCode { wire_code: 0 }
        ))
    );
    assert_eq!(
        mismatched_layout_err,
        Err(CapsuleAndKeyFormsError::CounterLayoutMismatch {
            expected_layout: CounterLayout::AesCtr64Iv64Block,
            actual_layout: CounterLayout::AesCtr96Iv32Block,
        })
    );
    assert_eq!(
        zero_dep_err,
        Err(CapsuleAndKeyFormsError::DeploymentIdentity(
            DeploymentIdentityError::ZeroDeploymentId
        ))
    );
    assert_eq!(
        zero_digest_err,
        Err(CapsuleAndKeyFormsError::DeploymentIdentity(
            DeploymentIdentityError::ZeroParameterSetDigest
        ))
    );
    assert_eq!(
        overflow_group_err,
        Err(CapsuleAndKeyFormsError::PieceGeometry(
            PieceGeometryError::GroupIndexExceedsAddressableCeiling {
                max_index: MAX_GROUP_INDEX,
                actual_index: MAX_GROUP_INDEX + 1,
            }
        ))
    );
    assert_eq!(
        zero_key_err,
        Err(CapsuleAndKeyFormsError::ZeroWrappedPieceGroupKey)
    );
} // wrapped_piece_group_key_decode_receipt_refuses_form_wire_suite_layout_identity_geometry_and_zero_key_corruptions
