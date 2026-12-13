//! Unit tests for `CapsuleProduct::try_new`, `CapsuleProduct::form_descriptor`, and `CapsuleProduct::decode_receipt` across all encode and decode branches (`CR-06`, `CR-08`, `XA-01`).

#![allow(clippy::expect_used, clippy::panic)]

use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};

use crate::credential_forms::{
    BLS12_381_EIP2537_G1_BYTES, CredentialForm, CredentialFormsDomain, CredentialFormsError,
    IdentityScope,
};
use crate::deployment_identity::DeploymentIdentityError;

use super::mock::{DEFAULT_BLS_G1_V_BYTE, canonical_eip2537_g1_bytes};
use super::mock_malformed::{
    NON_ZERO_DIGEST_BYTES, ZERO_BYTES64, capsule_valid_tail_fields, encode_raw_evm_frame,
};
use super::{
    BonehBoyenBls12_381CapsuleMaterialViewOverrides, C12MpCapsuleMaterialViewOverrides,
    CapsuleAndKeyFormsError, CapsuleFormDescriptor, CapsuleProduct,
    CapsuleProductConstructorParamsOverrides, CapsuleProductReceiptParamsOverrides, CapsuleView,
    MAX_C12_MP_CAPSULE_C_A_BYTES, MIN_C12_MP_CAPSULE_C_A_BYTES, MIN_C12_MP_CAPSULE_C_U_BYTES,
    build_boneh_boyen_bls12_381_capsule_material_view, build_c12_mp_capsule_material_view,
    build_capsule_product_constructor_params, build_capsule_product_receipt_params,
};

/// Covers: CR-06, CR-08, XA-01, BRANCH-CAPSULE-ENCODE-FORM-MISMATCH, BRANCH-CAPSULE-ENCODE-ZERO-COMPONENT, BRANCH-CAPSULE-ENCODE-NON-CANONICAL-EIP2537-PADDING, BRANCH-CAPSULE-ENCODE-CODEC-REFUSAL, BRANCH-CAPSULE-ENCODE-VALID, BRANCH-CAPSULE-DECODE-VALID, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR
/// Contract: CapsuleProduct::try_new refuses descriptor/view mismatch, all-zero capsule components, non-canonical EIP-2537 top-16-byte coordinate padding, and out-of-bounds C12-MP slice lengths, and canonically encodes valid capsules across all 6 CapsuleFormDescriptor variants that round-trip through decode_receipt.
/// Arrange: mismatched (C12MpAsset, BonehBoyenBls12_381Asset) params, all-zero C12-MP c_u and BLS12-381 point_v_g1 params, non-canonical EIP-2537 padded point_v_g1 params, undersized (4_095B) C12-MP c_a params, and valid constructor params across all 6 CapsuleFormDescriptor variants.
/// Act: invoke CapsuleProduct::try_new on each invalid input and encode/inspect/decode across all 6 valid CapsuleFormDescriptor variants.
/// Assert: each invalid input returns its exact CapsuleAndKeyFormsError variant (CapsuleFormMismatch, ZeroCapsuleComponent, NonCanonicalEip2537CoordinatePadding, CanonicalCodec(FieldLengthOutOfBounds)), and all 6 valid forms round-trip with exact form_descriptor() and decoded CapsuleView equality.
#[test]
fn capsule_product_try_new_enforces_form_nonzero_eip2537_and_bounds_and_round_trips_all_six_forms()
{
    // Arrange
    let mismatch_params =
        build_capsule_product_constructor_params(CapsuleProductConstructorParamsOverrides {
            form_descriptor: Some(CapsuleFormDescriptor::C12MpAsset),
            view: Some(CapsuleView::BonehBoyenBls12_381Asset(
                build_boneh_boyen_bls12_381_capsule_material_view(
                    BonehBoyenBls12_381CapsuleMaterialViewOverrides::default(),
                ),
            )),
        });
    let zero_c12_params =
        build_capsule_product_constructor_params(CapsuleProductConstructorParamsOverrides {
            form_descriptor: Some(CapsuleFormDescriptor::C12MpAsset),
            view: Some(CapsuleView::C12MpAsset(build_c12_mp_capsule_material_view(
                C12MpCapsuleMaterialViewOverrides {
                    c_u_bytes: Some(vec![0_u8; MIN_C12_MP_CAPSULE_C_U_BYTES]),
                    ..C12MpCapsuleMaterialViewOverrides::default()
                },
            ))),
        });
    let zero_bls_params =
        build_capsule_product_constructor_params(CapsuleProductConstructorParamsOverrides {
            form_descriptor: Some(CapsuleFormDescriptor::BonehBoyenBls12_381Asset),
            view: Some(CapsuleView::BonehBoyenBls12_381Asset(
                build_boneh_boyen_bls12_381_capsule_material_view(
                    BonehBoyenBls12_381CapsuleMaterialViewOverrides {
                        point_v_g1: Some([0_u8; BLS12_381_EIP2537_G1_BYTES]),
                        ..BonehBoyenBls12_381CapsuleMaterialViewOverrides::default()
                    },
                ),
            )),
        });
    let mut dirty_g1 = canonical_eip2537_g1_bytes(DEFAULT_BLS_G1_V_BYTE);
    dirty_g1[15] = 0x01;
    let dirty_padding_params =
        build_capsule_product_constructor_params(CapsuleProductConstructorParamsOverrides {
            form_descriptor: Some(CapsuleFormDescriptor::BonehBoyenBls12_381Entitlement),
            view: Some(CapsuleView::BonehBoyenBls12_381Entitlement(
                build_boneh_boyen_bls12_381_capsule_material_view(
                    BonehBoyenBls12_381CapsuleMaterialViewOverrides {
                        point_v_g1: Some(dirty_g1),
                        ..BonehBoyenBls12_381CapsuleMaterialViewOverrides::default()
                    },
                ),
            )),
        });
    let undersized_c12_params =
        build_capsule_product_constructor_params(CapsuleProductConstructorParamsOverrides {
            form_descriptor: Some(CapsuleFormDescriptor::C12MpAsset),
            view: Some(CapsuleView::C12MpAsset(build_c12_mp_capsule_material_view(
                C12MpCapsuleMaterialViewOverrides {
                    c_a_bytes: Some(vec![0x41_u8; MIN_C12_MP_CAPSULE_C_A_BYTES - 1]),
                    ..C12MpCapsuleMaterialViewOverrides::default()
                },
            ))),
        });

    // Act
    let mismatch_err = CapsuleProduct::try_new(mismatch_params);
    let zero_c12_err = CapsuleProduct::try_new(zero_c12_params);
    let zero_bls_err = CapsuleProduct::try_new(zero_bls_params);
    let dirty_padding_err = CapsuleProduct::try_new(dirty_padding_params);
    let undersized_c12_err = CapsuleProduct::try_new(undersized_c12_params);

    // Assert
    assert_eq!(
        mismatch_err,
        Err(CapsuleAndKeyFormsError::CapsuleFormMismatch {
            expected_form: CapsuleFormDescriptor::C12MpAsset,
            actual_form: CapsuleFormDescriptor::BonehBoyenBls12_381Asset,
        })
    );
    assert_eq!(
        zero_c12_err,
        Err(CapsuleAndKeyFormsError::ZeroCapsuleComponent)
    );
    assert_eq!(
        zero_bls_err,
        Err(CapsuleAndKeyFormsError::ZeroCapsuleComponent)
    );
    assert_eq!(
        dirty_padding_err,
        Err(CapsuleAndKeyFormsError::NonCanonicalEip2537CoordinatePadding)
    );
    assert_eq!(
        undersized_c12_err,
        Err(CapsuleAndKeyFormsError::CanonicalCodec(
            CanonicalCodecError::FieldLengthOutOfBounds {
                index: 3,
                min_bytes: MIN_C12_MP_CAPSULE_C_A_BYTES,
                max_bytes: MAX_C12_MP_CAPSULE_C_A_BYTES,
                actual_bytes: MIN_C12_MP_CAPSULE_C_A_BYTES - 1,
            }
        ))
    );

    for form in CapsuleFormDescriptor::ALL {
        let valid_params =
            build_capsule_product_constructor_params(CapsuleProductConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: None,
            });
        let expected_view = valid_params.view.clone();
        let product = CapsuleProduct::try_new(valid_params).expect("valid capsule encodes");
        assert_eq!(product.form_descriptor(), form);
        let decoded = product
            .decode_receipt(build_capsule_product_receipt_params(
                CapsuleProductReceiptParamsOverrides {
                    accepted_form: Some(form),
                },
            ))
            .expect("valid capsule decodes");
        assert_eq!(decoded, expected_view);
    }
} // capsule_product_try_new_enforces_form_nonzero_eip2537_and_bounds_and_round_trips_all_six_forms

/// Covers: CR-06, CR-08, XA-01, BRANCH-CAPSULE-DECODE-FORM-MISMATCH, BRANCH-CAPSULE-DECODE-CODEC-REFUSAL, BRANCH-CAPSULE-DECODE-WIRE-HEADER-REFUSAL, BRANCH-CAPSULE-DECODE-ZERO-DIGEST-REFUSAL, BRANCH-CAPSULE-DECODE-ZERO-COMPONENT, BRANCH-CAPSULE-DECODE-NON-CANONICAL-EIP2537-PADDING
/// Contract: CapsuleProduct::decode_receipt refuses unaccepted form descriptors, empty/corrupt EvmAbiCodec wire bytes, unknown or mismatched credential_form and identity_scope wire codes, all-zero parameter_set_digest, all-zero capsule components, and non-canonical EIP-2537 coordinate padding.
/// Arrange: valid BonehBoyenBls12_381Asset CapsuleProduct, empty 0-byte wire product, unknown/mismatched header wire products, zero-digest wire product, zero-component wire product, and dirty-EIP-2537-padding wire product under BonehBoyenBls12_381Asset.
/// Act: invoke decode_receipt across the mismatched accepted_form and each corrupted CapsuleProduct instance.
/// Assert: each decode_receipt call returns the exact expected CapsuleAndKeyFormsError variant (CapsuleFormMismatch, CanonicalCodec(TruncatedHeader), CredentialForms(UnknownWireCode), CredentialFormMismatch, IdentityScopeMismatch, DeploymentIdentity(ZeroParameterSetDigest), ZeroCapsuleComponent, NonCanonicalEip2537CoordinatePadding).
#[test]
fn capsule_product_decode_receipt_refuses_mismatched_form_corrupt_wire_zero_digest_zero_component_and_dirty_padding()
 {
    // Arrange
    let target_form = CapsuleFormDescriptor::BonehBoyenBls12_381Asset;
    let schema = target_form.schema().expect("BLS12-381 capsule schema");
    let valid_tail = capsule_valid_tail_fields(target_form);
    let receipt_params =
        build_capsule_product_receipt_params(CapsuleProductReceiptParamsOverrides {
            accepted_form: Some(target_form),
        });

    let valid_capsule = CapsuleProduct::try_new(build_capsule_product_constructor_params(
        CapsuleProductConstructorParamsOverrides {
            form_descriptor: Some(target_form),
            view: None,
        },
    ))
    .expect("valid capsule");

    let empty_wire_product = CapsuleProduct {
        form_descriptor: target_form,
        encoding: Vec::new(),
    };

    let mut unknown_cf_fields = vec![
        FieldValue::Uint8(0_u8),
        FieldValue::Uint8(IdentityScope::AssetScope.wire_code()),
        FieldValue::Bytes64(NON_ZERO_DIGEST_BYTES),
    ];
    unknown_cf_fields.extend(valid_tail.clone());
    let unknown_cf_product = CapsuleProduct {
        form_descriptor: target_form,
        encoding: encode_raw_evm_frame(&schema, unknown_cf_fields),
    };

    let mut mismatched_cf_fields = vec![
        FieldValue::Uint8(CredentialForm::BonehBoyenBn254Asset.wire_code()),
        FieldValue::Uint8(IdentityScope::AssetScope.wire_code()),
        FieldValue::Bytes64(NON_ZERO_DIGEST_BYTES),
    ];
    mismatched_cf_fields.extend(valid_tail.clone());
    let mismatched_cf_product = CapsuleProduct {
        form_descriptor: target_form,
        encoding: encode_raw_evm_frame(&schema, mismatched_cf_fields),
    };

    let mut mismatched_scope_fields = vec![
        FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Asset.wire_code()),
        FieldValue::Uint8(IdentityScope::EntitlementScope.wire_code()),
        FieldValue::Bytes64(NON_ZERO_DIGEST_BYTES),
    ];
    mismatched_scope_fields.extend(valid_tail.clone());
    let mismatched_scope_product = CapsuleProduct {
        form_descriptor: target_form,
        encoding: encode_raw_evm_frame(&schema, mismatched_scope_fields),
    };

    let mut zero_digest_fields = vec![
        FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Asset.wire_code()),
        FieldValue::Uint8(IdentityScope::AssetScope.wire_code()),
        FieldValue::Bytes64(ZERO_BYTES64),
    ];
    zero_digest_fields.extend(valid_tail.clone());
    let zero_digest_product = CapsuleProduct {
        form_descriptor: target_form,
        encoding: encode_raw_evm_frame(&schema, zero_digest_fields),
    };

    let mut zero_comp_tail = valid_tail.clone();
    zero_comp_tail[1] = FieldValue::Bytes(vec![0_u8; BLS12_381_EIP2537_G1_BYTES]);
    let mut zero_comp_fields = vec![
        FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Asset.wire_code()),
        FieldValue::Uint8(IdentityScope::AssetScope.wire_code()),
        FieldValue::Bytes64(NON_ZERO_DIGEST_BYTES),
    ];
    zero_comp_fields.extend(zero_comp_tail);
    let zero_comp_product = CapsuleProduct {
        form_descriptor: target_form,
        encoding: encode_raw_evm_frame(&schema, zero_comp_fields),
    };

    let mut dirty_pad_tail = valid_tail;
    let mut dirty_v = canonical_eip2537_g1_bytes(DEFAULT_BLS_G1_V_BYTE).to_vec();
    dirty_v[64] = 0x80;
    dirty_pad_tail[1] = FieldValue::Bytes(dirty_v);
    let mut dirty_pad_fields = vec![
        FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Asset.wire_code()),
        FieldValue::Uint8(IdentityScope::AssetScope.wire_code()),
        FieldValue::Bytes64(NON_ZERO_DIGEST_BYTES),
    ];
    dirty_pad_fields.extend(dirty_pad_tail);
    let dirty_pad_product = CapsuleProduct {
        form_descriptor: target_form,
        encoding: encode_raw_evm_frame(&schema, dirty_pad_fields),
    };

    // Act
    let form_mismatch = valid_capsule.decode_receipt(build_capsule_product_receipt_params(
        CapsuleProductReceiptParamsOverrides {
            accepted_form: Some(CapsuleFormDescriptor::BonehBoyenBn254Asset),
        },
    ));
    let empty_err = empty_wire_product.decode_receipt(receipt_params);
    let unknown_cf_err = unknown_cf_product.decode_receipt(receipt_params);
    let mismatched_cf_err = mismatched_cf_product.decode_receipt(receipt_params);
    let mismatched_scope_err = mismatched_scope_product.decode_receipt(receipt_params);
    let zero_digest_err = zero_digest_product.decode_receipt(receipt_params);
    let zero_comp_err = zero_comp_product.decode_receipt(receipt_params);
    let dirty_pad_err = dirty_pad_product.decode_receipt(receipt_params);

    // Assert
    assert_eq!(
        form_mismatch,
        Err(CapsuleAndKeyFormsError::CapsuleFormMismatch {
            expected_form: CapsuleFormDescriptor::BonehBoyenBn254Asset,
            actual_form: target_form,
        })
    );
    assert_eq!(
        empty_err,
        Err(CapsuleAndKeyFormsError::CanonicalCodec(
            CanonicalCodecError::TruncatedHeader {
                needed_bytes: 224,
                actual_bytes: 0,
            }
        ))
    );
    assert_eq!(
        unknown_cf_err,
        Err(CapsuleAndKeyFormsError::CredentialForms(
            CredentialFormsError::UnknownWireCode {
                domain: CredentialFormsDomain::CredentialForm,
                wire_code: 0,
            }
        ))
    );
    assert_eq!(
        mismatched_cf_err,
        Err(CapsuleAndKeyFormsError::CredentialFormMismatch {
            expected_form: CredentialForm::BonehBoyenBls12_381Asset,
            actual_form: CredentialForm::BonehBoyenBn254Asset,
        })
    );
    assert_eq!(
        mismatched_scope_err,
        Err(CapsuleAndKeyFormsError::IdentityScopeMismatch {
            expected_scope: IdentityScope::AssetScope,
            actual_scope: IdentityScope::EntitlementScope,
        })
    );
    assert_eq!(
        zero_digest_err,
        Err(CapsuleAndKeyFormsError::DeploymentIdentity(
            DeploymentIdentityError::ZeroParameterSetDigest
        ))
    );
    assert_eq!(
        zero_comp_err,
        Err(CapsuleAndKeyFormsError::ZeroCapsuleComponent)
    );
    assert_eq!(
        dirty_pad_err,
        Err(CapsuleAndKeyFormsError::NonCanonicalEip2537CoordinatePadding)
    );
} // capsule_product_decode_receipt_refuses_mismatched_form_corrupt_wire_zero_digest_zero_component_and_dirty_padding
