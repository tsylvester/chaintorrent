//! Unit tests for `CapsuleProduct::try_new`, `CapsuleProduct::form_descriptor`, and `CapsuleProduct::decode_receipt` across all encode and decode branches (`CR-06@v2`, `CR-08@v2`, `R01`, `XA-01@v2`).

#![allow(clippy::expect_used, clippy::panic)]

use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};

use crate::credential_forms::{
    BLS12_381_EIP2537_G1_BYTES, CredentialForm, CredentialFormsDomain, CredentialFormsError,
    IdentityScope,
};
use crate::deployment_identity::{
    DeploymentIdentityError, ParameterSetDigestConstructorParamsOverrides,
    build_parameter_set_digest,
};

use super::mock::{DEFAULT_BLS_G1_V_BYTE, canonical_eip2537_g1_bytes};
use super::mock_malformed::{
    NON_ZERO_DIGEST_BYTES, ZERO_BYTES64, capsule_valid_tail_fields, encode_versioned_raw_evm_frame,
    prepend_version_tag, strip_version_tag,
};
use super::products_capsule::{checked_field_sum, decode_capsule_from_tail};
use super::{
    BLS12_381_CAPSULE_ENCODED_BYTES, BN254_CAPSULE_ENCODED_BYTES,
    BonehBoyenBls12_381CapsuleMaterialViewOverrides, C12MpCapsuleMaterialViewOverrides,
    CapsuleAndKeyFormsEncodingVersion, CapsuleAndKeyFormsError, CapsuleFormDescriptor,
    CapsuleProduct, CapsuleProductConstructorParamsOverrides, CapsuleProductReceiptParamsOverrides,
    CapsuleView, MAX_C12_MP_CAPSULE_C_A_BYTES, MIN_C12_MP_CAPSULE_C_A_BYTES,
    MIN_C12_MP_CAPSULE_C_U_BYTES, build_boneh_boyen_bls12_381_capsule_material_view,
    build_c12_mp_capsule_material_view, build_capsule_product_constructor_params,
    build_capsule_product_receipt_params,
};

/// Covers: CR-06@v2, CR-08@v2, R01, XA-01@v2, BRANCH-CAPSULE-ENCODE-FORM-MISMATCH@v2, BRANCH-CAPSULE-ENCODE-ZERO-COMPONENT@v2, BRANCH-CAPSULE-ENCODE-NON-CANONICAL-EIP2537-PADDING, BRANCH-CAPSULE-ENCODE-CODEC-REFUSAL@v2, BRANCH-CAPSULE-ENCODE-VALID@v2, BRANCH-CAPSULE-DECODE-VALID@v2, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR
/// Contract: CapsuleProduct::try_new refuses descriptor/view mismatch, all-zero capsule components, non-canonical EIP-2537 top-16-byte coordinate padding, and out-of-bounds C12-MP slice lengths, and canonically V1-version-frames and ABI-encodes valid O(1) capsules across all 7 CapsuleFormDescriptor variants that round-trip through decode_receipt.
/// Arrange: mismatched (C12MpCat5Asset, BonehBoyenBls12_381Asset) params, all-zero C12-MP (C12MpCat5Asset and C12MpCat3Asset) c_u and BLS12-381 point_v_g1 params, non-canonical EIP-2537 padded point_v_g1 params, undersized (4_095B) C12-MP c_a params, and valid constructor params across all 7 CapsuleFormDescriptor variants.
/// Act: invoke CapsuleProduct::try_new on each invalid input and encode/inspect/decode across all 7 valid CapsuleFormDescriptor variants.
/// Assert: each invalid input returns its exact CapsuleAndKeyFormsError variant (CapsuleFormMismatch, ZeroCapsuleComponent, NonCanonicalEip2537CoordinatePadding, CanonicalCodec(FieldLengthOutOfBounds)), and all 7 valid forms carry leading V1 wire tag 1_u8, exact *ENCODED_BYTES fixed widths where applicable, and round-trip with exact form_descriptor() and decoded CapsuleView equality.
#[test]
fn capsule_product_try_new_enforces_form_nonzero_eip2537_and_bounds_and_round_trips_all_seven_forms()
 {
    // Arrange
    let undersized_c_a_len = MIN_C12_MP_CAPSULE_C_A_BYTES.saturating_sub(1);
    let mismatch_params =
        build_capsule_product_constructor_params(CapsuleProductConstructorParamsOverrides {
            form_descriptor: Some(CapsuleFormDescriptor::C12MpCat5Asset),
            view: Some(CapsuleView::BonehBoyenBls12_381Asset(
                build_boneh_boyen_bls12_381_capsule_material_view(
                    BonehBoyenBls12_381CapsuleMaterialViewOverrides::default(),
                ),
            )),
        });
    let zero_c12_cat5_params =
        build_capsule_product_constructor_params(CapsuleProductConstructorParamsOverrides {
            form_descriptor: Some(CapsuleFormDescriptor::C12MpCat5Asset),
            view: Some(CapsuleView::C12MpCat5Asset(
                build_c12_mp_capsule_material_view(C12MpCapsuleMaterialViewOverrides {
                    c_u_bytes: Some(vec![0_u8; MIN_C12_MP_CAPSULE_C_U_BYTES]),
                    ..C12MpCapsuleMaterialViewOverrides::default()
                }),
            )),
        });
    let zero_c12_cat3_params =
        build_capsule_product_constructor_params(CapsuleProductConstructorParamsOverrides {
            form_descriptor: Some(CapsuleFormDescriptor::C12MpCat3Asset),
            view: Some(CapsuleView::C12MpCat3Asset(
                build_c12_mp_capsule_material_view(C12MpCapsuleMaterialViewOverrides {
                    c_u_bytes: Some(vec![0_u8; MIN_C12_MP_CAPSULE_C_U_BYTES]),
                    ..C12MpCapsuleMaterialViewOverrides::default()
                }),
            )),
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
            form_descriptor: Some(CapsuleFormDescriptor::C12MpCat3Asset),
            view: Some(CapsuleView::C12MpCat3Asset(
                build_c12_mp_capsule_material_view(C12MpCapsuleMaterialViewOverrides {
                    c_a_bytes: Some(vec![0x41_u8; undersized_c_a_len]),
                    ..C12MpCapsuleMaterialViewOverrides::default()
                }),
            )),
        });

    // Act
    let mismatch_err = CapsuleProduct::try_new(mismatch_params);
    let zero_c12_cat5_err = CapsuleProduct::try_new(zero_c12_cat5_params);
    let zero_c12_cat3_err = CapsuleProduct::try_new(zero_c12_cat3_params);
    let zero_bls_err = CapsuleProduct::try_new(zero_bls_params);
    let dirty_padding_err = CapsuleProduct::try_new(dirty_padding_params);
    let undersized_c12_err = CapsuleProduct::try_new(undersized_c12_params);

    // Assert
    assert_eq!(
        mismatch_err,
        Err(CapsuleAndKeyFormsError::CapsuleFormMismatch {
            expected_form: CapsuleFormDescriptor::C12MpCat5Asset,
            actual_form: CapsuleFormDescriptor::BonehBoyenBls12_381Asset,
        })
    );
    assert_eq!(
        zero_c12_cat5_err,
        Err(CapsuleAndKeyFormsError::ZeroCapsuleComponent)
    );
    assert_eq!(
        zero_c12_cat3_err,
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
                actual_bytes: undersized_c_a_len,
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
        assert_eq!(
            product.encoding.first().copied(),
            Some(CapsuleAndKeyFormsEncodingVersion::V1.wire_code())
        );
        match form {
            CapsuleFormDescriptor::BonehBoyenBls12_381Asset
            | CapsuleFormDescriptor::BonehBoyenBls12_381Entitlement => {
                assert_eq!(product.encoding.len(), BLS12_381_CAPSULE_ENCODED_BYTES);
            }
            CapsuleFormDescriptor::BonehBoyenBn254Asset
            | CapsuleFormDescriptor::BonehBoyenBn254Entitlement => {
                assert_eq!(product.encoding.len(), BN254_CAPSULE_ENCODED_BYTES);
            }
            CapsuleFormDescriptor::C12MpCat5Asset
            | CapsuleFormDescriptor::C12MpCat3Asset
            | CapsuleFormDescriptor::AlternativeDDualEntitlement => {}
        }
        let decoded = product
            .decode_receipt(build_capsule_product_receipt_params(
                CapsuleProductReceiptParamsOverrides {
                    accepted_form: Some(form),
                },
            ))
            .expect("valid capsule decodes");
        assert_eq!(decoded, expected_view);
    }
} // capsule_product_try_new_enforces_form_nonzero_eip2537_and_bounds_and_round_trips_all_seven_forms

/// Covers: CR-06@v2, CR-08@v2, XA-01@v2, BRANCH-CAPSULE-DECODE-FORM-MISMATCH@v2, BRANCH-CAPSULE-DECODE-EMPTY-ENCODING, BRANCH-CAPSULE-DECODE-UNSUPPORTED-VERSION, BRANCH-CAPSULE-DECODE-CODEC-REFUSAL@v2, BRANCH-CAPSULE-DECODE-WIRE-HEADER-REFUSAL@v2, BRANCH-CAPSULE-DECODE-ZERO-DIGEST-REFUSAL@v2, BRANCH-CAPSULE-DECODE-ZERO-COMPONENT@v2, BRANCH-CAPSULE-DECODE-NON-CANONICAL-EIP2537-PADDING@v2
/// Contract: CapsuleProduct::decode_receipt refuses unaccepted form descriptors, empty 0-byte product buffers, unsupported encoding-version wire tags, V1-prefixed empty/corrupt EvmAbiCodec wire bytes, unknown or mismatched credential_form and identity_scope wire codes, all-zero parameter_set_digest, all-zero capsule components, and non-canonical EIP-2537 coordinate padding, and checked_field_sum / decode_capsule_from_tail refuse overflowing field-index sums with DigestTranscriptLengthOverflow.
/// Arrange: valid BonehBoyenBls12_381Asset CapsuleProduct, empty 0-byte wire product, 0_u8 and 2_u8 versioned products, 1-byte [1_u8] V1 empty-ABI product, unknown/mismatched header wire products, zero-digest wire product, zero-component wire product, dirty-EIP-2537-padding wire product under BonehBoyenBls12_381Asset, and usize::MAX field-index overflow inputs.
/// Act: invoke decode_receipt across the mismatched accepted_form and each corrupted CapsuleProduct instance, plus checked_field_sum(usize::MAX, 1) and decode_capsule_from_tail(..., usize::MAX).
/// Assert: each decode_receipt call returns the exact expected CapsuleAndKeyFormsError variant (CapsuleFormMismatch, EmptyProductEncoding, UnsupportedEncodingVersion, CanonicalCodec(TruncatedHeader), CredentialForms(UnknownWireCode), CredentialFormMismatch, IdentityScopeMismatch, DeploymentIdentity(ZeroParameterSetDigest), ZeroCapsuleComponent, NonCanonicalEip2537CoordinatePadding), and both checked_field_sum(usize::MAX, 1) and decode_capsule_from_tail(..., usize::MAX) return Err(CapsuleAndKeyFormsError::DigestTranscriptLengthOverflow { context_bytes: usize::MAX, encoding_bytes: 1 }).
#[test]
fn capsule_product_decode_receipt_refuses_mismatched_form_empty_bad_version_corrupt_wire_zero_digest_zero_component_and_dirty_padding()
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
    let canonical_abi = strip_version_tag(&valid_capsule.encoding);

    let empty_wire_product = CapsuleProduct {
        form_descriptor: target_form,
        encoding: Vec::new(),
    };
    let zero_version_product = CapsuleProduct {
        form_descriptor: target_form,
        encoding: prepend_version_tag(0_u8, &canonical_abi),
    };
    let future_version_product = CapsuleProduct {
        form_descriptor: target_form,
        encoding: prepend_version_tag(2_u8, &canonical_abi),
    };
    let empty_v1_abi_product = CapsuleProduct {
        form_descriptor: target_form,
        encoding: vec![CapsuleAndKeyFormsEncodingVersion::V1.wire_code()],
    };

    let mut unknown_cf_fields = vec![
        FieldValue::Uint8(0_u8),
        FieldValue::Uint8(IdentityScope::Asset.wire_code()),
        FieldValue::Bytes64(NON_ZERO_DIGEST_BYTES),
    ];
    unknown_cf_fields.extend(valid_tail.clone());
    let unknown_cf_product = CapsuleProduct {
        form_descriptor: target_form,
        encoding: encode_versioned_raw_evm_frame(&schema, unknown_cf_fields),
    };

    let mut mismatched_cf_fields = vec![
        FieldValue::Uint8(CredentialForm::BonehBoyenBn254Asset.wire_code()),
        FieldValue::Uint8(IdentityScope::Asset.wire_code()),
        FieldValue::Bytes64(NON_ZERO_DIGEST_BYTES),
    ];
    mismatched_cf_fields.extend(valid_tail.clone());
    let mismatched_cf_product = CapsuleProduct {
        form_descriptor: target_form,
        encoding: encode_versioned_raw_evm_frame(&schema, mismatched_cf_fields),
    };

    let mut mismatched_scope_fields = vec![
        FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Asset.wire_code()),
        FieldValue::Uint8(IdentityScope::Entitlement.wire_code()),
        FieldValue::Bytes64(NON_ZERO_DIGEST_BYTES),
    ];
    mismatched_scope_fields.extend(valid_tail.clone());
    let mismatched_scope_product = CapsuleProduct {
        form_descriptor: target_form,
        encoding: encode_versioned_raw_evm_frame(&schema, mismatched_scope_fields),
    };

    let mut zero_digest_fields = vec![
        FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Asset.wire_code()),
        FieldValue::Uint8(IdentityScope::Asset.wire_code()),
        FieldValue::Bytes64(ZERO_BYTES64),
    ];
    zero_digest_fields.extend(valid_tail.clone());
    let zero_digest_product = CapsuleProduct {
        form_descriptor: target_form,
        encoding: encode_versioned_raw_evm_frame(&schema, zero_digest_fields),
    };

    let mut zero_comp_tail = valid_tail.clone();
    zero_comp_tail[1] = FieldValue::Bytes(vec![0_u8; BLS12_381_EIP2537_G1_BYTES]);
    let mut zero_comp_fields = vec![
        FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Asset.wire_code()),
        FieldValue::Uint8(IdentityScope::Asset.wire_code()),
        FieldValue::Bytes64(NON_ZERO_DIGEST_BYTES),
    ];
    zero_comp_fields.extend(zero_comp_tail);
    let zero_comp_product = CapsuleProduct {
        form_descriptor: target_form,
        encoding: encode_versioned_raw_evm_frame(&schema, zero_comp_fields),
    };

    let mut dirty_pad_tail = valid_tail.clone();
    let mut dirty_v = canonical_eip2537_g1_bytes(DEFAULT_BLS_G1_V_BYTE).to_vec();
    dirty_v[64] = 0x80;
    dirty_pad_tail[1] = FieldValue::Bytes(dirty_v);
    let mut dirty_pad_fields = vec![
        FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Asset.wire_code()),
        FieldValue::Uint8(IdentityScope::Asset.wire_code()),
        FieldValue::Bytes64(NON_ZERO_DIGEST_BYTES),
    ];
    dirty_pad_fields.extend(dirty_pad_tail);
    let dirty_pad_product = CapsuleProduct {
        form_descriptor: target_form,
        encoding: encode_versioned_raw_evm_frame(&schema, dirty_pad_fields),
    };
    let overflow_digest =
        build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default());

    // Act
    let form_mismatch = valid_capsule.decode_receipt(build_capsule_product_receipt_params(
        CapsuleProductReceiptParamsOverrides {
            accepted_form: Some(CapsuleFormDescriptor::BonehBoyenBn254Asset),
        },
    ));
    let empty_err = empty_wire_product.decode_receipt(receipt_params);
    let zero_ver_err = zero_version_product.decode_receipt(receipt_params);
    let future_ver_err = future_version_product.decode_receipt(receipt_params);
    let empty_v1_abi_err = empty_v1_abi_product.decode_receipt(receipt_params);
    let unknown_cf_err = unknown_cf_product.decode_receipt(receipt_params);
    let mismatched_cf_err = mismatched_cf_product.decode_receipt(receipt_params);
    let mismatched_scope_err = mismatched_scope_product.decode_receipt(receipt_params);
    let zero_digest_err = zero_digest_product.decode_receipt(receipt_params);
    let zero_comp_err = zero_comp_product.decode_receipt(receipt_params);
    let dirty_pad_err = dirty_pad_product.decode_receipt(receipt_params);
    let sum_overflow_err = checked_field_sum(usize::MAX, 1);
    let tail_overflow_err =
        decode_capsule_from_tail(target_form, overflow_digest, &valid_tail, usize::MAX);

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
        Err(CapsuleAndKeyFormsError::EmptyProductEncoding)
    );
    assert_eq!(
        zero_ver_err,
        Err(CapsuleAndKeyFormsError::UnsupportedEncodingVersion { wire_code: 0 })
    );
    assert_eq!(
        future_ver_err,
        Err(CapsuleAndKeyFormsError::UnsupportedEncodingVersion { wire_code: 2 })
    );
    assert_eq!(
        empty_v1_abi_err,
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
            expected_scope: IdentityScope::Asset,
            actual_scope: IdentityScope::Entitlement,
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
    assert_eq!(
        sum_overflow_err,
        Err(CapsuleAndKeyFormsError::DigestTranscriptLengthOverflow {
            context_bytes: usize::MAX,
            encoding_bytes: 1,
        })
    );
    assert_eq!(
        tail_overflow_err,
        Err(CapsuleAndKeyFormsError::DigestTranscriptLengthOverflow {
            context_bytes: usize::MAX,
            encoding_bytes: 1,
        })
    );
} // capsule_product_decode_receipt_refuses_mismatched_form_empty_bad_version_corrupt_wire_zero_digest_zero_component_and_dirty_padding
