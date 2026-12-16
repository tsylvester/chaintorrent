//! Unit tests for `ParameterSetProduct` form encoder (`try_new`), descriptor reader (`form_descriptor`), and receipt-decoder conformance check (`decode_receipt`).

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use canonical_codec::evm_abi::EVM_ABI_WORD_BYTES;
use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};

use crate::deployment_identity::{BYTES64_IDENTIFIER_BYTES, DeploymentIdentityError};

use super::mock::{
    DEFAULT_BLS_G1_BYTE, DEFAULT_BLS_G2_BYTE, DEFAULT_HINT_Z_PUB_BYTE, DEFAULT_MATRIX_A_BYTE,
    DEFAULT_SYNDROME_U_BYTE, canonical_eip2537_g1_bytes, canonical_eip2537_g2_bytes,
};
use super::mock_malformed::{encode_versioned_raw_evm_frame, prepend_v1_tag};
use super::{
    AlternativeDParameterSetMaterialViewOverrides, BLS12_381_EIP2537_G1_BYTES,
    BN254_EIP196_G1_BYTES, BonehBoyenBls12_381ParameterSetMaterialViewOverrides,
    BonehBoyenBn254ParameterSetMaterialViewOverrides, C12MpParameterSetMaterialViewOverrides,
    CredentialForm, CredentialFormsDomain, CredentialFormsError, IdentityScope,
    MAX_ALTERNATIVE_D_PARAMETER_SET_ENCODED_BYTES, MAX_C12_MP_HINT_Z_PUB_BYTES,
    MAX_C12_MP_MATRIX_A_BYTES, MAX_C12_MP_PARAMETER_SET_ABI_BYTES,
    MAX_C12_MP_PARAMETER_SET_ENCODED_BYTES, MAX_C12_MP_SYNDROME_U_BYTES, MIN_C12_MP_MATRIX_A_BYTES,
    ParameterSetFormDescriptor, ParameterSetProduct, ParameterSetProductConstructorParamsOverrides,
    ParameterSetProductReceiptParamsOverrides, ParameterSetView,
    build_alternative_d_parameter_set_material_view,
    build_boneh_boyen_bls12_381_parameter_set_material_view,
    build_boneh_boyen_bn254_parameter_set_material_view, build_c12_mp_parameter_set_material_view,
    build_parameter_set_product, build_parameter_set_product_constructor_params,
    build_parameter_set_product_receipt_params,
};

/// Covers: CD-08@v2, CR-08@v3, XA-01@v3, BRANCH-PARAMETER-SET-ENCODE-FORM-MISMATCH@v2, BRANCH-PARAMETER-SET-ENCODE-ZERO-COMPONENT@v2, BRANCH-PARAMETER-SET-ENCODE-NON-CANONICAL-EIP2537-PADDING, BRANCH-PARAMETER-SET-ENCODE-CODEC-REFUSAL@v3, BRANCH-PARAMETER-SET-ENCODE-VALID@v3, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR
/// Contract: ParameterSetProduct::try_new refuses form/view mismatches, all-zero C12-MP or BonehBoyen components, non-canonical EIP-2537 BLS12-381 top-16-byte padding, and out-of-bounds C12-MP slice lengths (including above 786_432-byte MAX_C12_MP_MATRIX_A_BYTES), and canonically encodes all seven valid forms up to the 942_401 and 943_617-byte V1 versioned ceilings while preserving form_descriptor.
/// Arrange: form-mismatched constructor params, all-zero C12MpCat5Asset matrix_a and BN254 g1 views, dirty-padding BLS12-381 u0 and AlternativeD hpub views, under-min C12MpCat3Asset and over-max (786_433 B) C12MpCat5Asset matrix_a views, valid views across all seven ParameterSetFormDescriptor variants, and exact upper-bound 786_432-byte matrix_a C12MpCat5Asset and AlternativeDDualEntitlement views.
/// Act: invoke ParameterSetProduct::try_new across every refusal and valid input and query form_descriptor() and versioned encoding length.
/// Assert: each refusal returns its exact typed CredentialFormsError variant, all seven valid parameter-set forms succeed with matching form_descriptor(), and exact upper-bound C12MpCat5Asset and AlternativeDDualEntitlement products reach 942_401 and 943_617 encoded bytes.
#[test]
fn parameter_set_try_new_enforces_form_nonzero_eip2537_padding_and_codec_bounds() {
    // Arrange
    let mismatch_params = build_parameter_set_product_constructor_params(
        ParameterSetProductConstructorParamsOverrides {
            form_descriptor: Some(ParameterSetFormDescriptor::C12MpCat5Asset),
            view: Some(ParameterSetView::BonehBoyenBls12_381Asset(
                build_boneh_boyen_bls12_381_parameter_set_material_view(
                    BonehBoyenBls12_381ParameterSetMaterialViewOverrides::default(),
                ),
            )),
        },
    );
    let zero_c12_params = build_parameter_set_product_constructor_params(
        ParameterSetProductConstructorParamsOverrides {
            form_descriptor: Some(ParameterSetFormDescriptor::C12MpCat5Asset),
            view: Some(ParameterSetView::C12MpCat5Asset(
                build_c12_mp_parameter_set_material_view(C12MpParameterSetMaterialViewOverrides {
                    matrix_a_bytes: Some(vec![0_u8; MIN_C12_MP_MATRIX_A_BYTES]),
                    ..C12MpParameterSetMaterialViewOverrides::default()
                }),
            )),
        },
    );
    let zero_bn254_params = build_parameter_set_product_constructor_params(
        ParameterSetProductConstructorParamsOverrides {
            form_descriptor: Some(ParameterSetFormDescriptor::BonehBoyenBn254Asset),
            view: Some(ParameterSetView::BonehBoyenBn254Asset(
                build_boneh_boyen_bn254_parameter_set_material_view(
                    BonehBoyenBn254ParameterSetMaterialViewOverrides {
                        g1: Some([0_u8; BN254_EIP196_G1_BYTES]),
                        ..BonehBoyenBn254ParameterSetMaterialViewOverrides::default()
                    },
                ),
            )),
        },
    );
    let mut dirty_g1 = canonical_eip2537_g1_bytes(DEFAULT_BLS_G1_BYTE);
    dirty_g1[15] = 0x01;
    let dirty_bls_params = build_parameter_set_product_constructor_params(
        ParameterSetProductConstructorParamsOverrides {
            form_descriptor: Some(ParameterSetFormDescriptor::BonehBoyenBls12_381Asset),
            view: Some(ParameterSetView::BonehBoyenBls12_381Asset(
                build_boneh_boyen_bls12_381_parameter_set_material_view(
                    BonehBoyenBls12_381ParameterSetMaterialViewOverrides {
                        u0: Some(dirty_g1),
                        ..BonehBoyenBls12_381ParameterSetMaterialViewOverrides::default()
                    },
                ),
            )),
        },
    );
    let mut dirty_g2 = canonical_eip2537_g2_bytes(DEFAULT_BLS_G2_BYTE);
    dirty_g2[192] = 0x80;
    let dirty_alt_d_params = build_parameter_set_product_constructor_params(
        ParameterSetProductConstructorParamsOverrides {
            form_descriptor: Some(ParameterSetFormDescriptor::AlternativeDDualEntitlement),
            view: Some(ParameterSetView::AlternativeDDualEntitlement(
                build_alternative_d_parameter_set_material_view(
                    AlternativeDParameterSetMaterialViewOverrides {
                        hpub: Some(dirty_g2),
                        ..AlternativeDParameterSetMaterialViewOverrides::default()
                    },
                ),
            )),
        },
    );
    let under_min_c12_params = build_parameter_set_product_constructor_params(
        ParameterSetProductConstructorParamsOverrides {
            form_descriptor: Some(ParameterSetFormDescriptor::C12MpCat3Asset),
            view: Some(ParameterSetView::C12MpCat3Asset(
                build_c12_mp_parameter_set_material_view(C12MpParameterSetMaterialViewOverrides {
                    matrix_a_bytes: Some(vec![
                        DEFAULT_MATRIX_A_BYTE;
                        MIN_C12_MP_MATRIX_A_BYTES - 1
                    ]),
                    ..C12MpParameterSetMaterialViewOverrides::default()
                }),
            )),
        },
    );
    let over_max_c12_params = build_parameter_set_product_constructor_params(
        ParameterSetProductConstructorParamsOverrides {
            form_descriptor: Some(ParameterSetFormDescriptor::C12MpCat5Asset),
            view: Some(ParameterSetView::C12MpCat5Asset(
                build_c12_mp_parameter_set_material_view(C12MpParameterSetMaterialViewOverrides {
                    matrix_a_bytes: Some(vec![
                        DEFAULT_MATRIX_A_BYTE;
                        MAX_C12_MP_MATRIX_A_BYTES + 1
                    ]),
                    ..C12MpParameterSetMaterialViewOverrides::default()
                }),
            )),
        },
    );

    let max_c12_params = build_parameter_set_product_constructor_params(
        ParameterSetProductConstructorParamsOverrides {
            form_descriptor: Some(ParameterSetFormDescriptor::C12MpCat5Asset),
            view: Some(ParameterSetView::C12MpCat5Asset(
                build_c12_mp_parameter_set_material_view(C12MpParameterSetMaterialViewOverrides {
                    matrix_a_bytes: Some(vec![DEFAULT_MATRIX_A_BYTE; MAX_C12_MP_MATRIX_A_BYTES]),
                    target_syndrome_u_bytes: Some(vec![
                        DEFAULT_SYNDROME_U_BYTE;
                        MAX_C12_MP_SYNDROME_U_BYTES
                    ]),
                    public_hint_z_pub_bytes: Some(vec![
                        DEFAULT_HINT_Z_PUB_BYTE;
                        MAX_C12_MP_HINT_Z_PUB_BYTES
                    ]),
                    ..C12MpParameterSetMaterialViewOverrides::default()
                }),
            )),
        },
    );
    let max_alt_d_params = build_parameter_set_product_constructor_params(
        ParameterSetProductConstructorParamsOverrides {
            form_descriptor: Some(ParameterSetFormDescriptor::AlternativeDDualEntitlement),
            view: Some(ParameterSetView::AlternativeDDualEntitlement(
                build_alternative_d_parameter_set_material_view(
                    AlternativeDParameterSetMaterialViewOverrides {
                        matrix_a_bytes: Some(vec![
                            DEFAULT_MATRIX_A_BYTE;
                            MAX_C12_MP_MATRIX_A_BYTES
                        ]),
                        target_syndrome_u_bytes: Some(vec![
                            DEFAULT_SYNDROME_U_BYTE;
                            MAX_C12_MP_SYNDROME_U_BYTES
                        ]),
                        public_hint_z_pub_bytes: Some(vec![
                            DEFAULT_HINT_Z_PUB_BYTE;
                            MAX_C12_MP_HINT_Z_PUB_BYTES
                        ]),
                        ..AlternativeDParameterSetMaterialViewOverrides::default()
                    },
                ),
            )),
        },
    );

    // Act
    let mismatch_err = ParameterSetProduct::try_new(mismatch_params);
    let zero_c12_err = ParameterSetProduct::try_new(zero_c12_params);
    let zero_bn254_err = ParameterSetProduct::try_new(zero_bn254_params);
    let dirty_bls_err = ParameterSetProduct::try_new(dirty_bls_params);
    let dirty_alt_d_err = ParameterSetProduct::try_new(dirty_alt_d_params);
    let under_min_err = ParameterSetProduct::try_new(under_min_c12_params);
    let over_max_err = ParameterSetProduct::try_new(over_max_c12_params);
    let max_c12_product = ParameterSetProduct::try_new(max_c12_params).expect("max C12Mp encodes");
    let max_alt_d_product =
        ParameterSetProduct::try_new(max_alt_d_params).expect("max AlternativeD encodes");
    let valid_products = ParameterSetFormDescriptor::ALL.map(|form| {
        (
            form,
            ParameterSetProduct::try_new(build_parameter_set_product_constructor_params(
                ParameterSetProductConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: None,
                },
            )),
        )
    });

    // Assert
    assert_eq!(
        mismatch_err,
        Err(CredentialFormsError::ParameterSetFormMismatch {
            expected_form: ParameterSetFormDescriptor::C12MpCat5Asset,
            actual_form: ParameterSetFormDescriptor::BonehBoyenBls12_381Asset,
        })
    );
    assert_eq!(
        zero_c12_err,
        Err(CredentialFormsError::ZeroParameterSetComponent)
    );
    assert_eq!(
        zero_bn254_err,
        Err(CredentialFormsError::ZeroParameterSetComponent)
    );
    assert_eq!(
        dirty_bls_err,
        Err(CredentialFormsError::NonCanonicalEip2537CoordinatePadding)
    );
    assert_eq!(
        dirty_alt_d_err,
        Err(CredentialFormsError::NonCanonicalEip2537CoordinatePadding)
    );
    assert_eq!(
        under_min_err,
        Err(CredentialFormsError::CanonicalCodec(
            CanonicalCodecError::FieldLengthOutOfBounds {
                index: 3,
                min_bytes: MIN_C12_MP_MATRIX_A_BYTES,
                max_bytes: MAX_C12_MP_MATRIX_A_BYTES,
                actual_bytes: MIN_C12_MP_MATRIX_A_BYTES - 1,
            }
        ))
    );
    assert_eq!(
        over_max_err,
        Err(CredentialFormsError::CanonicalCodec(
            CanonicalCodecError::FieldLengthOutOfBounds {
                index: 3,
                min_bytes: MIN_C12_MP_MATRIX_A_BYTES,
                max_bytes: MAX_C12_MP_MATRIX_A_BYTES,
                actual_bytes: MAX_C12_MP_MATRIX_A_BYTES + 1,
            }
        ))
    );
    assert_eq!(
        max_c12_product.encoding.len(),
        MAX_C12_MP_PARAMETER_SET_ENCODED_BYTES
    );
    assert_eq!(
        max_alt_d_product.encoding.len(),
        MAX_ALTERNATIVE_D_PARAMETER_SET_ENCODED_BYTES
    );
    for (expected_form, outcome) in valid_products {
        let product = outcome.expect("valid ParameterSetProduct encodes");
        assert_eq!(product.form_descriptor(), expected_form);
    }
} // parameter_set_try_new_enforces_form_nonzero_eip2537_padding_and_codec_bounds

/// Covers: CD-08@v2, CR-08@v3, XA-01@v3, BRANCH-PARAMETER-SET-DECODE-FORM-MISMATCH@v2, BRANCH-PARAMETER-SET-DECODE-EMPTY-ENCODING, BRANCH-PARAMETER-SET-DECODE-UNSUPPORTED-VERSION, BRANCH-PARAMETER-SET-DECODE-CODEC-REFUSAL@v3, BRANCH-PARAMETER-SET-DECODE-WIRE-HEADER-REFUSAL@v2, BRANCH-PARAMETER-SET-DECODE-ZERO-DIGEST-REFUSAL@v2, BRANCH-PARAMETER-SET-DECODE-ZERO-COMPONENT@v2, BRANCH-PARAMETER-SET-DECODE-NON-CANONICAL-EIP2537-PADDING@v2, BRANCH-PARAMETER-SET-DECODE-VALID@v3
/// Contract: ParameterSetProduct::decode_receipt refuses accepted_form mismatches, empty product buffers, unsupported encoding-version tags, corrupted or over-limit V1 ABI wire frames (above 942_400 / 943_616 / 1_344 / 896 B), unknown/mismatched header wire codes, all-zero parameter_set_digest, all-zero public components, and non-canonical EIP-2537 BLS12-381 padding, and round-trips all seven valid ParameterSetFormDescriptor variants including 786_432-byte matrix_a ceilings.
/// Arrange: valid built ParameterSetProduct instances across all seven forms (including exact 942_401-byte C12MpCat5Asset and 943_617-byte AlternativeDDualEntitlement ceiling instances) alongside raw ParameterSetProduct instances carrying empty bytes, 0_u8 and 2_u8 version bytes, V1-prefixed truncated and over-limit wire bytes, unknown/mismatched credential_form and identity_scope header codes, zero digest, zero g1, and dirty EIP-2537 top-16-byte padding.
/// Act: invoke decode_receipt across every refusal fixture and all valid parameter-set products.
/// Assert: each refusal returns its exact typed CredentialFormsError variant and every valid product (including 942_401 and 943_617-byte upper-bound parameter sets) decodes back to its exact ParameterSetView.
#[test]
fn parameter_set_decode_receipt_enforces_version_wire_header_digest_nonzero_padding_and_round_trip()
{
    // Arrange
    let form = ParameterSetFormDescriptor::BonehBoyenBls12_381Asset;
    let schema = form.schema().expect("BLS12-381 parameter set schema");
    let valid_product =
        build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: None,
        });
    let mismatch_receipt =
        build_parameter_set_product_receipt_params(ParameterSetProductReceiptParamsOverrides {
            accepted_form: Some(ParameterSetFormDescriptor::C12MpCat5Asset),
        });
    let matching_receipt =
        build_parameter_set_product_receipt_params(ParameterSetProductReceiptParamsOverrides {
            accepted_form: Some(form),
        });

    let g1_vec = canonical_eip2537_g1_bytes(DEFAULT_BLS_G1_BYTE).to_vec();
    let g2_vec = canonical_eip2537_g2_bytes(DEFAULT_BLS_G2_BYTE).to_vec();
    let digest_bytes = [0x33_u8; BYTES64_IDENTIFIER_BYTES];

    let raw_empty = ParameterSetProduct {
        form_descriptor: form,
        encoding: Vec::new(),
    };
    let raw_zero_version = ParameterSetProduct {
        form_descriptor: form,
        encoding: vec![0_u8],
    };
    let raw_future_version = ParameterSetProduct {
        form_descriptor: form,
        encoding: vec![2_u8, 0_u8],
    };
    let raw_truncated = ParameterSetProduct {
        form_descriptor: form,
        encoding: prepend_v1_tag(vec![0_u8; EVM_ABI_WORD_BYTES]),
    };
    let over_limit_abi_bytes = MAX_C12_MP_PARAMETER_SET_ABI_BYTES + EVM_ABI_WORD_BYTES;
    let raw_over_limit_c12 = ParameterSetProduct {
        form_descriptor: ParameterSetFormDescriptor::C12MpCat5Asset,
        encoding: prepend_v1_tag(vec![0_u8; over_limit_abi_bytes]),
    };
    let max_c12_view = ParameterSetView::C12MpCat5Asset(build_c12_mp_parameter_set_material_view(
        C12MpParameterSetMaterialViewOverrides {
            matrix_a_bytes: Some(vec![DEFAULT_MATRIX_A_BYTE; MAX_C12_MP_MATRIX_A_BYTES]),
            target_syndrome_u_bytes: Some(vec![
                DEFAULT_SYNDROME_U_BYTE;
                MAX_C12_MP_SYNDROME_U_BYTES
            ]),
            public_hint_z_pub_bytes: Some(vec![
                DEFAULT_HINT_Z_PUB_BYTE;
                MAX_C12_MP_HINT_Z_PUB_BYTES
            ]),
            ..C12MpParameterSetMaterialViewOverrides::default()
        },
    ));
    let max_c12_product =
        build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
            form_descriptor: Some(ParameterSetFormDescriptor::C12MpCat5Asset),
            view: Some(max_c12_view.clone()),
        });
    let max_alt_d_view = ParameterSetView::AlternativeDDualEntitlement(
        build_alternative_d_parameter_set_material_view(
            AlternativeDParameterSetMaterialViewOverrides {
                matrix_a_bytes: Some(vec![DEFAULT_MATRIX_A_BYTE; MAX_C12_MP_MATRIX_A_BYTES]),
                target_syndrome_u_bytes: Some(vec![
                    DEFAULT_SYNDROME_U_BYTE;
                    MAX_C12_MP_SYNDROME_U_BYTES
                ]),
                public_hint_z_pub_bytes: Some(vec![
                    DEFAULT_HINT_Z_PUB_BYTE;
                    MAX_C12_MP_HINT_Z_PUB_BYTES
                ]),
                ..AlternativeDParameterSetMaterialViewOverrides::default()
            },
        ),
    );
    let max_alt_d_product =
        build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
            form_descriptor: Some(ParameterSetFormDescriptor::AlternativeDDualEntitlement),
            view: Some(max_alt_d_view.clone()),
        });
    let raw_unknown_cf = ParameterSetProduct {
        form_descriptor: form,
        encoding: encode_versioned_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint8(0),
                FieldValue::Uint8(IdentityScope::Asset.wire_code()),
                FieldValue::Bytes64(digest_bytes),
                FieldValue::Bytes(g1_vec.clone()),
                FieldValue::Bytes(g1_vec.clone()),
                FieldValue::Bytes(g1_vec.clone()),
                FieldValue::Bytes(g2_vec.clone()),
                FieldValue::Bytes(g2_vec.clone()),
            ],
        ),
    };
    let raw_mismatch_cf = ParameterSetProduct {
        form_descriptor: form,
        encoding: encode_versioned_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Entitlement.wire_code()),
                FieldValue::Uint8(IdentityScope::Asset.wire_code()),
                FieldValue::Bytes64(digest_bytes),
                FieldValue::Bytes(g1_vec.clone()),
                FieldValue::Bytes(g1_vec.clone()),
                FieldValue::Bytes(g1_vec.clone()),
                FieldValue::Bytes(g2_vec.clone()),
                FieldValue::Bytes(g2_vec.clone()),
            ],
        ),
    };
    let raw_unknown_scope = ParameterSetProduct {
        form_descriptor: form,
        encoding: encode_versioned_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Asset.wire_code()),
                FieldValue::Uint8(9),
                FieldValue::Bytes64(digest_bytes),
                FieldValue::Bytes(g1_vec.clone()),
                FieldValue::Bytes(g1_vec.clone()),
                FieldValue::Bytes(g1_vec.clone()),
                FieldValue::Bytes(g2_vec.clone()),
                FieldValue::Bytes(g2_vec.clone()),
            ],
        ),
    };
    let raw_mismatch_scope = ParameterSetProduct {
        form_descriptor: form,
        encoding: encode_versioned_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Asset.wire_code()),
                FieldValue::Uint8(IdentityScope::Entitlement.wire_code()),
                FieldValue::Bytes64(digest_bytes),
                FieldValue::Bytes(g1_vec.clone()),
                FieldValue::Bytes(g1_vec.clone()),
                FieldValue::Bytes(g1_vec.clone()),
                FieldValue::Bytes(g2_vec.clone()),
                FieldValue::Bytes(g2_vec.clone()),
            ],
        ),
    };
    let raw_zero_digest = ParameterSetProduct {
        form_descriptor: form,
        encoding: encode_versioned_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Asset.wire_code()),
                FieldValue::Uint8(IdentityScope::Asset.wire_code()),
                FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]),
                FieldValue::Bytes(g1_vec.clone()),
                FieldValue::Bytes(g1_vec.clone()),
                FieldValue::Bytes(g1_vec.clone()),
                FieldValue::Bytes(g2_vec.clone()),
                FieldValue::Bytes(g2_vec.clone()),
            ],
        ),
    };
    let raw_zero_component = ParameterSetProduct {
        form_descriptor: form,
        encoding: encode_versioned_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Asset.wire_code()),
                FieldValue::Uint8(IdentityScope::Asset.wire_code()),
                FieldValue::Bytes64(digest_bytes),
                FieldValue::Bytes(vec![0_u8; BLS12_381_EIP2537_G1_BYTES]),
                FieldValue::Bytes(g1_vec.clone()),
                FieldValue::Bytes(g1_vec.clone()),
                FieldValue::Bytes(g2_vec.clone()),
                FieldValue::Bytes(g2_vec.clone()),
            ],
        ),
    };
    let mut dirty_g1_vec = g1_vec.clone();
    dirty_g1_vec[0] = 0x04;
    let raw_dirty_padding = ParameterSetProduct {
        form_descriptor: form,
        encoding: encode_versioned_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint8(CredentialForm::BonehBoyenBls12_381Asset.wire_code()),
                FieldValue::Uint8(IdentityScope::Asset.wire_code()),
                FieldValue::Bytes64(digest_bytes),
                FieldValue::Bytes(dirty_g1_vec),
                FieldValue::Bytes(g1_vec.clone()),
                FieldValue::Bytes(g1_vec),
                FieldValue::Bytes(g2_vec.clone()),
                FieldValue::Bytes(g2_vec),
            ],
        ),
    };

    // Act
    let mismatch_err = valid_product.decode_receipt(mismatch_receipt);
    let empty_err = raw_empty.decode_receipt(matching_receipt);
    let zero_ver_err = raw_zero_version.decode_receipt(matching_receipt);
    let future_ver_err = raw_future_version.decode_receipt(matching_receipt);
    let truncated_err = raw_truncated.decode_receipt(matching_receipt);
    let over_limit_err = raw_over_limit_c12.decode_receipt(
        build_parameter_set_product_receipt_params(ParameterSetProductReceiptParamsOverrides {
            accepted_form: Some(ParameterSetFormDescriptor::C12MpCat5Asset),
        }),
    );
    let max_c12_decoded = max_c12_product.decode_receipt(
        build_parameter_set_product_receipt_params(ParameterSetProductReceiptParamsOverrides {
            accepted_form: Some(ParameterSetFormDescriptor::C12MpCat5Asset),
        }),
    );
    let max_alt_d_decoded = max_alt_d_product.decode_receipt(
        build_parameter_set_product_receipt_params(ParameterSetProductReceiptParamsOverrides {
            accepted_form: Some(ParameterSetFormDescriptor::AlternativeDDualEntitlement),
        }),
    );
    let unknown_cf_err = raw_unknown_cf.decode_receipt(matching_receipt);
    let mismatch_cf_err = raw_mismatch_cf.decode_receipt(matching_receipt);
    let unknown_scope_err = raw_unknown_scope.decode_receipt(matching_receipt);
    let mismatch_scope_err = raw_mismatch_scope.decode_receipt(matching_receipt);
    let zero_digest_err = raw_zero_digest.decode_receipt(matching_receipt);
    let zero_component_err = raw_zero_component.decode_receipt(matching_receipt);
    let dirty_padding_err = raw_dirty_padding.decode_receipt(matching_receipt);

    let round_trips = ParameterSetFormDescriptor::ALL.map(|variant| {
        let params = build_parameter_set_product_constructor_params(
            ParameterSetProductConstructorParamsOverrides {
                form_descriptor: Some(variant),
                view: None,
            },
        );
        let expected_view = params.view.clone();
        let encoded = ParameterSetProduct::try_new(params).expect("valid encode");
        let decoded = encoded.decode_receipt(build_parameter_set_product_receipt_params(
            ParameterSetProductReceiptParamsOverrides {
                accepted_form: Some(variant),
            },
        ));
        (expected_view, decoded)
    });

    // Assert
    assert_eq!(
        mismatch_err,
        Err(CredentialFormsError::ParameterSetFormMismatch {
            expected_form: ParameterSetFormDescriptor::C12MpCat5Asset,
            actual_form: form,
        })
    );
    assert_eq!(empty_err, Err(CredentialFormsError::EmptyProductEncoding));
    assert_eq!(
        zero_ver_err,
        Err(CredentialFormsError::UnsupportedEncodingVersion { wire_code: 0 })
    );
    assert_eq!(
        future_ver_err,
        Err(CredentialFormsError::UnsupportedEncodingVersion { wire_code: 2 })
    );
    assert_eq!(
        truncated_err,
        Err(CredentialFormsError::CanonicalCodec(
            CanonicalCodecError::TruncatedField {
                index: 1,
                needed_bytes: EVM_ABI_WORD_BYTES,
                remaining_bytes: 0,
            }
        ))
    );
    assert_eq!(
        over_limit_err,
        Err(CredentialFormsError::CanonicalCodec(
            CanonicalCodecError::EncodedFrameExceedsLimit {
                max_encoded_bytes: MAX_C12_MP_PARAMETER_SET_ABI_BYTES,
                actual_bytes: over_limit_abi_bytes,
            }
        ))
    );
    assert_eq!(max_c12_decoded, Ok(max_c12_view));
    assert_eq!(max_alt_d_decoded, Ok(max_alt_d_view));
    assert_eq!(
        unknown_cf_err,
        Err(CredentialFormsError::UnknownWireCode {
            domain: CredentialFormsDomain::CredentialForm,
            wire_code: 0,
        })
    );
    assert_eq!(
        mismatch_cf_err,
        Err(CredentialFormsError::CredentialFormMismatch {
            expected_form: CredentialForm::BonehBoyenBls12_381Asset,
            actual_form: CredentialForm::BonehBoyenBls12_381Entitlement,
        })
    );
    assert_eq!(
        unknown_scope_err,
        Err(CredentialFormsError::UnknownWireCode {
            domain: CredentialFormsDomain::IdentityScope,
            wire_code: 9,
        })
    );
    assert_eq!(
        mismatch_scope_err,
        Err(CredentialFormsError::IdentityScopeMismatch {
            expected_scope: IdentityScope::Asset,
            actual_scope: IdentityScope::Entitlement,
        })
    );
    assert_eq!(
        zero_digest_err,
        Err(CredentialFormsError::DeploymentIdentity(
            DeploymentIdentityError::ZeroParameterSetDigest
        ))
    );
    assert_eq!(
        zero_component_err,
        Err(CredentialFormsError::ZeroParameterSetComponent)
    );
    assert_eq!(
        dirty_padding_err,
        Err(CredentialFormsError::NonCanonicalEip2537CoordinatePadding)
    );
    for (expected_view, decoded) in round_trips {
        assert_eq!(decoded, Ok(expected_view));
    }
} // parameter_set_decode_receipt_enforces_version_wire_header_digest_nonzero_padding_and_round_trip
