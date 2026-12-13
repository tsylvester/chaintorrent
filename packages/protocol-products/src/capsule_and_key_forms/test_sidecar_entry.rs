//! Unit tests for `SidecarEntryProduct::try_new`, `SidecarEntryProduct::decode_receipt`, and `SidecarEntryView` standalone capsule and wrapped-key extraction (`CR-06`, `CR-08`, `XA-01`).

#![allow(clippy::expect_used, clippy::panic)]

use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};

use crate::credential_forms::{
    BLS12_381_EIP2537_G1_BYTES, CredentialForm, CredentialFormsDomain, CredentialFormsError,
    IdentityScope,
};
use crate::deployment_identity::DeploymentIdentityError;
use crate::piece_geometry::{CounterLayout, MAX_GROUP_INDEX, PieceGeometryError};

use super::mock::{DEFAULT_BLS_G1_V_BYTE, canonical_eip2537_g1_bytes};
use super::mock_malformed::{
    NON_ZERO_DEPLOYMENT_BYTES, NON_ZERO_DIGEST_BYTES, ZERO_BYTES64, capsule_valid_tail_fields,
    encode_raw_evm_frame,
};
use super::mock_malformed_keys_and_sidecar::{SidecarHeaderSeed, build_sidecar_fields};
use super::{
    AES_256_PIECE_GROUP_KEY_BYTES, BonehBoyenBls12_381CapsuleMaterialViewOverrides,
    C12MpCapsuleMaterialViewOverrides, CapsuleAndKeyFormsDomain, CapsuleAndKeyFormsError,
    CapsuleProductReceiptParamsOverrides, CapsuleView, MAX_C12_MP_CAPSULE_C_A_BYTES,
    MIN_C12_MP_CAPSULE_C_A_BYTES, SidecarEntryFormDescriptor, SidecarEntryProduct,
    SidecarEntryProductConstructorParamsOverrides, SidecarEntryProductReceiptParamsOverrides,
    SidecarEntryViewOverrides, SidecarWrapSuiteIdentifier, WrappedPieceGroupKeyFormDescriptor,
    WrappedPieceGroupKeyProductReceiptParamsOverrides, WrappedPieceGroupKeyViewOverrides,
    build_boneh_boyen_bls12_381_capsule_material_view, build_c12_mp_capsule_material_view,
    build_capsule_product_receipt_params, build_sidecar_entry_product,
    build_sidecar_entry_product_constructor_params, build_sidecar_entry_product_receipt_params,
    build_sidecar_entry_view, build_wrapped_piece_group_key_product_receipt_params,
    build_wrapped_piece_group_key_view,
};

/// Covers: CR-06, CR-08, XA-01, BRANCH-SIDECAR-ENTRY-ENCODE-UNSUPPORTED-SUITE, BRANCH-SIDECAR-ENTRY-ENCODE-FORM-MISMATCH, BRANCH-SIDECAR-ENTRY-ENCODE-ZERO-OR-PADDING-REFUSAL, BRANCH-SIDECAR-ENTRY-ENCODE-CODEC-REFUSAL, BRANCH-SIDECAR-ENTRY-ENCODE-VALID, BRANCH-SIDECAR-ENTRY-DECODE-VALID, BRANCH-SIDECAR-ENTRY-EXTRACT-COMPONENTS, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR
/// Contract: SidecarEntryProduct::try_new refuses lattice-under-BLAKE3 combinations, descriptor/view mismatches, all-zero wrapped keys, all-zero capsule components, non-canonical EIP-2537 padding, and out-of-bounds C12-MP capsule slices, and encodes all 10 SidecarEntryFormDescriptor variants round-tripping through decode_receipt and extracting valid CapsuleProduct and WrappedPieceGroupKeyProduct instances.
/// Arrange: C12MpAsset-under-Blake3KeyedClassical view, mismatched descriptor/view params, zero-wrapped-key view, zero-capsule-component view, dirty-EIP-2537-padding view, undersized C12-MP c_a view, and valid views across all 10 SidecarEntryFormDescriptor variants.
/// Act: invoke SidecarEntryProduct::try_new on each invalid input and encode/inspect/decode/extract across all 10 valid forms.
/// Assert: each invalid input returns its exact CapsuleAndKeyFormsError variant, and all 10 valid forms round-trip through decode_receipt and extract standalone CapsuleProduct and WrappedPieceGroupKeyProduct instances decoding to exact views.
#[test]
fn sidecar_entry_try_new_enforces_suite_form_nonzero_eip2537_and_bounds_and_round_trips_all_ten_forms()
 {
    // Arrange
    let unsupported_suite_params = build_sidecar_entry_product_constructor_params(
        SidecarEntryProductConstructorParamsOverrides {
            form_descriptor: Some(SidecarEntryFormDescriptor::C12MpAssetKmac256),
            view: Some(build_sidecar_entry_view(SidecarEntryViewOverrides {
                wrap_suite: Some(SidecarWrapSuiteIdentifier::Blake3KeyedClassical),
                capsule: Some(CapsuleView::C12MpAsset(build_c12_mp_capsule_material_view(
                    C12MpCapsuleMaterialViewOverrides::default(),
                ))),
                ..SidecarEntryViewOverrides::default()
            })),
        },
    );
    let mismatch_params = build_sidecar_entry_product_constructor_params(
        SidecarEntryProductConstructorParamsOverrides {
            form_descriptor: Some(SidecarEntryFormDescriptor::BonehBoyenBn254AssetKmac256),
            view: Some(build_sidecar_entry_view(
                SidecarEntryViewOverrides::default(),
            )),
        },
    );
    let zero_wrapped_params = build_sidecar_entry_product_constructor_params(
        SidecarEntryProductConstructorParamsOverrides {
            form_descriptor: Some(SidecarEntryFormDescriptor::BonehBoyenBls12_381AssetKmac256),
            view: Some(build_sidecar_entry_view(SidecarEntryViewOverrides {
                wrapped_key_bytes: Some([0_u8; AES_256_PIECE_GROUP_KEY_BYTES]),
                ..SidecarEntryViewOverrides::default()
            })),
        },
    );
    let zero_capsule_params = build_sidecar_entry_product_constructor_params(
        SidecarEntryProductConstructorParamsOverrides {
            form_descriptor: Some(SidecarEntryFormDescriptor::BonehBoyenBls12_381AssetKmac256),
            view: Some(build_sidecar_entry_view(SidecarEntryViewOverrides {
                capsule: Some(CapsuleView::BonehBoyenBls12_381Asset(
                    build_boneh_boyen_bls12_381_capsule_material_view(
                        BonehBoyenBls12_381CapsuleMaterialViewOverrides {
                            point_w_g1: Some([0_u8; BLS12_381_EIP2537_G1_BYTES]),
                            ..BonehBoyenBls12_381CapsuleMaterialViewOverrides::default()
                        },
                    ),
                )),
                ..SidecarEntryViewOverrides::default()
            })),
        },
    );
    let mut dirty_g1 = canonical_eip2537_g1_bytes(DEFAULT_BLS_G1_V_BYTE);
    dirty_g1[0] = 0x7F;
    let dirty_padding_params = build_sidecar_entry_product_constructor_params(
        SidecarEntryProductConstructorParamsOverrides {
            form_descriptor: Some(SidecarEntryFormDescriptor::BonehBoyenBls12_381AssetKmac256),
            view: Some(build_sidecar_entry_view(SidecarEntryViewOverrides {
                capsule: Some(CapsuleView::BonehBoyenBls12_381Asset(
                    build_boneh_boyen_bls12_381_capsule_material_view(
                        BonehBoyenBls12_381CapsuleMaterialViewOverrides {
                            point_v_g1: Some(dirty_g1),
                            ..BonehBoyenBls12_381CapsuleMaterialViewOverrides::default()
                        },
                    ),
                )),
                ..SidecarEntryViewOverrides::default()
            })),
        },
    );
    let undersized_c12_params = build_sidecar_entry_product_constructor_params(
        SidecarEntryProductConstructorParamsOverrides {
            form_descriptor: Some(SidecarEntryFormDescriptor::C12MpAssetKmac256),
            view: Some(build_sidecar_entry_view(SidecarEntryViewOverrides {
                wrap_suite: Some(SidecarWrapSuiteIdentifier::Kmac256OptionH1),
                capsule: Some(CapsuleView::C12MpAsset(build_c12_mp_capsule_material_view(
                    C12MpCapsuleMaterialViewOverrides {
                        c_a_bytes: Some(vec![0x41_u8; MIN_C12_MP_CAPSULE_C_A_BYTES - 1]),
                        ..C12MpCapsuleMaterialViewOverrides::default()
                    },
                ))),
                ..SidecarEntryViewOverrides::default()
            })),
        },
    );

    // Act
    let unsupported_err = SidecarEntryProduct::try_new(unsupported_suite_params);
    let mismatch_err = SidecarEntryProduct::try_new(mismatch_params);
    let zero_wrapped_err = SidecarEntryProduct::try_new(zero_wrapped_params);
    let zero_capsule_err = SidecarEntryProduct::try_new(zero_capsule_params);
    let dirty_padding_err = SidecarEntryProduct::try_new(dirty_padding_params);
    let undersized_c12_err = SidecarEntryProduct::try_new(undersized_c12_params);

    // Assert
    assert_eq!(
        unsupported_err,
        Err(
            CapsuleAndKeyFormsError::UnsupportedCredentialWrapSuiteCombination {
                credential_form: CredentialForm::C12MpAsset,
                wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
            }
        )
    );
    assert_eq!(
        mismatch_err,
        Err(CapsuleAndKeyFormsError::SidecarEntryFormMismatch {
            expected_form: SidecarEntryFormDescriptor::BonehBoyenBn254AssetKmac256,
            actual_form: SidecarEntryFormDescriptor::BonehBoyenBls12_381AssetKmac256,
        })
    );
    assert_eq!(
        zero_wrapped_err,
        Err(CapsuleAndKeyFormsError::ZeroWrappedPieceGroupKey)
    );
    assert_eq!(
        zero_capsule_err,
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
                index: 8,
                min_bytes: MIN_C12_MP_CAPSULE_C_A_BYTES,
                max_bytes: MAX_C12_MP_CAPSULE_C_A_BYTES,
                actual_bytes: MIN_C12_MP_CAPSULE_C_A_BYTES - 1,
            }
        ))
    );

    for form in SidecarEntryFormDescriptor::ALL {
        let params = build_sidecar_entry_product_constructor_params(
            SidecarEntryProductConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: None,
            },
        );
        let expected_view = params.view.clone();
        let product = SidecarEntryProduct::try_new(params).expect("valid sidecar entry");
        assert_eq!(product.form_descriptor(), form);
        let decoded = product
            .decode_receipt(build_sidecar_entry_product_receipt_params(
                SidecarEntryProductReceiptParamsOverrides {
                    accepted_form: Some(form),
                },
            ))
            .expect("valid sidecar entry decodes");
        assert_eq!(decoded, expected_view);

        let extracted_capsule = decoded.extract_capsule().expect("extract_capsule");
        assert_eq!(extracted_capsule.form_descriptor(), form.capsule_form());
        assert_eq!(
            extracted_capsule
                .decode_receipt(build_capsule_product_receipt_params(
                    CapsuleProductReceiptParamsOverrides {
                        accepted_form: Some(form.capsule_form()),
                    },
                ))
                .expect("extracted capsule decodes"),
            expected_view.capsule
        );

        let expected_wrapped_form = WrappedPieceGroupKeyFormDescriptor::resolve(
            expected_view.wrap_suite,
            expected_view.counter_layout,
        );
        let extracted_wrapped = decoded
            .extract_wrapped_piece_group_key()
            .expect("extract_wrapped_piece_group_key");
        assert_eq!(extracted_wrapped.form_descriptor(), expected_wrapped_form);
        assert_eq!(
            extracted_wrapped
                .decode_receipt(build_wrapped_piece_group_key_product_receipt_params(
                    WrappedPieceGroupKeyProductReceiptParamsOverrides {
                        accepted_form: Some(expected_wrapped_form),
                    },
                ))
                .expect("extracted wrapped key decodes"),
            build_wrapped_piece_group_key_view(WrappedPieceGroupKeyViewOverrides {
                wrap_suite: Some(expected_view.wrap_suite),
                counter_layout: Some(expected_view.counter_layout),
                deployment_id: Some(expected_view.deployment_id.clone()),
                parameter_set_digest: Some(expected_view.parameter_set_digest().clone()),
                group_index: Some(expected_view.group_index),
                wrapped_key_bytes: Some(expected_view.wrapped_key_bytes),
            })
        );
    }
} // sidecar_entry_try_new_enforces_suite_form_nonzero_eip2537_and_bounds_and_round_trips_all_ten_forms

/// Covers: CR-06, CR-08, XA-01, BRANCH-SIDECAR-ENTRY-DECODE-FORM-MISMATCH, BRANCH-SIDECAR-ENTRY-DECODE-CODEC-REFUSAL, BRANCH-SIDECAR-ENTRY-DECODE-HEADER-OR-GEOMETRY-REFUSAL, BRANCH-SIDECAR-ENTRY-DECODE-ZERO-OR-PADDING-REFUSAL
/// Contract: SidecarEntryProduct::decode_receipt refuses form mismatch, empty 0-byte wire slices, unknown or mismatched credential_form/identity_scope/wrap_suite/counter_layout wire codes, zero deployment_id or parameter_set_digest, group_index > MAX_GROUP_INDEX, all-zero wrapped_key_bytes, all-zero capsule components, and non-canonical EIP-2537 coordinate padding.
/// Arrange: valid BonehBoyenBls12_381AssetKmac256 SidecarEntryProduct alongside empty-wire and twelve targeted header, identity, geometry, zero-key, zero-component, and dirty-padding corruptions.
/// Act: invoke decode_receipt across the mismatched accepted_form and all thirteen corrupted SidecarEntryProduct instances.
/// Assert: each decode_receipt call returns the exact expected CapsuleAndKeyFormsError variant ahead of credential exercise.
#[test]
fn sidecar_entry_decode_receipt_refuses_form_wire_header_identity_geometry_zero_and_padding_corruptions()
 {
    // Arrange
    let form = SidecarEntryFormDescriptor::BonehBoyenBls12_381AssetKmac256;
    let schema = form.schema().expect("sidecar schema");
    let valid_tail = capsule_valid_tail_fields(form.capsule_form());
    let receipt_params =
        build_sidecar_entry_product_receipt_params(SidecarEntryProductReceiptParamsOverrides {
            accepted_form: Some(form),
        });
    let valid_product =
        build_sidecar_entry_product(SidecarEntryProductConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: None,
        });
    let cf_code = CredentialForm::BonehBoyenBls12_381Asset.wire_code();
    let scope_code = IdentityScope::AssetScope.wire_code();
    let suite_code = SidecarWrapSuiteIdentifier::Kmac256OptionH1.wire_code();
    let layout_code = CounterLayout::AesCtr64Iv64Block.wire_code();
    let valid_key = [0x91_u8; AES_256_PIECE_GROUP_KEY_BYTES];

    let base_header = SidecarHeaderSeed {
        cf_code,
        scope_code,
        suite_code,
        layout_code,
        deployment_bytes: NON_ZERO_DEPLOYMENT_BYTES,
        digest_bytes: NON_ZERO_DIGEST_BYTES,
        group_index: 0,
        wrapped_key_bytes: valid_key,
    };

    let empty_wire = SidecarEntryProduct {
        form_descriptor: form,
        encoding: Vec::new(),
    };
    let unknown_cf = SidecarEntryProduct {
        form_descriptor: form,
        encoding: encode_raw_evm_frame(
            &schema,
            build_sidecar_fields(
                SidecarHeaderSeed {
                    cf_code: 0_u8,
                    ..base_header
                },
                valid_tail.clone(),
            ),
        ),
    };
    let mismatched_cf = SidecarEntryProduct {
        form_descriptor: form,
        encoding: encode_raw_evm_frame(
            &schema,
            build_sidecar_fields(
                SidecarHeaderSeed {
                    cf_code: CredentialForm::BonehBoyenBn254Asset.wire_code(),
                    ..base_header
                },
                valid_tail.clone(),
            ),
        ),
    };
    let mismatched_scope = SidecarEntryProduct {
        form_descriptor: form,
        encoding: encode_raw_evm_frame(
            &schema,
            build_sidecar_fields(
                SidecarHeaderSeed {
                    scope_code: IdentityScope::EntitlementScope.wire_code(),
                    ..base_header
                },
                valid_tail.clone(),
            ),
        ),
    };
    let unknown_suite = SidecarEntryProduct {
        form_descriptor: form,
        encoding: encode_raw_evm_frame(
            &schema,
            build_sidecar_fields(
                SidecarHeaderSeed {
                    suite_code: 0_u8,
                    ..base_header
                },
                valid_tail.clone(),
            ),
        ),
    };
    let mismatched_suite = SidecarEntryProduct {
        form_descriptor: form,
        encoding: encode_raw_evm_frame(
            &schema,
            build_sidecar_fields(
                SidecarHeaderSeed {
                    suite_code: SidecarWrapSuiteIdentifier::Blake3KeyedClassical.wire_code(),
                    ..base_header
                },
                valid_tail.clone(),
            ),
        ),
    };
    let unknown_layout = SidecarEntryProduct {
        form_descriptor: form,
        encoding: encode_raw_evm_frame(
            &schema,
            build_sidecar_fields(
                SidecarHeaderSeed {
                    layout_code: 0_u8,
                    ..base_header
                },
                valid_tail.clone(),
            ),
        ),
    };
    let zero_dep = SidecarEntryProduct {
        form_descriptor: form,
        encoding: encode_raw_evm_frame(
            &schema,
            build_sidecar_fields(
                SidecarHeaderSeed {
                    deployment_bytes: ZERO_BYTES64,
                    ..base_header
                },
                valid_tail.clone(),
            ),
        ),
    };
    let zero_digest = SidecarEntryProduct {
        form_descriptor: form,
        encoding: encode_raw_evm_frame(
            &schema,
            build_sidecar_fields(
                SidecarHeaderSeed {
                    digest_bytes: ZERO_BYTES64,
                    ..base_header
                },
                valid_tail.clone(),
            ),
        ),
    };
    let overflow_group = SidecarEntryProduct {
        form_descriptor: form,
        encoding: encode_raw_evm_frame(
            &schema,
            build_sidecar_fields(
                SidecarHeaderSeed {
                    group_index: MAX_GROUP_INDEX + 1,
                    ..base_header
                },
                valid_tail.clone(),
            ),
        ),
    };
    let zero_key = SidecarEntryProduct {
        form_descriptor: form,
        encoding: encode_raw_evm_frame(
            &schema,
            build_sidecar_fields(
                SidecarHeaderSeed {
                    wrapped_key_bytes: [0_u8; AES_256_PIECE_GROUP_KEY_BYTES],
                    ..base_header
                },
                valid_tail.clone(),
            ),
        ),
    };

    let mut zero_comp_tail = valid_tail.clone();
    zero_comp_tail[1] = FieldValue::Bytes(vec![0_u8; BLS12_381_EIP2537_G1_BYTES]);
    let zero_comp = SidecarEntryProduct {
        form_descriptor: form,
        encoding: encode_raw_evm_frame(&schema, build_sidecar_fields(base_header, zero_comp_tail)),
    };

    let mut dirty_tail = valid_tail;
    let mut dirty_v = canonical_eip2537_g1_bytes(DEFAULT_BLS_G1_V_BYTE).to_vec();
    dirty_v[3] = 0x11;
    dirty_tail[1] = FieldValue::Bytes(dirty_v);
    let base_header_dirty = SidecarHeaderSeed {
        cf_code,
        scope_code,
        suite_code,
        layout_code,
        deployment_bytes: NON_ZERO_DEPLOYMENT_BYTES,
        digest_bytes: NON_ZERO_DIGEST_BYTES,
        group_index: 0,
        wrapped_key_bytes: valid_key,
    };
    let dirty_pad = SidecarEntryProduct {
        form_descriptor: form,
        encoding: encode_raw_evm_frame(
            &schema,
            build_sidecar_fields(base_header_dirty, dirty_tail),
        ),
    };

    // Act
    let form_mismatch = valid_product.decode_receipt(build_sidecar_entry_product_receipt_params(
        SidecarEntryProductReceiptParamsOverrides {
            accepted_form: Some(SidecarEntryFormDescriptor::BonehBoyenBls12_381AssetBlake3Keyed),
        },
    ));
    let empty_err = empty_wire.decode_receipt(receipt_params);
    let unknown_cf_err = unknown_cf.decode_receipt(receipt_params);
    let mismatched_cf_err = mismatched_cf.decode_receipt(receipt_params);
    let mismatched_scope_err = mismatched_scope.decode_receipt(receipt_params);
    let unknown_suite_err = unknown_suite.decode_receipt(receipt_params);
    let mismatched_suite_err = mismatched_suite.decode_receipt(receipt_params);
    let unknown_layout_err = unknown_layout.decode_receipt(receipt_params);
    let zero_dep_err = zero_dep.decode_receipt(receipt_params);
    let zero_digest_err = zero_digest.decode_receipt(receipt_params);
    let overflow_group_err = overflow_group.decode_receipt(receipt_params);
    let zero_key_err = zero_key.decode_receipt(receipt_params);
    let zero_comp_err = zero_comp.decode_receipt(receipt_params);
    let dirty_pad_err = dirty_pad.decode_receipt(receipt_params);

    // Assert
    assert_eq!(
        form_mismatch,
        Err(CapsuleAndKeyFormsError::SidecarEntryFormMismatch {
            expected_form: SidecarEntryFormDescriptor::BonehBoyenBls12_381AssetBlake3Keyed,
            actual_form: form,
        })
    );
    assert_eq!(
        empty_err,
        Err(CapsuleAndKeyFormsError::CanonicalCodec(
            CanonicalCodecError::TruncatedHeader {
                needed_bytes: 416,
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
    assert_eq!(
        zero_comp_err,
        Err(CapsuleAndKeyFormsError::ZeroCapsuleComponent)
    );
    assert_eq!(
        dirty_pad_err,
        Err(CapsuleAndKeyFormsError::NonCanonicalEip2537CoordinatePadding)
    );
} // sidecar_entry_decode_receipt_refuses_form_wire_header_identity_geometry_zero_and_padding_corruptions
