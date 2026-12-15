//! Unit tests for `PieceGroupKeyProduct` and `SingleUsePieceGroupKeyProduct` encoding, non-consuming receipt decoding, single-use custody transitions, `CR-07` memory-only custody refusal, and consuming single-use commit/recovery.

#![allow(clippy::expect_used, clippy::panic)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperError,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParamsOverrides, SingleUseCommitReceiptOverrides,
    SingleUseFormDescriptor, SingleUseScope, SingleUseWrapperError, build_single_use_commit_params,
    build_single_use_commit_receipt,
};
use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};
use subtle::ConstantTimeEq;

use crate::deployment_identity::DeploymentIdentityError;
use crate::piece_geometry::{CounterLayout, MAX_GROUP_INDEX, PieceGeometryError};

use super::mock::wrap_piece_group_key_bytes;
use super::mock_malformed::{
    NON_ZERO_DEPLOYMENT_BYTES, ZERO_BYTES64, encode_versioned_raw_evm_frame, make_derived_key_form,
    make_piece_group_key_form, prepend_version_tag, strip_version_tag, wrap_raw_secret_bytes,
    wrap_raw_single_use_bytes,
};
use super::{
    AES_256_PIECE_GROUP_KEY_BYTES, CapsuleAndKeyFormsEncodingVersion, CapsuleAndKeyFormsError,
    PIECE_GROUP_KEY_ENCODED_BYTES, PieceGroupKeyFormDescriptor, PieceGroupKeyProduct,
    PieceGroupKeyProductConstructorParamsOverrides, PieceGroupKeyProductReceiptParamsOverrides,
    PieceGroupKeyViewOverrides, SingleUsePieceGroupKeyCommitErrorOverrides,
    SingleUsePieceGroupKeyProduct, SingleUsePieceGroupKeyProductConstructorParamsOverrides,
    SingleUsePieceGroupKeyProductReceiptParamsOverrides, build_piece_group_key_product,
    build_piece_group_key_product_constructor_params, build_piece_group_key_product_receipt_params,
    build_piece_group_key_view, build_single_use_piece_group_key_commit_error,
    build_single_use_piece_group_key_product,
    build_single_use_piece_group_key_product_constructor_params,
    build_single_use_piece_group_key_product_receipt_params,
};

/// Covers: CR-06@v2, CR-07@v2, CR-08@v2, XA-01@v2, BRANCH-PIECE-GROUP-KEY-ENCODE-FORM-MISMATCH@v2, BRANCH-PIECE-GROUP-KEY-ENCODE-MATERIAL-KIND-MISMATCH@v2, BRANCH-PIECE-GROUP-KEY-ENCODE-LENGTH-MISMATCH@v2, BRANCH-PIECE-GROUP-KEY-ENCODE-ZERO-KEY@v2, BRANCH-PIECE-GROUP-KEY-ENCODE-VALID@v2, BRANCH-PIECE-GROUP-KEY-DECODE-VALID@v2, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR
/// Contract: PieceGroupKeyProduct::try_new and SingleUsePieceGroupKeyProduct::try_new refuse counter-layout form mismatch, non-PieceGroupKey secret classification, non-32-byte key width, and all-zero 32-byte keys, and V1-version-encode both PieceGroupKeyFormDescriptor variants round-tripping through borrow-decoding decode_receipt.
/// Arrange: mismatched layout view, DerivedKeyMaterial-classified key_material view, 64-byte PieceGroupKey view, all-zero 32-byte PieceGroupKey view, and valid views across both PieceGroupKeyFormDescriptor variants.
/// Act: invoke try_new on multi-use and single-use products across all invalid inputs and encode/inspect/decode across both valid variants.
/// Assert: every invalid input returns its exact CapsuleAndKeyFormsError variant, and both valid forms round-trip with exact form_descriptor() and constant-time PieceGroupKeyView equality.
#[test]
fn piece_group_key_products_enforce_layout_material_width_and_nonzero_guards_and_round_trip() {
    // Arrange
    let mismatch_view = build_piece_group_key_view(PieceGroupKeyViewOverrides {
        counter_layout: Some(CounterLayout::NinetySixIvThirtyTwo),
        ..PieceGroupKeyViewOverrides::default()
    });
    let wrong_kind_view = build_piece_group_key_view(PieceGroupKeyViewOverrides {
        key_material: Some(wrap_raw_secret_bytes(
            make_derived_key_form,
            vec![0x55_u8; AES_256_PIECE_GROUP_KEY_BYTES],
        )),
        ..PieceGroupKeyViewOverrides::default()
    });
    let wrong_len_view = build_piece_group_key_view(PieceGroupKeyViewOverrides {
        key_material: Some(wrap_piece_group_key_bytes(vec![0x55_u8; 64])),
        ..PieceGroupKeyViewOverrides::default()
    });
    let zero_key_view = build_piece_group_key_view(PieceGroupKeyViewOverrides {
        key_material: Some(wrap_piece_group_key_bytes(vec![
            0_u8;
            AES_256_PIECE_GROUP_KEY_BYTES
        ])),
        ..PieceGroupKeyViewOverrides::default()
    });

    // Act
    let multi_mismatch =
        PieceGroupKeyProduct::try_new(build_piece_group_key_product_constructor_params(
            PieceGroupKeyProductConstructorParamsOverrides {
                form_descriptor: Some(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
                view: Some(mismatch_view.clone()),
            },
        ));
    let single_mismatch = SingleUsePieceGroupKeyProduct::try_new(
        build_single_use_piece_group_key_product_constructor_params(
            SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                form_descriptor: Some(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
                view: Some(mismatch_view),
            },
        ),
    );
    let wrong_kind_err =
        PieceGroupKeyProduct::try_new(build_piece_group_key_product_constructor_params(
            PieceGroupKeyProductConstructorParamsOverrides {
                form_descriptor: Some(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
                view: Some(wrong_kind_view),
            },
        ));
    let wrong_len_err = SingleUsePieceGroupKeyProduct::try_new(
        build_single_use_piece_group_key_product_constructor_params(
            SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                form_descriptor: Some(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
                view: Some(wrong_len_view),
            },
        ),
    );
    let zero_key_err =
        PieceGroupKeyProduct::try_new(build_piece_group_key_product_constructor_params(
            PieceGroupKeyProductConstructorParamsOverrides {
                form_descriptor: Some(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour),
                view: Some(zero_key_view),
            },
        ));

    // Assert
    assert_eq!(
        multi_mismatch,
        Err(CapsuleAndKeyFormsError::PieceGroupKeyFormMismatch {
            expected_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
            actual_form: PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo,
        })
    );
    assert_eq!(
        single_mismatch,
        Err(CapsuleAndKeyFormsError::PieceGroupKeyFormMismatch {
            expected_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
            actual_form: PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo,
        })
    );
    assert_eq!(
        wrong_kind_err,
        Err(CapsuleAndKeyFormsError::PieceGroupKeyMaterialMismatch {
            expected_kind: SecretMaterialKind::PieceGroupKey,
            actual_kind: SecretMaterialKind::DerivedKeyMaterial,
        })
    );
    assert_eq!(
        wrong_len_err,
        Err(CapsuleAndKeyFormsError::PieceGroupKeyByteLengthMismatch {
            expected_bytes: AES_256_PIECE_GROUP_KEY_BYTES,
            actual_bytes: 64,
        })
    );
    assert_eq!(
        zero_key_err,
        Err(CapsuleAndKeyFormsError::ZeroPieceGroupKey)
    );

    for form in PieceGroupKeyFormDescriptor::ALL {
        let expected_view = build_piece_group_key_view(PieceGroupKeyViewOverrides {
            counter_layout: Some(form.counter_layout()),
            ..PieceGroupKeyViewOverrides::default()
        });
        let multi =
            PieceGroupKeyProduct::try_new(build_piece_group_key_product_constructor_params(
                PieceGroupKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: Some(expected_view.clone()),
                },
            ))
            .expect("valid PieceGroupKeyProduct");
        let single = SingleUsePieceGroupKeyProduct::try_new(
            build_single_use_piece_group_key_product_constructor_params(
                SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(form),
                    view: Some(expected_view.clone()),
                },
            ),
        )
        .expect("valid SingleUsePieceGroupKeyProduct");

        assert_eq!(multi.form_descriptor(), form);
        assert_eq!(single.form_descriptor(), form);
        assert_eq!(
            multi
                .decode_receipt(build_piece_group_key_product_receipt_params(
                    PieceGroupKeyProductReceiptParamsOverrides {
                        accepted_form: Some(form),
                    },
                ))
                .expect("multi decode"),
            expected_view
        );
        assert_eq!(
            single
                .decode_receipt(build_single_use_piece_group_key_product_receipt_params(
                    SingleUsePieceGroupKeyProductReceiptParamsOverrides {
                        accepted_form: Some(form),
                    },
                ))
                .expect("single decode"),
            expected_view
        );
    }
} // piece_group_key_products_enforce_layout_material_width_and_nonzero_guards_and_round_trip

/// Covers: CR-06@v2, CR-07@v2, XA-01@v2, BRANCH-PIECE-GROUP-KEY-DECODE-FORM-MISMATCH@v2, BRANCH-PIECE-GROUP-KEY-DECODE-WRAPPER-INSPECT-REFUSAL@v2, BRANCH-PIECE-GROUP-KEY-DECODE-UNSUPPORTED-VERSION, BRANCH-PIECE-GROUP-KEY-DECODE-CODEC-REFUSAL@v2, BRANCH-PIECE-GROUP-KEY-DECODE-HEADER-OR-GEOMETRY-REFUSAL@v2, BRANCH-PIECE-GROUP-KEY-DECODE-ZERO-KEY@v2
/// Contract: decode_receipt on PieceGroupKeyProduct and SingleUsePieceGroupKeyProduct borrows self without consuming it and refuses form mismatch, wrong wrapper material kind or SingleUseScope, unsupported encoding-version wire bytes, V1-prefixed 16-byte truncated head slices, unknown or mismatched CounterLayout wire codes, zero deployment_id, group_index > MAX_GROUP_INDEX, and all-zero key bytes.
/// Arrange: valid SixtyFourIvSixtyFour product alongside wrong-material, wrong-scope, 0_u8 and 7_u8 versioned, V1-prefixed 16-byte truncated, unknown-layout, mismatched-layout, zero-deployment-id, unaddressable-group-index, and zero-key instances.
/// Act: invoke decode_receipt across each corrupted instance without consuming self.
/// Assert: each decode_receipt call returns the exact expected CapsuleAndKeyFormsError variant.
#[test]
fn piece_group_key_decode_receipt_refuses_wrapper_version_codec_layout_identity_geometry_and_zero_key_corruptions()
 {
    // Arrange
    let form = PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour;
    let schema = form.schema().expect("piece-group key schema");
    let valid_multi =
        build_piece_group_key_product(PieceGroupKeyProductConstructorParamsOverrides::default());
    let canonical = valid_multi.encoding.expose_secret_bytes().to_vec();
    let canonical_abi = strip_version_tag(&canonical);
    let over_max_group = MAX_GROUP_INDEX.saturating_add(1);
    let multi_receipt =
        build_piece_group_key_product_receipt_params(PieceGroupKeyProductReceiptParamsOverrides {
            accepted_form: Some(form),
        });
    let single_receipt = build_single_use_piece_group_key_product_receipt_params(
        SingleUsePieceGroupKeyProductReceiptParamsOverrides {
            accepted_form: Some(form),
        },
    );
    let valid_key = [0x81_u8; AES_256_PIECE_GROUP_KEY_BYTES];

    let wrong_kind_multi = PieceGroupKeyProduct {
        form_descriptor: form,
        encoding: wrap_raw_secret_bytes(make_derived_key_form, canonical.clone()),
    };
    let wrong_scope_single = SingleUsePieceGroupKeyProduct {
        form_descriptor: form,
        encoding: wrap_raw_single_use_bytes(
            SingleUseScope::AssetScope,
            make_piece_group_key_form,
            canonical,
        ),
    };
    let bad_ver_multi = PieceGroupKeyProduct {
        form_descriptor: form,
        encoding: wrap_piece_group_key_bytes(prepend_version_tag(0_u8, &canonical_abi)),
    };
    let bad_ver_single = SingleUsePieceGroupKeyProduct {
        form_descriptor: form,
        encoding: wrap_raw_single_use_bytes(
            SingleUseScope::Unscoped,
            make_piece_group_key_form,
            prepend_version_tag(7_u8, &canonical_abi),
        ),
    };
    let truncated_single = SingleUsePieceGroupKeyProduct {
        form_descriptor: form,
        encoding: wrap_raw_single_use_bytes(
            SingleUseScope::Unscoped,
            make_piece_group_key_form,
            prepend_version_tag(
                CapsuleAndKeyFormsEncodingVersion::V1.wire_code(),
                &[0xBB_u8; 16],
            ),
        ),
    };
    let wire_corruptions: [(Vec<FieldValue>, CapsuleAndKeyFormsError); 5] = [
        (
            vec![
                FieldValue::Uint8(0_u8),
                FieldValue::Bytes64(NON_ZERO_DEPLOYMENT_BYTES),
                FieldValue::Uint64(0),
                FieldValue::Bytes32(valid_key),
            ],
            CapsuleAndKeyFormsError::PieceGeometry(
                PieceGeometryError::UnknownCounterLayoutWireCode { wire_code: 0 },
            ),
        ),
        (
            vec![
                FieldValue::Uint8(CounterLayout::NinetySixIvThirtyTwo.wire_code()),
                FieldValue::Bytes64(NON_ZERO_DEPLOYMENT_BYTES),
                FieldValue::Uint64(0),
                FieldValue::Bytes32(valid_key),
            ],
            CapsuleAndKeyFormsError::CounterLayoutMismatch {
                expected_layout: CounterLayout::SixtyFourIvSixtyFour,
                actual_layout: CounterLayout::NinetySixIvThirtyTwo,
            },
        ),
        (
            vec![
                FieldValue::Uint8(CounterLayout::SixtyFourIvSixtyFour.wire_code()),
                FieldValue::Bytes64(ZERO_BYTES64),
                FieldValue::Uint64(0),
                FieldValue::Bytes32(valid_key),
            ],
            CapsuleAndKeyFormsError::DeploymentIdentity(DeploymentIdentityError::ZeroDeploymentId),
        ),
        (
            vec![
                FieldValue::Uint8(CounterLayout::SixtyFourIvSixtyFour.wire_code()),
                FieldValue::Bytes64(NON_ZERO_DEPLOYMENT_BYTES),
                FieldValue::Uint64(over_max_group),
                FieldValue::Bytes32(valid_key),
            ],
            CapsuleAndKeyFormsError::PieceGeometry(
                PieceGeometryError::GroupIndexExceedsAddressableCeiling {
                    max_index: MAX_GROUP_INDEX,
                    actual_index: over_max_group,
                },
            ),
        ),
        (
            vec![
                FieldValue::Uint8(CounterLayout::SixtyFourIvSixtyFour.wire_code()),
                FieldValue::Bytes64(NON_ZERO_DEPLOYMENT_BYTES),
                FieldValue::Uint64(0),
                FieldValue::Bytes32([0_u8; AES_256_PIECE_GROUP_KEY_BYTES]),
            ],
            CapsuleAndKeyFormsError::ZeroPieceGroupKey,
        ),
    ];

    // Act
    let form_mismatch = valid_multi.decode_receipt(build_piece_group_key_product_receipt_params(
        PieceGroupKeyProductReceiptParamsOverrides {
            accepted_form: Some(PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo),
        },
    ));
    let wrong_kind_err = wrong_kind_multi.decode_receipt(multi_receipt);
    let wrong_scope_err = wrong_scope_single.decode_receipt(single_receipt);
    let bad_ver_multi_err = bad_ver_multi.decode_receipt(multi_receipt);
    let bad_ver_single_err = bad_ver_single.decode_receipt(single_receipt);
    let truncated_err = truncated_single.decode_receipt(single_receipt);
    let wire_outcomes: Vec<_> = wire_corruptions
        .into_iter()
        .map(|(fields, expected_err)| {
            let product = PieceGroupKeyProduct {
                form_descriptor: form,
                encoding: wrap_piece_group_key_bytes(encode_versioned_raw_evm_frame(
                    &schema, fields,
                )),
            };
            (product.decode_receipt(multi_receipt), Err(expected_err))
        })
        .collect();

    // Assert
    assert_eq!(
        form_mismatch,
        Err(CapsuleAndKeyFormsError::PieceGroupKeyFormMismatch {
            expected_form: PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo,
            actual_form: form,
        })
    );
    assert_eq!(
        wrong_kind_err,
        Err(CapsuleAndKeyFormsError::PieceGroupKeyMaterialMismatch {
            expected_kind: SecretMaterialKind::PieceGroupKey,
            actual_kind: SecretMaterialKind::DerivedKeyMaterial,
        })
    );
    let secret_form_161 = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: PIECE_GROUP_KEY_ENCODED_BYTES,
    };
    assert_eq!(
        wrong_scope_err,
        Err(CapsuleAndKeyFormsError::SingleUseWrapper(
            SingleUseWrapperError::ReceiptFormMismatch {
                expected_form: SingleUseFormDescriptor::Unscoped {
                    secret_form: secret_form_161,
                },
                actual_form: SingleUseFormDescriptor::AssetScoped {
                    secret_form: secret_form_161,
                },
            }
        ))
    );
    assert_eq!(
        bad_ver_multi_err,
        Err(CapsuleAndKeyFormsError::UnsupportedEncodingVersion { wire_code: 0 })
    );
    assert_eq!(
        bad_ver_single_err,
        Err(CapsuleAndKeyFormsError::UnsupportedEncodingVersion { wire_code: 7 })
    );
    assert_eq!(
        truncated_err,
        Err(CapsuleAndKeyFormsError::CanonicalCodec(
            CanonicalCodecError::TruncatedField {
                index: 0,
                needed_bytes: 32,
                remaining_bytes: 16,
            }
        ))
    );
    for (actual, expected) in wire_outcomes {
        assert_eq!(actual, expected);
    }
} // piece_group_key_decode_receipt_refuses_wrapper_version_codec_layout_identity_geometry_and_zero_key_corruptions

/// Covers: CR-07@v2, BRANCH-PIECE-GROUP-KEY-INTO-SINGLE-USE-WRAPPER-REFUSAL, BRANCH-PIECE-GROUP-KEY-INTO-SINGLE-USE@v2, BRANCH-PIECE-GROUP-KEY-EXPOSE-FOR-CUSTODY-REFUSED-MEMORY-ONLY, BRANCH-SINGLE-USE-PIECE-GROUP-KEY-COMMIT-REFUSED@v2, BRANCH-SINGLE-USE-PIECE-GROUP-KEY-COMMIT-SUCCESS@v2, BRANCH-SINGLE-USE-PIECE-GROUP-KEY-COMMIT-ERROR-INTO-UNCONSUMED
/// Contract: PieceGroupKeyProduct fallibly transitions into Unscoped SingleUsePieceGroupKeyProduct via into_single_use and from_piece_group_key (surfacing SingleUseWrapperError on wrapper secret-form mismatch), both wrappers refuse expose_for_custody as MemoryOnly PieceGroupKey, refused commits (DurableStoreCustody and HolderAssistedGrantEmission) return whole SingleUsePieceGroupKeyCommitError values exposing reason() and preserving the constant-time-equal unconsumed product via into_unconsumed(), and OutputEmission commit returns the whole expected SingleUseCommitReceipt.
/// Arrange: SixtyFourIvSixtyFour and NinetySixIvThirtyTwo PieceGroupKeyProduct and SingleUsePieceGroupKeyProduct instances, a wrong-material-kind PieceGroupKeyProduct for transition-refusal proof, plus expected SingleUsePieceGroupKeyCommitError and SingleUseCommitReceipt fixtures.
/// Act: evaluate into_single_use and from_piece_group_key on wrong-kind and valid products, expose_for_custody on both wrappers, refused DurableStoreCustody and HolderAssistedGrantEmission commits with reason() and into_unconsumed() recovery, and admitted OutputEmission commits.
/// Assert: wrong-kind transition surfaces SingleUseWrapperError::SecretFormMismatch, valid transitioned single-use products compare constant-time equal to direct single-use products, expose_for_custody returns exact MemoryOnlySecretPersistenceRefused errors, both refused commits equal the whole expected SingleUsePieceGroupKeyCommitError and recover constant-time-equal unconsumed products via into_unconsumed(), and OutputEmission commit equals the whole expected SingleUseCommitReceipt.
#[test]
fn piece_group_key_custody_refusal_single_use_transition_and_commit_recovery_preserve_invariants() {
    // Arrange
    let form_64 = PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour;
    let form_96 = PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo;
    let secret_form_161 = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: PIECE_GROUP_KEY_ENCODED_BYTES,
    };
    let wrong_secret_form_161 = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: PIECE_GROUP_KEY_ENCODED_BYTES,
    };

    let multi_64 = build_piece_group_key_product(PieceGroupKeyProductConstructorParamsOverrides {
        form_descriptor: Some(form_64),
        view: None,
    });
    let wrong_kind_multi = PieceGroupKeyProduct {
        form_descriptor: form_64,
        encoding: wrap_raw_secret_bytes(
            make_derived_key_form,
            vec![0x66_u8; PIECE_GROUP_KEY_ENCODED_BYTES],
        ),
    };
    let expected_su_64 = build_single_use_piece_group_key_product(
        SingleUsePieceGroupKeyProductConstructorParamsOverrides {
            form_descriptor: Some(form_64),
            view: None,
        },
    );
    let multi_96 = build_piece_group_key_product(PieceGroupKeyProductConstructorParamsOverrides {
        form_descriptor: Some(form_96),
        view: None,
    });
    let expected_su_96 = build_single_use_piece_group_key_product(
        SingleUsePieceGroupKeyProductConstructorParamsOverrides {
            form_descriptor: Some(form_96),
            view: None,
        },
    );

    let expected_durable_reason =
        CapsuleAndKeyFormsError::SingleUseWrapper(SingleUseWrapperError::SecretWrapper(
            SecretWrapperError::MemoryOnlySecretPersistenceRefused {
                material_kind: SecretMaterialKind::PieceGroupKey,
            },
        ));
    let expected_durable_err =
        build_single_use_piece_group_key_commit_error(SingleUsePieceGroupKeyCommitErrorOverrides {
            reason: Some(expected_durable_reason.clone()),
            unconsumed: Some(build_single_use_piece_group_key_product(
                SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(form_64),
                    view: None,
                },
            )),
        });
    let expected_grant_reason = CapsuleAndKeyFormsError::SingleUseWrapper(
        SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
            scope: SingleUseScope::Unscoped,
        },
    );
    let expected_grant_err =
        build_single_use_piece_group_key_commit_error(SingleUsePieceGroupKeyCommitErrorOverrides {
            reason: Some(expected_grant_reason.clone()),
            unconsumed: Some(build_single_use_piece_group_key_product(
                SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(form_64),
                    view: None,
                },
            )),
        });
    let expected_output_receipt =
        build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                secret_form: secret_form_161,
            }),
            commit_mode: Some(SingleUseCommitMode::OutputEmission),
        });

    // Act
    let into_refusal = wrong_kind_multi.clone().into_single_use();
    let from_refusal = SingleUsePieceGroupKeyProduct::from_piece_group_key(wrong_kind_multi);
    let multi_custody = multi_64.expose_for_custody().map(<[u8]>::to_vec);
    let su_64 = multi_64.into_single_use().expect("valid into_single_use");
    let su_96 = SingleUsePieceGroupKeyProduct::from_piece_group_key(multi_96)
        .expect("valid from_piece_group_key");
    let su_custody = su_64.expose_for_custody().map(<[u8]>::to_vec);

    let su_64_matches = su_64.ct_eq(&expected_su_64).unwrap_u8();
    let su_96_matches = su_96.ct_eq(&expected_su_96).unwrap_u8();

    let durable_refusal = su_64
        .commit(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::DurableStoreCustody),
            },
        ))
        .expect_err("MemoryOnly PieceGroupKey refuses DurableStoreCustody");
    let durable_err_matches = durable_refusal == expected_durable_err;
    let durable_reason_matches = durable_refusal.reason() == &expected_durable_reason;
    let recovered_after_durable = durable_refusal.into_unconsumed();
    let recovered_durable_ct = recovered_after_durable.ct_eq(&expected_su_64).unwrap_u8();

    let grant_refusal = recovered_after_durable
        .commit(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::HolderAssistedGrantEmission),
            },
        ))
        .expect_err("Unscoped PieceGroupKey refuses HolderAssistedGrantEmission");
    let grant_err_matches = grant_refusal == expected_grant_err;
    let grant_reason_matches = grant_refusal.reason() == &expected_grant_reason;
    let recovered_after_grant = grant_refusal.into_unconsumed();
    let recovered_grant_ct = recovered_after_grant.ct_eq(&expected_su_64).unwrap_u8();

    let output_commit = recovered_after_grant.commit(build_single_use_commit_params(
        SingleUseCommitParamsOverrides {
            mode: Some(SingleUseCommitMode::OutputEmission),
        },
    ));
    let output_commit_96 = su_96.commit(build_single_use_commit_params(
        SingleUseCommitParamsOverrides {
            mode: Some(SingleUseCommitMode::OutputEmission),
        },
    ));

    // Assert
    let expected_transition_err = Err(CapsuleAndKeyFormsError::SingleUseWrapper(
        SingleUseWrapperError::SecretFormMismatch {
            declared_secret_form: secret_form_161,
            actual_secret_form: wrong_secret_form_161,
        },
    ));
    assert_eq!(into_refusal, expected_transition_err);
    assert_eq!(from_refusal, expected_transition_err);
    assert_eq!(su_64_matches, 1);
    assert_eq!(su_96_matches, 1);
    assert_eq!(
        multi_custody,
        Err(CapsuleAndKeyFormsError::SecretWrapper(
            SecretWrapperError::MemoryOnlySecretPersistenceRefused {
                material_kind: SecretMaterialKind::PieceGroupKey,
            }
        ))
    );
    assert_eq!(
        su_custody,
        Err(CapsuleAndKeyFormsError::SingleUseWrapper(
            SingleUseWrapperError::SecretWrapper(
                SecretWrapperError::MemoryOnlySecretPersistenceRefused {
                    material_kind: SecretMaterialKind::PieceGroupKey,
                }
            )
        ))
    );
    assert!(durable_err_matches);
    assert!(durable_reason_matches);
    assert_eq!(recovered_durable_ct, 1);
    assert!(grant_err_matches);
    assert!(grant_reason_matches);
    assert_eq!(recovered_grant_ct, 1);
    assert_eq!(output_commit, Ok(expected_output_receipt));
    assert_eq!(output_commit_96, Ok(expected_output_receipt));
} // piece_group_key_custody_refusal_single_use_transition_and_commit_recovery_preserve_invariants
