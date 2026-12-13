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
    NON_ZERO_DEPLOYMENT_BYTES, ZERO_BYTES64, encode_raw_evm_frame, wrap_raw_secret_bytes,
    wrap_raw_single_use_bytes,
};
use super::{
    AES_256_PIECE_GROUP_KEY_BYTES, CapsuleAndKeyFormsError, PIECE_GROUP_KEY_ENCODED_BYTES,
    PieceGroupKeyFormDescriptor, PieceGroupKeyProduct,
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

/// Covers: CR-06, CR-07, CR-08, XA-01, BRANCH-PIECE-GROUP-KEY-ENCODE-FORM-MISMATCH, BRANCH-PIECE-GROUP-KEY-ENCODE-MATERIAL-KIND-MISMATCH, BRANCH-PIECE-GROUP-KEY-ENCODE-LENGTH-MISMATCH, BRANCH-PIECE-GROUP-KEY-ENCODE-ZERO-KEY, BRANCH-PIECE-GROUP-KEY-ENCODE-VALID, BRANCH-PIECE-GROUP-KEY-DECODE-VALID, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR
/// Contract: PieceGroupKeyProduct::try_new and SingleUsePieceGroupKeyProduct::try_new refuse counter-layout form mismatch, non-PieceGroupKey secret classification, non-32-byte key width, and all-zero 32-byte keys, and encode both PieceGroupKeyFormDescriptor variants round-tripping through borrow-decoding decode_receipt.
/// Arrange: mismatched layout view, DerivedKeyMaterial-classified key_material view, 64-byte PieceGroupKey view, all-zero 32-byte PieceGroupKey view, and valid views across both PieceGroupKeyFormDescriptor variants.
/// Act: invoke try_new on multi-use and single-use products across all invalid inputs and encode/inspect/decode across both valid variants.
/// Assert: every invalid input returns its exact CapsuleAndKeyFormsError variant, and both valid forms round-trip with exact form_descriptor() and constant-time PieceGroupKeyView equality.
#[test]
fn piece_group_key_products_enforce_layout_material_width_and_nonzero_guards_and_round_trip() {
    // Arrange
    let mismatch_view = build_piece_group_key_view(PieceGroupKeyViewOverrides {
        counter_layout: Some(CounterLayout::AesCtr96Iv32Block),
        ..PieceGroupKeyViewOverrides::default()
    });
    let wrong_kind_view = build_piece_group_key_view(PieceGroupKeyViewOverrides {
        key_material: Some(wrap_raw_secret_bytes(
            SecretMaterialKind::DerivedKeyMaterial,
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
                form_descriptor: Some(PieceGroupKeyFormDescriptor::Aes256Ctr64Iv64Block),
                view: Some(mismatch_view.clone()),
            },
        ));
    let single_mismatch = SingleUsePieceGroupKeyProduct::try_new(
        build_single_use_piece_group_key_product_constructor_params(
            SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                form_descriptor: Some(PieceGroupKeyFormDescriptor::Aes256Ctr64Iv64Block),
                view: Some(mismatch_view),
            },
        ),
    );
    let wrong_kind_err =
        PieceGroupKeyProduct::try_new(build_piece_group_key_product_constructor_params(
            PieceGroupKeyProductConstructorParamsOverrides {
                form_descriptor: Some(PieceGroupKeyFormDescriptor::Aes256Ctr64Iv64Block),
                view: Some(wrong_kind_view),
            },
        ));
    let wrong_len_err = SingleUsePieceGroupKeyProduct::try_new(
        build_single_use_piece_group_key_product_constructor_params(
            SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                form_descriptor: Some(PieceGroupKeyFormDescriptor::Aes256Ctr64Iv64Block),
                view: Some(wrong_len_view),
            },
        ),
    );
    let zero_key_err =
        PieceGroupKeyProduct::try_new(build_piece_group_key_product_constructor_params(
            PieceGroupKeyProductConstructorParamsOverrides {
                form_descriptor: Some(PieceGroupKeyFormDescriptor::Aes256Ctr64Iv64Block),
                view: Some(zero_key_view),
            },
        ));

    // Assert
    assert_eq!(
        multi_mismatch,
        Err(CapsuleAndKeyFormsError::PieceGroupKeyFormMismatch {
            expected_form: PieceGroupKeyFormDescriptor::Aes256Ctr64Iv64Block,
            actual_form: PieceGroupKeyFormDescriptor::Aes256Ctr96Iv32Block,
        })
    );
    assert_eq!(
        single_mismatch,
        Err(CapsuleAndKeyFormsError::PieceGroupKeyFormMismatch {
            expected_form: PieceGroupKeyFormDescriptor::Aes256Ctr64Iv64Block,
            actual_form: PieceGroupKeyFormDescriptor::Aes256Ctr96Iv32Block,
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

/// Covers: CR-06, CR-07, XA-01, BRANCH-PIECE-GROUP-KEY-DECODE-FORM-MISMATCH, BRANCH-PIECE-GROUP-KEY-DECODE-WRAPPER-INSPECT-REFUSAL, BRANCH-PIECE-GROUP-KEY-DECODE-CODEC-REFUSAL, BRANCH-PIECE-GROUP-KEY-DECODE-HEADER-OR-GEOMETRY-REFUSAL, BRANCH-PIECE-GROUP-KEY-DECODE-ZERO-KEY
/// Contract: decode_receipt on PieceGroupKeyProduct and SingleUsePieceGroupKeyProduct borrows self without consuming it and refuses form mismatch, wrong wrapper material kind or SingleUseScope, 16-byte truncated head slices, unknown or mismatched CounterLayout wire codes, zero deployment_id, group_index > MAX_GROUP_INDEX, and all-zero key bytes.
/// Arrange: valid Aes256Ctr64Iv64Block product alongside wrong-material, wrong-scope, 16-byte truncated, unknown-layout, mismatched-layout, zero-deployment-id, unaddressable-group-index, and zero-key instances.
/// Act: invoke decode_receipt across each corrupted instance without consuming self.
/// Assert: each decode_receipt call returns the exact expected CapsuleAndKeyFormsError variant.
#[test]
fn piece_group_key_decode_receipt_refuses_wrapper_codec_layout_identity_geometry_and_zero_key_corruptions()
 {
    // Arrange
    let form = PieceGroupKeyFormDescriptor::Aes256Ctr64Iv64Block;
    let schema = form.schema().expect("piece-group key schema");
    let valid_multi =
        build_piece_group_key_product(PieceGroupKeyProductConstructorParamsOverrides::default());
    let canonical = valid_multi.encoding.expose_secret_bytes().to_vec();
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
        encoding: wrap_raw_secret_bytes(SecretMaterialKind::DerivedKeyMaterial, canonical.clone()),
    };
    let wrong_scope_single = SingleUsePieceGroupKeyProduct {
        form_descriptor: form,
        encoding: wrap_raw_single_use_bytes(
            SingleUseScope::AssetScope,
            SecretMaterialKind::PieceGroupKey,
            canonical,
        ),
    };
    let truncated_single = SingleUsePieceGroupKeyProduct {
        form_descriptor: form,
        encoding: wrap_raw_single_use_bytes(
            SingleUseScope::Unscoped,
            SecretMaterialKind::PieceGroupKey,
            vec![0xBB_u8; 16],
        ),
    };
    let unknown_layout = PieceGroupKeyProduct {
        form_descriptor: form,
        encoding: wrap_piece_group_key_bytes(encode_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint8(0_u8),
                FieldValue::Bytes64(NON_ZERO_DEPLOYMENT_BYTES),
                FieldValue::Uint64(0),
                FieldValue::Bytes32(valid_key),
            ],
        )),
    };
    let mismatched_layout = PieceGroupKeyProduct {
        form_descriptor: form,
        encoding: wrap_piece_group_key_bytes(encode_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint8(CounterLayout::AesCtr96Iv32Block.wire_code()),
                FieldValue::Bytes64(NON_ZERO_DEPLOYMENT_BYTES),
                FieldValue::Uint64(0),
                FieldValue::Bytes32(valid_key),
            ],
        )),
    };
    let zero_dep = PieceGroupKeyProduct {
        form_descriptor: form,
        encoding: wrap_piece_group_key_bytes(encode_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint8(CounterLayout::AesCtr64Iv64Block.wire_code()),
                FieldValue::Bytes64(ZERO_BYTES64),
                FieldValue::Uint64(0),
                FieldValue::Bytes32(valid_key),
            ],
        )),
    };
    let overflow_group = PieceGroupKeyProduct {
        form_descriptor: form,
        encoding: wrap_piece_group_key_bytes(encode_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint8(CounterLayout::AesCtr64Iv64Block.wire_code()),
                FieldValue::Bytes64(NON_ZERO_DEPLOYMENT_BYTES),
                FieldValue::Uint64(MAX_GROUP_INDEX + 1),
                FieldValue::Bytes32(valid_key),
            ],
        )),
    };
    let zero_key = PieceGroupKeyProduct {
        form_descriptor: form,
        encoding: wrap_piece_group_key_bytes(encode_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint8(CounterLayout::AesCtr64Iv64Block.wire_code()),
                FieldValue::Bytes64(NON_ZERO_DEPLOYMENT_BYTES),
                FieldValue::Uint64(0),
                FieldValue::Bytes32([0_u8; AES_256_PIECE_GROUP_KEY_BYTES]),
            ],
        )),
    };

    // Act
    let form_mismatch = valid_multi.decode_receipt(build_piece_group_key_product_receipt_params(
        PieceGroupKeyProductReceiptParamsOverrides {
            accepted_form: Some(PieceGroupKeyFormDescriptor::Aes256Ctr96Iv32Block),
        },
    ));
    let wrong_kind_err = wrong_kind_multi.decode_receipt(multi_receipt);
    let wrong_scope_err = wrong_scope_single.decode_receipt(single_receipt);
    let truncated_err = truncated_single.decode_receipt(single_receipt);
    let unknown_layout_err = unknown_layout.decode_receipt(multi_receipt);
    let mismatched_layout_err = mismatched_layout.decode_receipt(multi_receipt);
    let zero_dep_err = zero_dep.decode_receipt(multi_receipt);
    let overflow_group_err = overflow_group.decode_receipt(multi_receipt);
    let zero_key_err = zero_key.decode_receipt(multi_receipt);

    // Assert
    assert_eq!(
        form_mismatch,
        Err(CapsuleAndKeyFormsError::PieceGroupKeyFormMismatch {
            expected_form: PieceGroupKeyFormDescriptor::Aes256Ctr96Iv32Block,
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
    let secret_form_160 = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: PIECE_GROUP_KEY_ENCODED_BYTES,
    };
    assert_eq!(
        wrong_scope_err,
        Err(CapsuleAndKeyFormsError::SingleUseWrapper(
            SingleUseWrapperError::ReceiptFormMismatch {
                expected_form: SingleUseFormDescriptor::Unscoped {
                    secret_form: secret_form_160,
                },
                actual_form: SingleUseFormDescriptor::AssetScoped {
                    secret_form: secret_form_160,
                },
            }
        ))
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
        Err(CapsuleAndKeyFormsError::ZeroPieceGroupKey)
    );
} // piece_group_key_decode_receipt_refuses_wrapper_codec_layout_identity_geometry_and_zero_key_corruptions

/// Covers: CR-07, BRANCH-PIECE-GROUP-KEY-INTO-SINGLE-USE, BRANCH-PIECE-GROUP-KEY-EXPOSE-FOR-CUSTODY-REFUSED-MEMORY-ONLY, BRANCH-SINGLE-USE-PIECE-GROUP-KEY-COMMIT-REFUSED, BRANCH-SINGLE-USE-PIECE-GROUP-KEY-COMMIT-SUCCESS, BRANCH-SINGLE-USE-PIECE-GROUP-KEY-COMMIT-ERROR-INTO-UNCONSUMED
/// Contract: PieceGroupKeyProduct transitions into Unscoped SingleUsePieceGroupKeyProduct via into_single_use and from_piece_group_key, both wrappers refuse expose_for_custody as MemoryOnly PieceGroupKey, refused commits (DurableStoreCustody and HolderAssistedGrantEmission) return whole SingleUsePieceGroupKeyCommitError values preserving the constant-time-equal unconsumed product via into_unconsumed(), and OutputEmission commit returns the whole expected SingleUseCommitReceipt.
/// Arrange: Aes256Ctr64Iv64Block and Aes256Ctr96Iv32Block PieceGroupKeyProduct and SingleUsePieceGroupKeyProduct instances plus expected SingleUsePieceGroupKeyCommitError and SingleUseCommitReceipt fixtures.
/// Act: evaluate into_single_use, from_piece_group_key, expose_for_custody on both wrappers, refused DurableStoreCustody and HolderAssistedGrantEmission commits with into_unconsumed() recovery, and admitted OutputEmission commits.
/// Assert: transitioned single-use products compare constant-time equal to direct single-use products, expose_for_custody returns exact MemoryOnlySecretPersistenceRefused errors, both refused commits equal the whole expected SingleUsePieceGroupKeyCommitError and recover constant-time-equal unconsumed products via into_unconsumed(), and OutputEmission commit equals the whole expected SingleUseCommitReceipt.
#[test]
fn piece_group_key_custody_refusal_single_use_transition_and_commit_recovery_preserve_invariants() {
    // Arrange
    let form_64 = PieceGroupKeyFormDescriptor::Aes256Ctr64Iv64Block;
    let form_96 = PieceGroupKeyFormDescriptor::Aes256Ctr96Iv32Block;
    let secret_form_160 = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: PIECE_GROUP_KEY_ENCODED_BYTES,
    };

    let multi_64 = build_piece_group_key_product(PieceGroupKeyProductConstructorParamsOverrides {
        form_descriptor: Some(form_64),
        view: None,
    });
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

    let expected_durable_err =
        build_single_use_piece_group_key_commit_error(SingleUsePieceGroupKeyCommitErrorOverrides {
            reason: Some(SingleUseWrapperError::SecretWrapper(
                SecretWrapperError::MemoryOnlySecretPersistenceRefused {
                    material_kind: SecretMaterialKind::PieceGroupKey,
                },
            )),
            unconsumed: Some(build_single_use_piece_group_key_product(
                SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(form_64),
                    view: None,
                },
            )),
        });
    let expected_grant_err =
        build_single_use_piece_group_key_commit_error(SingleUsePieceGroupKeyCommitErrorOverrides {
            reason: Some(SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                scope: SingleUseScope::Unscoped,
            }),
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
                secret_form: secret_form_160,
            }),
            commit_mode: Some(SingleUseCommitMode::OutputEmission),
        });

    // Act
    let multi_custody = multi_64.expose_for_custody().map(<[u8]>::to_vec);
    let su_64 = multi_64.into_single_use();
    let su_96 = SingleUsePieceGroupKeyProduct::from_piece_group_key(multi_96);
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
    assert_eq!(recovered_durable_ct, 1);
    assert!(grant_err_matches);
    assert_eq!(recovered_grant_ct, 1);
    assert_eq!(output_commit, Ok(expected_output_receipt));
    assert_eq!(output_commit_96, Ok(expected_output_receipt));
} // piece_group_key_custody_refusal_single_use_transition_and_commit_recovery_preserve_invariants
