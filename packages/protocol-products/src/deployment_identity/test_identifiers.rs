//! Unit tests for `DeploymentId`, `CompatibilitySuiteId`, `ParameterSetDigest`, `PrincipalId`, and `EntitlementId` form encoders and receipt decoders.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use canonical_codec::field_frame::{CanonicalCodecError, FieldKind};

use super::mock_malformed::prepend_v1_tag;
use super::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParamsOverrides,
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdReceiptParamsOverrides,
    CompatibilitySuiteIdViewOverrides, DeploymentId, DeploymentIdConstructorParamsOverrides,
    DeploymentIdFormDescriptor, DeploymentIdReceiptParamsOverrides, DeploymentIdViewOverrides,
    DeploymentIdentityEncodingVersion, DeploymentIdentityError, EVM_PRINCIPAL_ID_BYTES,
    EVM_UINT256_ENTITLEMENT_ID_BYTES, EntitlementId, EntitlementIdConstructorParamsOverrides,
    EntitlementIdFormDescriptor, EntitlementIdReceiptParamsOverrides, EntitlementIdView,
    EvmBytes20PrincipalViewOverrides, EvmUint256EntitlementViewOverrides, ParameterSetDigest,
    ParameterSetDigestConstructorParamsOverrides, ParameterSetDigestFormDescriptor,
    ParameterSetDigestReceiptParamsOverrides, ParameterSetDigestViewOverrides, PrincipalId,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
    PrincipalIdReceiptParamsOverrides, PrincipalIdView, ProtocolBytes64EntitlementViewOverrides,
    ProtocolBytes64PrincipalViewOverrides, VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
    VERSIONED_SINGLE_WORD_PRODUCT_ENCODED_BYTES, build_compatibility_suite_id_constructor_params,
    build_compatibility_suite_id_receipt_params, build_compatibility_suite_id_view,
    build_deployment_id_constructor_params, build_deployment_id_receipt_params,
    build_deployment_id_view, build_entitlement_id_constructor_params,
    build_entitlement_id_receipt_params, build_evm_bytes20_principal_view,
    build_evm_uint256_entitlement_view, build_parameter_set_digest_constructor_params,
    build_parameter_set_digest_receipt_params, build_parameter_set_digest_view,
    build_principal_id_constructor_params, build_principal_id_receipt_params,
    build_protocol_bytes64_entitlement_view, build_protocol_bytes64_principal_view,
};

/// Covers: IC-05@v3, IC-09@v2, XA-01@v2, BRANCH-BYTES64-PRODUCT-ENCODE-ZERO-REFUSAL, BRANCH-BYTES64-PRODUCT-ENCODE-VALID@v2, BRANCH-BYTES64-PRODUCT-DECODE-EMPTY-ENCODING, BRANCH-BYTES64-PRODUCT-DECODE-UNSUPPORTED-VERSION, BRANCH-BYTES64-PRODUCT-DECODE-CODEC-REFUSAL@v2, BRANCH-BYTES64-PRODUCT-DECODE-ZERO-REFUSAL@v2, BRANCH-BYTES64-PRODUCT-DECODE-VALID@v2, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR@v2
/// Contract: DeploymentId, CompatibilitySuiteId, and ParameterSetDigest refuse all-zero bytes64 on encode and decode, refuse empty and unsupported-version encodings, propagate EvmAbiCodec wire framing refusals unchanged, and round-trip canonical V1-prefixed non-zero 64-byte payloads.
/// Arrange: zero and non-zero 64-byte constructor params, empty/unsupported-version/truncated/over-limit raw wrappers, and V1-prefixed canonically ABI-encoded 64-byte zero wrappers across all three bytes64 products.
/// Act: invoke try_new, form_descriptor, and decode_receipt across valid, zero, empty, bad-version, and wire-corrupted cases.
/// Assert: zero payloads return exact ZeroDeploymentId / ZeroCompatibilitySuiteId / ZeroParameterSetDigest, empty/unsupported-version wrappers return EmptyProductEncoding and UnsupportedEncodingVersion, wire framing corruptions return exact CanonicalCodec errors, and valid non-zero payloads round-trip with 65-byte V1-prefixed ABI layout.
#[test]
fn bytes64_products_enforce_nonzero_invariants_propagate_codec_refusals_and_round_trip() {
    // Arrange
    let zero = [0_u8; BYTES64_IDENTIFIER_BYTES];
    let dep_zero_params =
        build_deployment_id_constructor_params(DeploymentIdConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                bytes: Some(zero),
            })),
        });
    let suite_zero_params = build_compatibility_suite_id_constructor_params(
        CompatibilitySuiteIdConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(build_compatibility_suite_id_view(
                CompatibilitySuiteIdViewOverrides { bytes: Some(zero) },
            )),
        },
    );
    let digest_zero_params = build_parameter_set_digest_constructor_params(
        ParameterSetDigestConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(build_parameter_set_digest_view(
                ParameterSetDigestViewOverrides { bytes: Some(zero) },
            )),
        },
    );

    let dep_valid_view = build_deployment_id_view(DeploymentIdViewOverrides {
        bytes: Some([0xA1_u8; BYTES64_IDENTIFIER_BYTES]),
    });
    let suite_valid_view = build_compatibility_suite_id_view(CompatibilitySuiteIdViewOverrides {
        bytes: Some([0xB2_u8; BYTES64_IDENTIFIER_BYTES]),
    });
    let digest_valid_view = build_parameter_set_digest_view(ParameterSetDigestViewOverrides {
        bytes: Some([0xC3_u8; BYTES64_IDENTIFIER_BYTES]),
    });

    let raw_empty_suite = CompatibilitySuiteId {
        form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        encoding: Vec::new(),
    };
    let raw_bad_ver_dep = DeploymentId {
        form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
        encoding: vec![0_u8; VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES],
    };
    let raw_v1_empty_suite = CompatibilitySuiteId {
        form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        encoding: vec![DeploymentIdentityEncodingVersion::V1.wire_code()],
    };
    let raw_truncated_dep = DeploymentId {
        form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
        encoding: prepend_v1_tag(vec![0xAA_u8; 32]),
    };
    let raw_overlimit_digest = ParameterSetDigest {
        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        encoding: prepend_v1_tag(vec![0xBB_u8; 96]),
    };
    let raw_zero_dep = DeploymentId {
        form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
        encoding: prepend_v1_tag(vec![0_u8; BYTES64_IDENTIFIER_BYTES]),
    };
    let raw_zero_suite = CompatibilitySuiteId {
        form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        encoding: prepend_v1_tag(vec![0_u8; BYTES64_IDENTIFIER_BYTES]),
    };
    let raw_zero_digest = ParameterSetDigest {
        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        encoding: prepend_v1_tag(vec![0_u8; BYTES64_IDENTIFIER_BYTES]),
    };

    // Act
    let dep_zero_encode = DeploymentId::try_new(dep_zero_params);
    let suite_zero_encode = CompatibilitySuiteId::try_new(suite_zero_params);
    let digest_zero_encode = ParameterSetDigest::try_new(digest_zero_params);

    let dep_product = DeploymentId::try_new(build_deployment_id_constructor_params(
        DeploymentIdConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(dep_valid_view),
        },
    ))
    .expect("valid deployment id");
    let suite_product =
        CompatibilitySuiteId::try_new(build_compatibility_suite_id_constructor_params(
            CompatibilitySuiteIdConstructorParamsOverrides {
                form_descriptor: None,
                view: Some(suite_valid_view),
            },
        ))
        .expect("valid suite id");
    let digest_product =
        ParameterSetDigest::try_new(build_parameter_set_digest_constructor_params(
            ParameterSetDigestConstructorParamsOverrides {
                form_descriptor: None,
                view: Some(digest_valid_view),
            },
        ))
        .expect("valid parameter digest");

    let dep_receipt =
        build_deployment_id_receipt_params(DeploymentIdReceiptParamsOverrides::default());
    let suite_receipt = build_compatibility_suite_id_receipt_params(
        CompatibilitySuiteIdReceiptParamsOverrides::default(),
    );
    let digest_receipt = build_parameter_set_digest_receipt_params(
        ParameterSetDigestReceiptParamsOverrides::default(),
    );

    // Assert
    assert_eq!(
        dep_zero_encode,
        Err(DeploymentIdentityError::ZeroDeploymentId)
    );
    assert_eq!(
        suite_zero_encode,
        Err(DeploymentIdentityError::ZeroCompatibilitySuiteId)
    );
    assert_eq!(
        digest_zero_encode,
        Err(DeploymentIdentityError::ZeroParameterSetDigest)
    );

    assert_eq!(
        dep_product.form_descriptor(),
        DeploymentIdFormDescriptor::CanonicalBytes64
    );
    assert_eq!(
        suite_product.form_descriptor(),
        CompatibilitySuiteIdFormDescriptor::CanonicalBytes64
    );
    assert_eq!(
        digest_product.form_descriptor(),
        ParameterSetDigestFormDescriptor::CanonicalBytes64
    );
    assert_eq!(
        dep_product.encoding.len(),
        VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES
    );
    assert_eq!(
        dep_product.encoding[0],
        DeploymentIdentityEncodingVersion::V1.wire_code()
    );
    assert_eq!(dep_product.decode_receipt(dep_receipt), Ok(dep_valid_view));
    assert_eq!(
        suite_product.decode_receipt(suite_receipt),
        Ok(suite_valid_view)
    );
    assert_eq!(
        digest_product.decode_receipt(digest_receipt),
        Ok(digest_valid_view)
    );

    assert_eq!(
        raw_empty_suite.decode_receipt(suite_receipt),
        Err(DeploymentIdentityError::EmptyProductEncoding)
    );
    assert_eq!(
        raw_bad_ver_dep.decode_receipt(dep_receipt),
        Err(DeploymentIdentityError::UnsupportedEncodingVersion { wire_code: 0 })
    );
    assert_eq!(
        raw_truncated_dep.decode_receipt(dep_receipt),
        Err(DeploymentIdentityError::CanonicalCodec(
            CanonicalCodecError::TruncatedField {
                index: 0,
                needed_bytes: 64,
                remaining_bytes: 32,
            }
        ))
    );
    assert_eq!(
        raw_v1_empty_suite.decode_receipt(suite_receipt),
        Err(DeploymentIdentityError::CanonicalCodec(
            CanonicalCodecError::TruncatedHeader {
                needed_bytes: 64,
                actual_bytes: 0,
            }
        ))
    );
    assert_eq!(
        raw_overlimit_digest.decode_receipt(digest_receipt),
        Err(DeploymentIdentityError::CanonicalCodec(
            CanonicalCodecError::EncodedFrameExceedsLimit {
                max_encoded_bytes: 64,
                actual_bytes: 96,
            }
        ))
    );
    assert_eq!(
        raw_zero_dep.decode_receipt(dep_receipt),
        Err(DeploymentIdentityError::ZeroDeploymentId)
    );
    assert_eq!(
        raw_zero_suite.decode_receipt(suite_receipt),
        Err(DeploymentIdentityError::ZeroCompatibilitySuiteId)
    );
    assert_eq!(
        raw_zero_digest.decode_receipt(digest_receipt),
        Err(DeploymentIdentityError::ZeroParameterSetDigest)
    );
} // bytes64_products_enforce_nonzero_invariants_propagate_codec_refusals_and_round_trip

/// Covers: IC-05@v3, LC-04@v2, XA-01@v2, BRANCH-PRINCIPAL-ID-ENCODE-FORM-MISMATCH, BRANCH-PRINCIPAL-ID-ENCODE-ZERO-REFUSAL, BRANCH-PRINCIPAL-ID-ENCODE-VALID@v2, BRANCH-PRINCIPAL-ID-DECODE-FORM-MISMATCH, BRANCH-PRINCIPAL-ID-DECODE-EMPTY-ENCODING, BRANCH-PRINCIPAL-ID-DECODE-UNSUPPORTED-VERSION, BRANCH-PRINCIPAL-ID-DECODE-CODEC-REFUSAL@v2, BRANCH-PRINCIPAL-ID-DECODE-ZERO-REFUSAL@v2, BRANCH-PRINCIPAL-ID-DECODE-VALID@v2, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR@v2
/// Contract: PrincipalId enforces descriptor-view agreement, refuses empty and unsupported-version encodings, refuses zero 20-byte and 64-byte principals, rejects dirty right-padding on EvmBytes20, and round-trips both EvmBytes20 and ProtocolBytes64 forms.
/// Arrange: mismatched constructor/receipt descriptors, empty/unsupported-version encodings, zero 20B/64B views and V1 encodings, dirty right-padded 32B EvmBytes20 wire word, and valid 20B/64B PrincipalId views.
/// Act: invoke PrincipalId::try_new, form_descriptor, and decode_receipt across all branches.
/// Assert: each refusal returns exact PrincipalIdFormMismatch, EmptyProductEncoding, UnsupportedEncodingVersion, ZeroPrincipalId, or CanonicalCodec(NonCanonicalEncoding), and valid forms round-trip with canonical V1-prefixed 33B and 65B layouts.
#[test]
fn principal_id_enforces_form_agreement_nonzero_addresses_canonical_padding_and_round_trip() {
    // Arrange
    let evm_valid = PrincipalIdView::EvmBytes20(build_evm_bytes20_principal_view(
        EvmBytes20PrincipalViewOverrides {
            bytes: Some([0x19_u8; EVM_PRINCIPAL_ID_BYTES]),
        },
    ));
    let proto_valid = PrincipalIdView::ProtocolBytes64(build_protocol_bytes64_principal_view(
        ProtocolBytes64PrincipalViewOverrides {
            bytes: Some([0x28_u8; BYTES64_IDENTIFIER_BYTES]),
        },
    ));
    let mismatch_params =
        build_principal_id_constructor_params(PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
            view: Some(proto_valid),
        });
    let zero_evm_params =
        build_principal_id_constructor_params(PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
            view: Some(PrincipalIdView::EvmBytes20(
                build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                    bytes: Some([0_u8; EVM_PRINCIPAL_ID_BYTES]),
                }),
            )),
        });
    let zero_proto_params =
        build_principal_id_constructor_params(PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
            view: Some(PrincipalIdView::ProtocolBytes64(
                build_protocol_bytes64_principal_view(ProtocolBytes64PrincipalViewOverrides {
                    bytes: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                }),
            )),
        });

    let empty_principal = PrincipalId {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        encoding: Vec::new(),
    };
    let bad_ver_principal = PrincipalId {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        encoding: vec![9_u8; VERSIONED_SINGLE_WORD_PRODUCT_ENCODED_BYTES],
    };
    let mut dirty_evm_word = [0_u8; 32];
    dirty_evm_word[..20].copy_from_slice(&[0x19_u8; 20]);
    dirty_evm_word[31] = 1_u8;
    let dirty_evm_principal = PrincipalId {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        encoding: prepend_v1_tag(dirty_evm_word.to_vec()),
    };
    let raw_zero_evm = PrincipalId {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        encoding: prepend_v1_tag(vec![0_u8; 32]),
    };
    let raw_zero_proto = PrincipalId {
        form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
        encoding: prepend_v1_tag(vec![0_u8; 64]),
    };

    // Act
    let evm_product = PrincipalId::try_new(build_principal_id_constructor_params(
        PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
            view: Some(evm_valid),
        },
    ))
    .expect("valid evm principal");
    let proto_product = PrincipalId::try_new(build_principal_id_constructor_params(
        PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
            view: Some(proto_valid),
        },
    ))
    .expect("valid protocol principal");
    let evm_receipt = build_principal_id_receipt_params(PrincipalIdReceiptParamsOverrides {
        accepted_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
    });

    // Assert
    assert_eq!(
        PrincipalId::try_new(mismatch_params),
        Err(DeploymentIdentityError::PrincipalIdFormMismatch {
            expected_form: PrincipalIdFormDescriptor::EvmBytes20,
            actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        })
    );
    assert_eq!(
        PrincipalId::try_new(zero_evm_params),
        Err(DeploymentIdentityError::ZeroPrincipalId {
            form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        })
    );
    assert_eq!(
        PrincipalId::try_new(zero_proto_params),
        Err(DeploymentIdentityError::ZeroPrincipalId {
            form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
        })
    );

    assert_eq!(
        evm_product.form_descriptor(),
        PrincipalIdFormDescriptor::EvmBytes20
    );
    assert_eq!(
        evm_product.encoding.len(),
        VERSIONED_SINGLE_WORD_PRODUCT_ENCODED_BYTES
    );
    assert_eq!(&evm_product.encoding[1..21], &[0x19_u8; 20]);
    assert_eq!(&evm_product.encoding[21..33], &[0_u8; 12]);
    assert_eq!(
        proto_product.form_descriptor(),
        PrincipalIdFormDescriptor::ProtocolBytes64
    );
    assert_eq!(
        proto_product.encoding.len(),
        VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES
    );

    assert_eq!(
        evm_product.decode_receipt(build_principal_id_receipt_params(
            PrincipalIdReceiptParamsOverrides {
                accepted_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
            }
        )),
        Err(DeploymentIdentityError::PrincipalIdFormMismatch {
            expected_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            actual_form: PrincipalIdFormDescriptor::EvmBytes20,
        })
    );
    assert_eq!(
        empty_principal.decode_receipt(evm_receipt),
        Err(DeploymentIdentityError::EmptyProductEncoding)
    );
    assert_eq!(
        bad_ver_principal.decode_receipt(evm_receipt),
        Err(DeploymentIdentityError::UnsupportedEncodingVersion { wire_code: 9 })
    );
    assert_eq!(
        dirty_evm_principal.decode_receipt(evm_receipt),
        Err(DeploymentIdentityError::CanonicalCodec(
            CanonicalCodecError::NonCanonicalEncoding {
                index: 0,
                kind: FieldKind::Bytes20,
            }
        ))
    );
    assert_eq!(
        raw_zero_evm.decode_receipt(evm_receipt),
        Err(DeploymentIdentityError::ZeroPrincipalId {
            form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        })
    );
    assert_eq!(
        raw_zero_proto.decode_receipt(build_principal_id_receipt_params(
            PrincipalIdReceiptParamsOverrides {
                accepted_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
            }
        )),
        Err(DeploymentIdentityError::ZeroPrincipalId {
            form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
        })
    );
    assert_eq!(evm_product.decode_receipt(evm_receipt), Ok(evm_valid));
    assert_eq!(
        proto_product.decode_receipt(build_principal_id_receipt_params(
            PrincipalIdReceiptParamsOverrides {
                accepted_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
            }
        )),
        Ok(proto_valid)
    );
} // principal_id_enforces_form_agreement_nonzero_addresses_canonical_padding_and_round_trip

/// Covers: IC-05@v3, LC-04@v2, XA-01@v2, BRANCH-ENTITLEMENT-ID-ENCODE-FORM-MISMATCH, BRANCH-ENTITLEMENT-ID-ENCODE-ZERO-REFUSAL, BRANCH-ENTITLEMENT-ID-ENCODE-VALID@v2, BRANCH-ENTITLEMENT-ID-DECODE-FORM-MISMATCH, BRANCH-ENTITLEMENT-ID-DECODE-EMPTY-ENCODING, BRANCH-ENTITLEMENT-ID-DECODE-UNSUPPORTED-VERSION, BRANCH-ENTITLEMENT-ID-DECODE-CODEC-REFUSAL@v2, BRANCH-ENTITLEMENT-ID-DECODE-ZERO-REFUSAL@v2, BRANCH-ENTITLEMENT-ID-DECODE-VALID@v2, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR@v2
/// Contract: EntitlementId enforces descriptor-view agreement, refuses empty and unsupported-version encodings, refuses all-zero 32-byte and 64-byte tokens on encode and decode, propagates codec wire refusals, and round-trips both EvmUint256 and ProtocolBytes64 forms.
/// Arrange: mismatched constructor/receipt descriptors, empty/unsupported-version encodings, zero 32B/64B views and raw V1 wire wrappers, truncated V1+16B wire wrapper, and valid 32B/64B EntitlementId views.
/// Act: invoke EntitlementId::try_new, form_descriptor, and decode_receipt across all branches.
/// Assert: each refusal returns exact EntitlementIdFormMismatch, EmptyProductEncoding, UnsupportedEncodingVersion, ZeroEntitlementId, or CanonicalCodec(TruncatedField), and valid forms round-trip cleanly.
#[test]
fn entitlement_id_enforces_form_agreement_nonzero_tokens_codec_refusals_and_round_trip() {
    // Arrange
    let evm_valid = EntitlementIdView::EvmUint256(build_evm_uint256_entitlement_view(
        EvmUint256EntitlementViewOverrides {
            bytes: Some([0x37_u8; EVM_UINT256_ENTITLEMENT_ID_BYTES]),
        },
    ));
    let proto_valid = EntitlementIdView::ProtocolBytes64(build_protocol_bytes64_entitlement_view(
        ProtocolBytes64EntitlementViewOverrides {
            bytes: Some([0x46_u8; BYTES64_IDENTIFIER_BYTES]),
        },
    ));
    let mismatch_params =
        build_entitlement_id_constructor_params(EntitlementIdConstructorParamsOverrides {
            form_descriptor: Some(EntitlementIdFormDescriptor::ProtocolBytes64),
            view: Some(evm_valid),
        });
    let zero_evm_params =
        build_entitlement_id_constructor_params(EntitlementIdConstructorParamsOverrides {
            form_descriptor: Some(EntitlementIdFormDescriptor::EvmUint256),
            view: Some(EntitlementIdView::EvmUint256(
                build_evm_uint256_entitlement_view(EvmUint256EntitlementViewOverrides {
                    bytes: Some([0_u8; EVM_UINT256_ENTITLEMENT_ID_BYTES]),
                }),
            )),
        });
    let zero_proto_params =
        build_entitlement_id_constructor_params(EntitlementIdConstructorParamsOverrides {
            form_descriptor: Some(EntitlementIdFormDescriptor::ProtocolBytes64),
            view: Some(EntitlementIdView::ProtocolBytes64(
                build_protocol_bytes64_entitlement_view(ProtocolBytes64EntitlementViewOverrides {
                    bytes: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
                }),
            )),
        });
    let empty_ent = EntitlementId {
        form_descriptor: EntitlementIdFormDescriptor::EvmUint256,
        encoding: Vec::new(),
    };
    let bad_ver_ent = EntitlementId {
        form_descriptor: EntitlementIdFormDescriptor::EvmUint256,
        encoding: vec![7_u8; VERSIONED_SINGLE_WORD_PRODUCT_ENCODED_BYTES],
    };
    let truncated_ent = EntitlementId {
        form_descriptor: EntitlementIdFormDescriptor::EvmUint256,
        encoding: prepend_v1_tag(vec![0x11_u8; 16]),
    };
    let raw_zero_evm = EntitlementId {
        form_descriptor: EntitlementIdFormDescriptor::EvmUint256,
        encoding: prepend_v1_tag(vec![0_u8; 32]),
    };
    let raw_zero_proto = EntitlementId {
        form_descriptor: EntitlementIdFormDescriptor::ProtocolBytes64,
        encoding: prepend_v1_tag(vec![0_u8; 64]),
    };

    // Act
    let evm_product = EntitlementId::try_new(build_entitlement_id_constructor_params(
        EntitlementIdConstructorParamsOverrides {
            form_descriptor: Some(EntitlementIdFormDescriptor::EvmUint256),
            view: Some(evm_valid),
        },
    ))
    .expect("valid evm entitlement");
    let proto_product = EntitlementId::try_new(build_entitlement_id_constructor_params(
        EntitlementIdConstructorParamsOverrides {
            form_descriptor: Some(EntitlementIdFormDescriptor::ProtocolBytes64),
            view: Some(proto_valid),
        },
    ))
    .expect("valid protocol entitlement");
    let evm_receipt = build_entitlement_id_receipt_params(EntitlementIdReceiptParamsOverrides {
        accepted_form: Some(EntitlementIdFormDescriptor::EvmUint256),
    });

    // Assert
    assert_eq!(
        EntitlementId::try_new(mismatch_params),
        Err(DeploymentIdentityError::EntitlementIdFormMismatch {
            expected_form: EntitlementIdFormDescriptor::ProtocolBytes64,
            actual_form: EntitlementIdFormDescriptor::EvmUint256,
        })
    );
    assert_eq!(
        EntitlementId::try_new(zero_evm_params),
        Err(DeploymentIdentityError::ZeroEntitlementId {
            form_descriptor: EntitlementIdFormDescriptor::EvmUint256,
        })
    );
    assert_eq!(
        EntitlementId::try_new(zero_proto_params),
        Err(DeploymentIdentityError::ZeroEntitlementId {
            form_descriptor: EntitlementIdFormDescriptor::ProtocolBytes64,
        })
    );

    assert_eq!(
        evm_product.form_descriptor(),
        EntitlementIdFormDescriptor::EvmUint256
    );
    assert_eq!(
        evm_product.encoding.len(),
        VERSIONED_SINGLE_WORD_PRODUCT_ENCODED_BYTES
    );
    assert_eq!(
        proto_product.form_descriptor(),
        EntitlementIdFormDescriptor::ProtocolBytes64
    );
    assert_eq!(
        proto_product.encoding.len(),
        VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES
    );

    assert_eq!(
        proto_product.decode_receipt(evm_receipt),
        Err(DeploymentIdentityError::EntitlementIdFormMismatch {
            expected_form: EntitlementIdFormDescriptor::EvmUint256,
            actual_form: EntitlementIdFormDescriptor::ProtocolBytes64,
        })
    );
    assert_eq!(
        empty_ent.decode_receipt(evm_receipt),
        Err(DeploymentIdentityError::EmptyProductEncoding)
    );
    assert_eq!(
        bad_ver_ent.decode_receipt(evm_receipt),
        Err(DeploymentIdentityError::UnsupportedEncodingVersion { wire_code: 7 })
    );
    assert_eq!(
        truncated_ent.decode_receipt(evm_receipt),
        Err(DeploymentIdentityError::CanonicalCodec(
            CanonicalCodecError::TruncatedField {
                index: 0,
                needed_bytes: 32,
                remaining_bytes: 16,
            }
        ))
    );
    assert_eq!(
        raw_zero_evm.decode_receipt(evm_receipt),
        Err(DeploymentIdentityError::ZeroEntitlementId {
            form_descriptor: EntitlementIdFormDescriptor::EvmUint256,
        })
    );
    assert_eq!(
        raw_zero_proto.decode_receipt(build_entitlement_id_receipt_params(
            EntitlementIdReceiptParamsOverrides {
                accepted_form: Some(EntitlementIdFormDescriptor::ProtocolBytes64),
            }
        )),
        Err(DeploymentIdentityError::ZeroEntitlementId {
            form_descriptor: EntitlementIdFormDescriptor::ProtocolBytes64,
        })
    );
    assert_eq!(evm_product.decode_receipt(evm_receipt), Ok(evm_valid));
    assert_eq!(
        proto_product.decode_receipt(build_entitlement_id_receipt_params(
            EntitlementIdReceiptParamsOverrides {
                accepted_form: Some(EntitlementIdFormDescriptor::ProtocolBytes64),
            }
        )),
        Ok(proto_valid)
    );
} // entitlement_id_enforces_form_agreement_nonzero_tokens_codec_refusals_and_round_trip
