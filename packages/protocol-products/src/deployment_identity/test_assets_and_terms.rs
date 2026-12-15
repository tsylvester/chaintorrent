//! Unit tests for `PaymentAssetId` form encoder and receipt decoder.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};

use super::mock_malformed::{encode_versioned_raw_evm_frame, prepend_v1_tag};
use super::{
    BYTES64_IDENTIFIER_BYTES, Caip19PaymentAssetViewOverrides, DeploymentIdentityDomain,
    DeploymentIdentityError, DigestBytes64PaymentAssetViewOverrides, MAX_CAIP19_ASSET_TYPE_BYTES,
    MIN_CAIP19_ASSET_TYPE_BYTES, PaymentAssetId, PaymentAssetIdConstructorParamsOverrides,
    PaymentAssetIdFormDescriptor, PaymentAssetIdReceiptParamsOverrides, PaymentAssetIdView,
    PaymentAssetKindIdentifier, build_caip19_payment_asset_view,
    build_digest_bytes64_payment_asset_view, build_payment_asset_id_constructor_params,
    build_payment_asset_id_receipt_params,
};

/// Covers: LC-10@v2, XA-01@v2, BRANCH-PAYMENT-ASSET-ID-ENCODE-FORM-MISMATCH@v2, BRANCH-PAYMENT-ASSET-ID-ENCODE-KIND-MISMATCH@v2, BRANCH-PAYMENT-ASSET-ID-ENCODE-ZERO-REFUSAL@v2, BRANCH-PAYMENT-ASSET-ID-ENCODE-INVALID-CAIP19-REFUSAL@v2, BRANCH-PAYMENT-ASSET-ID-ENCODE-VALID@v2, BRANCH-PAYMENT-ASSET-ID-DECODE-FORM-MISMATCH@v2, BRANCH-PAYMENT-ASSET-ID-DECODE-EMPTY-ENCODING, BRANCH-PAYMENT-ASSET-ID-DECODE-UNSUPPORTED-VERSION, BRANCH-PAYMENT-ASSET-ID-DECODE-CODEC-REFUSAL@v2, BRANCH-PAYMENT-ASSET-ID-DECODE-UNKNOWN-KIND-WIRE-CODE@v2, BRANCH-PAYMENT-ASSET-ID-DECODE-KIND-MISMATCH@v2, BRANCH-PAYMENT-ASSET-ID-DECODE-ZERO-REFUSAL@v2, BRANCH-PAYMENT-ASSET-ID-DECODE-INVALID-CAIP19-REFUSAL@v2, BRANCH-PAYMENT-ASSET-ID-DECODE-VALID@v2, BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR@v2
/// Contract: PaymentAssetId enforces form/kind agreement, empty/unsupported-version refusals, non-zero asset_id, and exact CAIP-19 syntax on both encode and decode, propagates codec/wire-code refusals, and round-trips Digest, Caip19Native, and Caip19ContractAsset at min and max bounds.
/// Arrange: form-mismatched, kind-mismatched, zero-asset, and malformed CAIP-19 constructor params and raw V1 ABI wire frames, empty and bad-version wrappers, alongside valid Digest, 11-byte min CAIP-19 Native, and 179-byte max CAIP-19 ContractAsset views and receipt params.
/// Act: invoke PaymentAssetId::try_new, form_descriptor, and decode_receipt across every encode and decode branch.
/// Assert: min/max CAIP-19 fixtures match exact byte bounds, every refusal returns its exact typed DeploymentIdentityError variant, and all three valid payment-asset forms round-trip identically.
#[test]
fn payment_asset_id_enforces_caip19_syntax_kind_agreement_nonzero_digest_and_round_trip() {
    // Arrange
    let zero_asset = [0_u8; BYTES64_IDENTIFIER_BYTES];
    let min_caip19 = "abc:1/def:2".to_owned();
    let max_caip19 = format!(
        "{}:{}/{}:{}",
        "a".repeat(8),
        "1".repeat(32),
        "b".repeat(8),
        "c".repeat(128)
    );
    let min_caip19_len = min_caip19.len();
    let max_caip19_len = max_caip19.len();

    let digest_view = PaymentAssetIdView::Digest(build_digest_bytes64_payment_asset_view(
        DigestBytes64PaymentAssetViewOverrides::default(),
    ));
    let native_min_view = PaymentAssetIdView::Caip19Native(build_caip19_payment_asset_view(
        Caip19PaymentAssetViewOverrides {
            asset_kind: Some(PaymentAssetKindIdentifier::Native),
            asset_id: None,
            caip19_asset_type: Some(min_caip19),
        },
    ));
    let contract_max_view = PaymentAssetIdView::Caip19ContractAsset(
        build_caip19_payment_asset_view(Caip19PaymentAssetViewOverrides {
            asset_kind: Some(PaymentAssetKindIdentifier::ContractAsset),
            asset_id: None,
            caip19_asset_type: Some(max_caip19),
        }),
    );

    let over_max_caip19 = format!(
        "{}:{}/{}:{}",
        "a".repeat(8),
        "1".repeat(32),
        "b".repeat(8),
        "c".repeat(129)
    );
    let bad_caip_inputs = [
        "ab:1/def:2",
        "EIP155:1/slip44:60",
        "eip155-1/slip44:60",
        "eip155:1:slip44:60",
        "eip155:1/ERC20:0x123",
        "eip155:1/erc20:bad space",
        over_max_caip19.as_str(),
    ];

    let digest_receipt =
        build_payment_asset_id_receipt_params(PaymentAssetIdReceiptParamsOverrides::default());
    let native_receipt =
        build_payment_asset_id_receipt_params(PaymentAssetIdReceiptParamsOverrides {
            accepted_form: Some(PaymentAssetIdFormDescriptor::Caip19Native),
        });
    let contract_receipt =
        build_payment_asset_id_receipt_params(PaymentAssetIdReceiptParamsOverrides {
            accepted_form: Some(PaymentAssetIdFormDescriptor::Caip19ContractAsset),
        });

    let caip_schema = PaymentAssetIdFormDescriptor::Caip19Native
        .schema()
        .expect("caip19 schema");
    let raw_empty = PaymentAssetId {
        form_descriptor: PaymentAssetIdFormDescriptor::Digest,
        encoding: Vec::new(),
    };
    let raw_bad_ver = PaymentAssetId {
        form_descriptor: PaymentAssetIdFormDescriptor::Digest,
        encoding: vec![3_u8; 65],
    };
    let raw_truncated = PaymentAssetId {
        form_descriptor: PaymentAssetIdFormDescriptor::Digest,
        encoding: prepend_v1_tag(vec![0_u8; 32]),
    };
    let raw_unknown_kind = PaymentAssetId {
        form_descriptor: PaymentAssetIdFormDescriptor::Caip19Native,
        encoding: encode_versioned_raw_evm_frame(
            &caip_schema,
            vec![
                FieldValue::Uint8(9),
                FieldValue::Bytes64([0x88_u8; BYTES64_IDENTIFIER_BYTES]),
                FieldValue::Bytes(b"eip155:1/slip44:60".to_vec()),
            ],
        ),
    };
    let raw_mismatch_kind = PaymentAssetId {
        form_descriptor: PaymentAssetIdFormDescriptor::Caip19Native,
        encoding: encode_versioned_raw_evm_frame(
            &caip_schema,
            vec![
                FieldValue::Uint8(PaymentAssetKindIdentifier::ContractAsset.wire_code()),
                FieldValue::Bytes64([0x88_u8; BYTES64_IDENTIFIER_BYTES]),
                FieldValue::Bytes(b"eip155:1/slip44:60".to_vec()),
            ],
        ),
    };
    let raw_zero_asset = PaymentAssetId {
        form_descriptor: PaymentAssetIdFormDescriptor::Caip19Native,
        encoding: encode_versioned_raw_evm_frame(
            &caip_schema,
            vec![
                FieldValue::Uint8(PaymentAssetKindIdentifier::Native.wire_code()),
                FieldValue::Bytes64(zero_asset),
                FieldValue::Bytes(b"eip155:1/slip44:60".to_vec()),
            ],
        ),
    };
    let raw_invalid_utf8_caip = PaymentAssetId {
        form_descriptor: PaymentAssetIdFormDescriptor::Caip19Native,
        encoding: encode_versioned_raw_evm_frame(
            &caip_schema,
            vec![
                FieldValue::Uint8(PaymentAssetKindIdentifier::Native.wire_code()),
                FieldValue::Bytes64([0x88_u8; BYTES64_IDENTIFIER_BYTES]),
                FieldValue::Bytes(vec![0xFF_u8; 14]),
            ],
        ),
    };
    let raw_invalid_syntax_caip = PaymentAssetId {
        form_descriptor: PaymentAssetIdFormDescriptor::Caip19Native,
        encoding: encode_versioned_raw_evm_frame(
            &caip_schema,
            vec![
                FieldValue::Uint8(PaymentAssetKindIdentifier::Native.wire_code()),
                FieldValue::Bytes64([0x88_u8; BYTES64_IDENTIFIER_BYTES]),
                FieldValue::Bytes(b"EIP155:1/slip44:60".to_vec()),
            ],
        ),
    };

    // Act
    let encode_form_mismatch_err = PaymentAssetId::try_new(
        build_payment_asset_id_constructor_params(PaymentAssetIdConstructorParamsOverrides {
            form_descriptor: Some(PaymentAssetIdFormDescriptor::Caip19Native),
            view: Some(digest_view.clone()),
        }),
    );
    let encode_kind_mismatch_err = PaymentAssetId::try_new(
        build_payment_asset_id_constructor_params(PaymentAssetIdConstructorParamsOverrides {
            form_descriptor: Some(PaymentAssetIdFormDescriptor::Caip19Native),
            view: Some(PaymentAssetIdView::Caip19Native(
                build_caip19_payment_asset_view(Caip19PaymentAssetViewOverrides {
                    asset_kind: Some(PaymentAssetKindIdentifier::ContractAsset),
                    ..Caip19PaymentAssetViewOverrides::default()
                }),
            )),
        }),
    );
    let encode_zero_err = PaymentAssetId::try_new(build_payment_asset_id_constructor_params(
        PaymentAssetIdConstructorParamsOverrides {
            form_descriptor: Some(PaymentAssetIdFormDescriptor::Digest),
            view: Some(PaymentAssetIdView::Digest(
                build_digest_bytes64_payment_asset_view(DigestBytes64PaymentAssetViewOverrides {
                    asset_id: Some(zero_asset),
                }),
            )),
        },
    ));
    let encode_bad_caip_outcomes = bad_caip_inputs.map(|bad_caip| {
        (
            bad_caip.len(),
            PaymentAssetId::try_new(build_payment_asset_id_constructor_params(
                PaymentAssetIdConstructorParamsOverrides {
                    form_descriptor: Some(PaymentAssetIdFormDescriptor::Caip19Native),
                    view: Some(PaymentAssetIdView::Caip19Native(
                        build_caip19_payment_asset_view(Caip19PaymentAssetViewOverrides {
                            asset_kind: Some(PaymentAssetKindIdentifier::Native),
                            asset_id: None,
                            caip19_asset_type: Some(bad_caip.to_owned()),
                        }),
                    )),
                },
            )),
        )
    });

    let digest_product = PaymentAssetId::try_new(build_payment_asset_id_constructor_params(
        PaymentAssetIdConstructorParamsOverrides {
            form_descriptor: Some(PaymentAssetIdFormDescriptor::Digest),
            view: Some(digest_view.clone()),
        },
    ))
    .expect("valid digest asset");
    let native_product = PaymentAssetId::try_new(build_payment_asset_id_constructor_params(
        PaymentAssetIdConstructorParamsOverrides {
            form_descriptor: Some(PaymentAssetIdFormDescriptor::Caip19Native),
            view: Some(native_min_view.clone()),
        },
    ))
    .expect("valid native caip19 asset");
    let contract_product = PaymentAssetId::try_new(build_payment_asset_id_constructor_params(
        PaymentAssetIdConstructorParamsOverrides {
            form_descriptor: Some(PaymentAssetIdFormDescriptor::Caip19ContractAsset),
            view: Some(contract_max_view.clone()),
        },
    ))
    .expect("valid contract caip19 asset");

    let digest_form = digest_product.form_descriptor();
    let native_form = native_product.form_descriptor();
    let contract_form = contract_product.form_descriptor();

    let decode_form_mismatch_err = digest_product.decode_receipt(native_receipt);
    let decode_empty_err = raw_empty.decode_receipt(digest_receipt);
    let decode_bad_ver_err = raw_bad_ver.decode_receipt(digest_receipt);
    let decode_truncated_err = raw_truncated.decode_receipt(digest_receipt);
    let decode_unknown_kind_err = raw_unknown_kind.decode_receipt(native_receipt);
    let decode_mismatch_kind_err = raw_mismatch_kind.decode_receipt(native_receipt);
    let decode_zero_asset_err = raw_zero_asset.decode_receipt(native_receipt);
    let decode_invalid_utf8_err = raw_invalid_utf8_caip.decode_receipt(native_receipt);
    let decode_invalid_syntax_err = raw_invalid_syntax_caip.decode_receipt(native_receipt);
    let decoded_digest = digest_product.decode_receipt(digest_receipt);
    let decoded_native = native_product.decode_receipt(native_receipt);
    let decoded_contract = contract_product.decode_receipt(contract_receipt);

    // Assert
    assert_eq!(min_caip19_len, MIN_CAIP19_ASSET_TYPE_BYTES);
    assert_eq!(max_caip19_len, MAX_CAIP19_ASSET_TYPE_BYTES);
    assert_eq!(
        encode_form_mismatch_err,
        Err(DeploymentIdentityError::PaymentAssetIdFormMismatch {
            expected_form: PaymentAssetIdFormDescriptor::Caip19Native,
            actual_form: PaymentAssetIdFormDescriptor::Digest,
        })
    );
    assert_eq!(
        encode_kind_mismatch_err,
        Err(DeploymentIdentityError::PaymentAssetKindMismatch {
            expected_kind: PaymentAssetKindIdentifier::Native,
            actual_kind: PaymentAssetKindIdentifier::ContractAsset,
        })
    );
    assert_eq!(
        encode_zero_err,
        Err(DeploymentIdentityError::ZeroPaymentAssetId)
    );
    for (byte_length, outcome) in encode_bad_caip_outcomes {
        assert_eq!(
            outcome,
            Err(DeploymentIdentityError::InvalidCaip19AssetType { byte_length })
        );
    }
    assert_eq!(digest_form, PaymentAssetIdFormDescriptor::Digest);
    assert_eq!(native_form, PaymentAssetIdFormDescriptor::Caip19Native);
    assert_eq!(
        contract_form,
        PaymentAssetIdFormDescriptor::Caip19ContractAsset
    );
    assert_eq!(
        decode_form_mismatch_err,
        Err(DeploymentIdentityError::PaymentAssetIdFormMismatch {
            expected_form: PaymentAssetIdFormDescriptor::Caip19Native,
            actual_form: PaymentAssetIdFormDescriptor::Digest,
        })
    );
    assert_eq!(
        decode_empty_err,
        Err(DeploymentIdentityError::EmptyProductEncoding)
    );
    assert_eq!(
        decode_bad_ver_err,
        Err(DeploymentIdentityError::UnsupportedEncodingVersion { wire_code: 3 })
    );
    assert_eq!(
        decode_truncated_err,
        Err(DeploymentIdentityError::CanonicalCodec(
            CanonicalCodecError::TruncatedField {
                index: 0,
                needed_bytes: 64,
                remaining_bytes: 32,
            }
        ))
    );
    assert_eq!(
        decode_unknown_kind_err,
        Err(DeploymentIdentityError::UnknownWireCode {
            domain: DeploymentIdentityDomain::PaymentAssetKind,
            wire_code: 9,
        })
    );
    assert_eq!(
        decode_mismatch_kind_err,
        Err(DeploymentIdentityError::PaymentAssetKindMismatch {
            expected_kind: PaymentAssetKindIdentifier::Native,
            actual_kind: PaymentAssetKindIdentifier::ContractAsset,
        })
    );
    assert_eq!(
        decode_zero_asset_err,
        Err(DeploymentIdentityError::ZeroPaymentAssetId)
    );
    assert_eq!(
        decode_invalid_utf8_err,
        Err(DeploymentIdentityError::InvalidCaip19AssetType { byte_length: 14 })
    );
    assert_eq!(
        decode_invalid_syntax_err,
        Err(DeploymentIdentityError::InvalidCaip19AssetType { byte_length: 18 })
    );
    assert_eq!(decoded_digest, Ok(digest_view));
    assert_eq!(decoded_native, Ok(native_min_view));
    assert_eq!(decoded_contract, Ok(contract_max_view));
} // payment_asset_id_enforces_caip19_syntax_kind_agreement_nonzero_digest_and_round_trip
