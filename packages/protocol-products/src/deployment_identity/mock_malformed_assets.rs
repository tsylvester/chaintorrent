//! Shrinking malformed-encoding `proptest` generators for [`PaymentAssetId`] and [`ContentTermsProduct`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use canonical_codec::field_frame::{FieldFrameSchema, FieldValue};
use proptest::prelude::{BoxedStrategy, Just, Strategy};
use proptest::prop_oneof;
use proptest::strategy::Union;

use super::interface::{
    BYTES64_IDENTIFIER_BYTES, ContentTermsFormDescriptor, ContentTermsPolicyIdentifier,
    ContentTermsProduct, PaymentAssetId, PaymentAssetIdFormDescriptor, PaymentAssetKindIdentifier,
};
use super::mock_assets_and_terms::{
    ContentTermsProductConstructorParamsOverrides, PaymentAssetIdConstructorParamsOverrides,
    build_content_terms_product, build_payment_asset_id,
};
use super::mock_malformed::{encode_versioned_raw_evm_frame, evm_wire_corruption_strategy};

/// Shrinking malformed-encoding `proptest` generator for [`PaymentAssetId`] under `form_descriptor`.
pub fn arb_malformed_payment_asset_id(
    form_descriptor: PaymentAssetIdFormDescriptor,
) -> BoxedStrategy<PaymentAssetId> {
    let schema = form_descriptor
        .schema()
        .expect("PaymentAssetIdFormDescriptor::schema succeeds");
    let seed_product = build_payment_asset_id(PaymentAssetIdConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: None,
    });
    let mut arms: Vec<BoxedStrategy<Vec<u8>>> = vec![evm_wire_corruption_strategy(
        schema.clone(),
        seed_product.encoding,
    )];
    match form_descriptor {
        PaymentAssetIdFormDescriptor::Digest => {
            arms.push(
                Just(encode_versioned_raw_evm_frame(
                    &schema,
                    vec![FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES])],
                ))
                .boxed(),
            );
        }
        PaymentAssetIdFormDescriptor::Caip19Native
        | PaymentAssetIdFormDescriptor::Caip19ContractAsset => {
            let (valid_kind_code, mismatched_kind_code) = match form_descriptor {
                PaymentAssetIdFormDescriptor::Caip19Native => (
                    PaymentAssetKindIdentifier::Native.wire_code(),
                    PaymentAssetKindIdentifier::ContractAsset.wire_code(),
                ),
                PaymentAssetIdFormDescriptor::Caip19ContractAsset
                | PaymentAssetIdFormDescriptor::Digest => (
                    PaymentAssetKindIdentifier::ContractAsset.wire_code(),
                    PaymentAssetKindIdentifier::Native.wire_code(),
                ),
            };
            let non_zero_asset = [0x88_u8; BYTES64_IDENTIFIER_BYTES];
            let valid_caip = b"eip155:1/slip44:60".to_vec();
            let make_caip_frame = |s: &FieldFrameSchema, k: u8, id: [u8; 64], caip: Vec<u8>| {
                encode_versioned_raw_evm_frame(
                    s,
                    vec![
                        FieldValue::Uint8(k),
                        FieldValue::Bytes64(id),
                        FieldValue::Bytes(caip),
                    ],
                )
            };
            let unknown_code_schema = schema.clone();
            let valid_caip_for_unknown = valid_caip.clone();
            arms.push(
                prop_oneof![Just(0_u8), 3_u8..=u8::MAX]
                    .prop_map(move |bad_code| {
                        make_caip_frame(
                            &unknown_code_schema,
                            bad_code,
                            non_zero_asset,
                            valid_caip_for_unknown.clone(),
                        )
                    })
                    .boxed(),
            );
            arms.push(
                Just(make_caip_frame(
                    &schema,
                    mismatched_kind_code,
                    non_zero_asset,
                    valid_caip.clone(),
                ))
                .boxed(),
            );
            arms.push(
                Just(make_caip_frame(
                    &schema,
                    valid_kind_code,
                    [0_u8; BYTES64_IDENTIFIER_BYTES],
                    valid_caip,
                ))
                .boxed(),
            );
            let bad_caip_schema = schema;
            arms.push(
                prop_oneof![
                    Just(vec![0xFF_u8; 16]),
                    Just(b"EIP155:1/slip44:60".to_vec()),
                    Just(b"eip155-1/slip44:60".to_vec()),
                    Just(b"eip155:1:slip44:60".to_vec()),
                    Just(b"ab:123/erc20:0x1".to_vec()),
                    Just(b"eip155:1/erc20:bad space".to_vec()),
                ]
                .prop_map(move |bad_caip_bytes| {
                    make_caip_frame(
                        &bad_caip_schema,
                        valid_kind_code,
                        non_zero_asset,
                        bad_caip_bytes,
                    )
                })
                .boxed(),
            );
        }
    }
    Union::new(arms)
        .prop_map(move |encoding| PaymentAssetId {
            form_descriptor,
            encoding,
        })
        .boxed()
}

/// Shrinking malformed-encoding `proptest` generator for [`ContentTermsProduct`] under `form_descriptor`.
pub fn arb_malformed_content_terms_product(
    form_descriptor: ContentTermsFormDescriptor,
) -> BoxedStrategy<ContentTermsProduct> {
    let schema = form_descriptor
        .schema()
        .expect("ContentTermsFormDescriptor::schema succeeds");
    let seed_product = build_content_terms_product(ContentTermsProductConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: None,
    });
    let valid_policy_code = form_descriptor.policy().wire_code();
    let mismatched_policy_code = match form_descriptor {
        ContentTermsFormDescriptor::RightsHolder => {
            ContentTermsPolicyIdentifier::ProjectPackage.wire_code()
        }
        ContentTermsFormDescriptor::ProjectPackage => {
            ContentTermsPolicyIdentifier::RightsHolder.wire_code()
        }
    };
    let valid_license = b"Apache-2.0".to_vec();
    let valid_digest = [0x99_u8; BYTES64_IDENTIFIER_BYTES];
    let valid_terms = b"Valid rights-holder commercial terms.".to_vec();
    let make_terms_frame = |s: &FieldFrameSchema,
                            p: u8,
                            lic: Vec<u8>,
                            dig: [u8; 64],
                            txt: Vec<u8>,
                            e: bool,
                            c: bool| {
        encode_versioned_raw_evm_frame(
            s,
            vec![
                FieldValue::Uint8(p),
                FieldValue::Bytes(lic),
                FieldValue::Bytes64(dig),
                FieldValue::Bytes(txt),
                FieldValue::Bool(e),
                FieldValue::Bool(c),
            ],
        )
    };

    let mut arms: Vec<BoxedStrategy<Vec<u8>>> = vec![evm_wire_corruption_strategy(
        schema.clone(),
        seed_product.encoding,
    )];

    let unknown_policy_schema = schema.clone();
    let lic_a = valid_license.clone();
    let terms_a = valid_terms.clone();
    arms.push(
        prop_oneof![Just(0_u8), 3_u8..=u8::MAX]
            .prop_map(move |bad_code| {
                make_terms_frame(
                    &unknown_policy_schema,
                    bad_code,
                    lic_a.clone(),
                    valid_digest,
                    terms_a.clone(),
                    true,
                    true,
                )
            })
            .boxed(),
    );
    arms.push(
        Just(make_terms_frame(
            &schema,
            mismatched_policy_code,
            valid_license.clone(),
            valid_digest,
            valid_terms.clone(),
            true,
            true,
        ))
        .boxed(),
    );

    let bad_lic_schema = schema.clone();
    let terms_b = valid_terms.clone();
    arms.push(
        prop_oneof![
            Just(vec![0xFF_u8; 4]),
            Just(b"   ".to_vec()),
            Just(b" MIT".to_vec()),
            Just(b"MIT ".to_vec()),
            Just(b"MIT\n1.0".to_vec()),
        ]
        .prop_map(move |bad_lic| {
            make_terms_frame(
                &bad_lic_schema,
                valid_policy_code,
                bad_lic,
                valid_digest,
                terms_b.clone(),
                true,
                true,
            )
        })
        .boxed(),
    );
    arms.push(
        Just(make_terms_frame(
            &schema,
            valid_policy_code,
            valid_license.clone(),
            [0_u8; BYTES64_IDENTIFIER_BYTES],
            valid_terms,
            true,
            true,
        ))
        .boxed(),
    );

    let bad_terms_schema = schema.clone();
    let lic_c = valid_license.clone();
    arms.push(
        prop_oneof![Just(vec![0xFF_u8; 8]), Just(b"   \t\n  ".to_vec())]
            .prop_map(move |bad_terms| {
                make_terms_frame(
                    &bad_terms_schema,
                    valid_policy_code,
                    lic_c.clone(),
                    valid_digest,
                    bad_terms,
                    true,
                    true,
                )
            })
            .boxed(),
    );

    if form_descriptor == ContentTermsFormDescriptor::ProjectPackage {
        let missing_obligations_schema = schema;
        let lic_d = valid_license;
        arms.push(
            prop_oneof![
                Just([false, false]),
                Just([true, false]),
                Just([false, true]),
            ]
            .prop_map(move |[entitlement_flag, copy_flag]| {
                make_terms_frame(
                    &missing_obligations_schema,
                    valid_policy_code,
                    lic_d.clone(),
                    valid_digest,
                    b"Project package terms.".to_vec(),
                    entitlement_flag,
                    copy_flag,
                )
            })
            .boxed(),
        );
    }

    Union::new(arms)
        .prop_map(move |encoding| ContentTermsProduct {
            form_descriptor,
            encoding,
        })
        .boxed()
}
