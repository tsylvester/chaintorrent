//! Shrinking malformed-encoding `proptest` generators (`arb_malformed_*`) for [`super`].

#![allow(clippy::expect_used)]

use canonical_codec::evm_abi::{
    EvmAbiCodecConstructorParamsOverrides, MalformedEvmAbiStrategyParams,
    arb_malformed_evm_abi_bytes, build_evm_abi_codec,
};
use canonical_codec::field_frame::{
    EncodeFrameParams, EncodeFramePayload, FieldFrameConstructorParamsOverrides, FieldFrameSchema,
    FieldValue, ICanonicalWordCodec, build_field_frame,
};
use proptest::prelude::{BoxedStrategy, Just, Strategy};
use proptest::prop_oneof;
use proptest::strategy::Union;

use super::interface::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdFormDescriptor,
    ContentTermsFormDescriptor, ContentTermsPolicyIdentifier, ContentTermsProduct, DeploymentId,
    DeploymentIdFormDescriptor, EVM_PRINCIPAL_ID_BYTES, EVM_UINT256_ENTITLEMENT_ID_BYTES,
    EntitlementId, EntitlementIdFormDescriptor, IntervalIndex, IntervalIndexFormDescriptor,
    ParameterSetDigest, ParameterSetDigestFormDescriptor, PaymentAssetId,
    PaymentAssetIdFormDescriptor, PaymentAssetKindIdentifier, PrincipalId,
    PrincipalIdFormDescriptor,
};
use super::mock::{
    CompatibilitySuiteIdConstructorParamsOverrides, DeploymentIdConstructorParamsOverrides,
    EntitlementIdConstructorParamsOverrides, IntervalIndexConstructorParamsOverrides,
    ParameterSetDigestConstructorParamsOverrides, PrincipalIdConstructorParamsOverrides,
    build_compatibility_suite_id, build_deployment_id, build_entitlement_id, build_interval_index,
    build_parameter_set_digest, build_principal_id,
};
use super::mock_assets_and_terms::{
    ContentTermsProductConstructorParamsOverrides, PaymentAssetIdConstructorParamsOverrides,
    build_content_terms_product, build_payment_asset_id,
};

pub(super) fn encode_raw_evm_frame(schema: &FieldFrameSchema, fields: Vec<FieldValue>) -> Vec<u8> {
    let codec = build_evm_abi_codec(EvmAbiCodecConstructorParamsOverrides);
    let frame = build_field_frame(FieldFrameConstructorParamsOverrides {
        fields: Some(fields),
    });
    codec
        .encode_frame(
            EncodeFrameParams {
                schema: schema.clone(),
            },
            EncodeFramePayload { frame: &frame },
        )
        .expect("domain-corruption FieldFrame encodes canonically within schema bounds")
        .bytes
}

fn evm_wire_corruption_strategy(
    schema: FieldFrameSchema,
    canonical_bytes: Vec<u8>,
) -> BoxedStrategy<Vec<u8>> {
    arb_malformed_evm_abi_bytes(MalformedEvmAbiStrategyParams {
        schema,
        canonical_bytes,
    })
}

/// Shrinking malformed-encoding `proptest` generator for [`DeploymentId`] under `form_descriptor`.
pub fn arb_malformed_deployment_id(
    form_descriptor: DeploymentIdFormDescriptor,
) -> BoxedStrategy<DeploymentId> {
    let schema = form_descriptor
        .schema()
        .expect("DeploymentIdFormDescriptor::schema succeeds");
    let seed_product = build_deployment_id(DeploymentIdConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: None,
    });
    let zero_bytes = encode_raw_evm_frame(
        &schema,
        vec![FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES])],
    );
    prop_oneof![
        evm_wire_corruption_strategy(schema, seed_product.encoding),
        Just(zero_bytes),
    ]
    .prop_map(move |encoding| DeploymentId {
        form_descriptor,
        encoding,
    })
    .boxed()
}

/// Shrinking malformed-encoding `proptest` generator for [`CompatibilitySuiteId`] under `form_descriptor`.
pub fn arb_malformed_compatibility_suite_id(
    form_descriptor: CompatibilitySuiteIdFormDescriptor,
) -> BoxedStrategy<CompatibilitySuiteId> {
    let schema = form_descriptor
        .schema()
        .expect("CompatibilitySuiteIdFormDescriptor::schema succeeds");
    let seed_product =
        build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides {
            form_descriptor: Some(form_descriptor),
            view: None,
        });
    let zero_bytes = encode_raw_evm_frame(
        &schema,
        vec![FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES])],
    );
    prop_oneof![
        evm_wire_corruption_strategy(schema, seed_product.encoding),
        Just(zero_bytes),
    ]
    .prop_map(move |encoding| CompatibilitySuiteId {
        form_descriptor,
        encoding,
    })
    .boxed()
}

/// Shrinking malformed-encoding `proptest` generator for [`ParameterSetDigest`] under `form_descriptor`.
pub fn arb_malformed_parameter_set_digest(
    form_descriptor: ParameterSetDigestFormDescriptor,
) -> BoxedStrategy<ParameterSetDigest> {
    let schema = form_descriptor
        .schema()
        .expect("ParameterSetDigestFormDescriptor::schema succeeds");
    let seed_product = build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: None,
    });
    let zero_bytes = encode_raw_evm_frame(
        &schema,
        vec![FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES])],
    );
    prop_oneof![
        evm_wire_corruption_strategy(schema, seed_product.encoding),
        Just(zero_bytes),
    ]
    .prop_map(move |encoding| ParameterSetDigest {
        form_descriptor,
        encoding,
    })
    .boxed()
}

/// Shrinking malformed-encoding `proptest` generator for [`PrincipalId`] under `form_descriptor`.
pub fn arb_malformed_principal_id(
    form_descriptor: PrincipalIdFormDescriptor,
) -> BoxedStrategy<PrincipalId> {
    let schema = form_descriptor
        .schema()
        .expect("PrincipalIdFormDescriptor::schema succeeds");
    let seed_product = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: None,
    });
    let zero_field = match form_descriptor {
        PrincipalIdFormDescriptor::EvmBytes20 => {
            FieldValue::Bytes20([0_u8; EVM_PRINCIPAL_ID_BYTES])
        }
        PrincipalIdFormDescriptor::ProtocolBytes64 => {
            FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES])
        }
    };
    let zero_bytes = encode_raw_evm_frame(&schema, vec![zero_field]);
    prop_oneof![
        evm_wire_corruption_strategy(schema, seed_product.encoding),
        Just(zero_bytes),
    ]
    .prop_map(move |encoding| PrincipalId {
        form_descriptor,
        encoding,
    })
    .boxed()
}

/// Shrinking malformed-encoding `proptest` generator for [`EntitlementId`] under `form_descriptor`.
pub fn arb_malformed_entitlement_id(
    form_descriptor: EntitlementIdFormDescriptor,
) -> BoxedStrategy<EntitlementId> {
    let schema = form_descriptor
        .schema()
        .expect("EntitlementIdFormDescriptor::schema succeeds");
    let seed_product = build_entitlement_id(EntitlementIdConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: None,
    });
    let zero_field = match form_descriptor {
        EntitlementIdFormDescriptor::EvmUint256 => {
            FieldValue::Uint256([0_u8; EVM_UINT256_ENTITLEMENT_ID_BYTES])
        }
        EntitlementIdFormDescriptor::ProtocolBytes64 => {
            FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES])
        }
    };
    let zero_bytes = encode_raw_evm_frame(&schema, vec![zero_field]);
    prop_oneof![
        evm_wire_corruption_strategy(schema, seed_product.encoding),
        Just(zero_bytes),
    ]
    .prop_map(move |encoding| EntitlementId {
        form_descriptor,
        encoding,
    })
    .boxed()
}

/// Shrinking malformed-encoding `proptest` generator for [`IntervalIndex`] under `form_descriptor`.
pub fn arb_malformed_interval_index(
    form_descriptor: IntervalIndexFormDescriptor,
) -> BoxedStrategy<IntervalIndex> {
    let schema = form_descriptor
        .schema()
        .expect("IntervalIndexFormDescriptor::schema succeeds");
    let seed_product = build_interval_index(IntervalIndexConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: None,
    });
    let mut arms: Vec<BoxedStrategy<Vec<u8>>> = vec![evm_wire_corruption_strategy(
        schema.clone(),
        seed_product.encoding,
    )];
    match form_descriptor {
        IntervalIndexFormDescriptor::GenesisZero => {
            let domain_schema = schema;
            arms.push(
                (1_u64..=u64::MAX)
                    .prop_map(move |non_zero| {
                        encode_raw_evm_frame(&domain_schema, vec![FieldValue::Uint64(non_zero)])
                    })
                    .boxed(),
            );
        }
        IntervalIndexFormDescriptor::PostGenesisPositive => {
            let zero_bytes = encode_raw_evm_frame(&schema, vec![FieldValue::Uint64(0)]);
            arms.push(Just(zero_bytes).boxed());
        }
        IntervalIndexFormDescriptor::UnconstrainedU64 => {}
    }
    Union::new(arms)
        .prop_map(move |encoding| IntervalIndex {
            form_descriptor,
            encoding,
        })
        .boxed()
}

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
        PaymentAssetIdFormDescriptor::DigestBytes64 => {
            arms.push(
                Just(encode_raw_evm_frame(
                    &schema,
                    vec![FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES])],
                ))
                .boxed(),
            );
        }
        PaymentAssetIdFormDescriptor::Caip19NativeBytes64
        | PaymentAssetIdFormDescriptor::Caip19ContractAssetBytes64 => {
            let valid_kind_code = match form_descriptor {
                PaymentAssetIdFormDescriptor::Caip19NativeBytes64 => {
                    PaymentAssetKindIdentifier::Native.wire_code()
                }
                _ => PaymentAssetKindIdentifier::ContractAsset.wire_code(),
            };
            let mismatched_kind_code = match form_descriptor {
                PaymentAssetIdFormDescriptor::Caip19NativeBytes64 => {
                    PaymentAssetKindIdentifier::ContractAsset.wire_code()
                }
                _ => PaymentAssetKindIdentifier::Native.wire_code(),
            };
            let non_zero_asset = [0x88_u8; BYTES64_IDENTIFIER_BYTES];
            let valid_caip = b"eip155:1/slip44:60".to_vec();

            let unknown_code_schema = schema.clone();
            let valid_caip_for_unknown = valid_caip.clone();
            arms.push(
                prop_oneof![Just(0_u8), 3_u8..=u8::MAX]
                    .prop_map(move |bad_code| {
                        encode_raw_evm_frame(
                            &unknown_code_schema,
                            vec![
                                FieldValue::Uint8(bad_code),
                                FieldValue::Bytes64(non_zero_asset),
                                FieldValue::Bytes(valid_caip_for_unknown.clone()),
                            ],
                        )
                    })
                    .boxed(),
            );
            arms.push(
                Just(encode_raw_evm_frame(
                    &schema,
                    vec![
                        FieldValue::Uint8(mismatched_kind_code),
                        FieldValue::Bytes64(non_zero_asset),
                        FieldValue::Bytes(valid_caip.clone()),
                    ],
                ))
                .boxed(),
            );
            arms.push(
                Just(encode_raw_evm_frame(
                    &schema,
                    vec![
                        FieldValue::Uint8(valid_kind_code),
                        FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]),
                        FieldValue::Bytes(valid_caip),
                    ],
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
                    encode_raw_evm_frame(
                        &bad_caip_schema,
                        vec![
                            FieldValue::Uint8(valid_kind_code),
                            FieldValue::Bytes64(non_zero_asset),
                            FieldValue::Bytes(bad_caip_bytes),
                        ],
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
        ContentTermsFormDescriptor::RightsHolderTerms => {
            ContentTermsPolicyIdentifier::ProjectPackageTerms.wire_code()
        }
        ContentTermsFormDescriptor::ProjectPackageTerms => {
            ContentTermsPolicyIdentifier::RightsHolderTerms.wire_code()
        }
    };
    let valid_license = b"Apache-2.0".to_vec();
    let valid_digest = [0x99_u8; BYTES64_IDENTIFIER_BYTES];
    let valid_terms = b"Valid rights-holder commercial terms.".to_vec();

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
                encode_raw_evm_frame(
                    &unknown_policy_schema,
                    vec![
                        FieldValue::Uint8(bad_code),
                        FieldValue::Bytes(lic_a.clone()),
                        FieldValue::Bytes64(valid_digest),
                        FieldValue::Bytes(terms_a.clone()),
                        FieldValue::Bool(true),
                        FieldValue::Bool(true),
                    ],
                )
            })
            .boxed(),
    );
    arms.push(
        Just(encode_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint8(mismatched_policy_code),
                FieldValue::Bytes(valid_license.clone()),
                FieldValue::Bytes64(valid_digest),
                FieldValue::Bytes(valid_terms.clone()),
                FieldValue::Bool(true),
                FieldValue::Bool(true),
            ],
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
            encode_raw_evm_frame(
                &bad_lic_schema,
                vec![
                    FieldValue::Uint8(valid_policy_code),
                    FieldValue::Bytes(bad_lic),
                    FieldValue::Bytes64(valid_digest),
                    FieldValue::Bytes(terms_b.clone()),
                    FieldValue::Bool(true),
                    FieldValue::Bool(true),
                ],
            )
        })
        .boxed(),
    );
    arms.push(
        Just(encode_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint8(valid_policy_code),
                FieldValue::Bytes(valid_license.clone()),
                FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]),
                FieldValue::Bytes(valid_terms),
                FieldValue::Bool(true),
                FieldValue::Bool(true),
            ],
        ))
        .boxed(),
    );

    let bad_terms_schema = schema.clone();
    let lic_c = valid_license.clone();
    arms.push(
        prop_oneof![Just(vec![0xFF_u8; 8]), Just(b"   \t\n  ".to_vec())]
            .prop_map(move |bad_terms| {
                encode_raw_evm_frame(
                    &bad_terms_schema,
                    vec![
                        FieldValue::Uint8(valid_policy_code),
                        FieldValue::Bytes(lic_c.clone()),
                        FieldValue::Bytes64(valid_digest),
                        FieldValue::Bytes(bad_terms),
                        FieldValue::Bool(true),
                        FieldValue::Bool(true),
                    ],
                )
            })
            .boxed(),
    );

    if form_descriptor == ContentTermsFormDescriptor::ProjectPackageTerms {
        let missing_obligations_schema = schema;
        let lic_d = valid_license;
        arms.push(
            prop_oneof![
                Just([false, false]),
                Just([true, false]),
                Just([false, true]),
            ]
            .prop_map(move |[entitlement_flag, copy_flag]| {
                encode_raw_evm_frame(
                    &missing_obligations_schema,
                    vec![
                        FieldValue::Uint8(valid_policy_code),
                        FieldValue::Bytes(lic_d.clone()),
                        FieldValue::Bytes64(valid_digest),
                        FieldValue::Bytes(b"Project package terms.".to_vec()),
                        FieldValue::Bool(entitlement_flag),
                        FieldValue::Bool(copy_flag),
                    ],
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
