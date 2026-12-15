//! Shrinking malformed-encoding `proptest` generators (`arb_malformed_*`) for [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use canonical_codec::evm_abi::{
    EvmAbiCodecConstructorParamsOverrides, MalformedEvmAbiStrategyParamsOverrides,
    arb_malformed_evm_abi_bytes, build_evm_abi_codec, build_malformed_evm_abi_strategy_params,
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
    DeploymentId, DeploymentIdFormDescriptor, DeploymentIdentityEncodingVersion,
    ENCODING_VERSION_TAG_BYTES, EVM_PRINCIPAL_ID_BYTES, EVM_UINT256_ENTITLEMENT_ID_BYTES,
    EntitlementId, EntitlementIdFormDescriptor, IntervalIndex, IntervalIndexFormDescriptor,
    ParameterSetDigest, ParameterSetDigestFormDescriptor, PrincipalId, PrincipalIdFormDescriptor,
    SingleUseDeploymentId, VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
    VERSIONED_SINGLE_WORD_PRODUCT_ENCODED_BYTES,
};
use super::mock::{
    CompatibilitySuiteIdConstructorParamsOverrides, DeploymentIdConstructorParamsOverrides,
    EntitlementIdConstructorParamsOverrides, IntervalIndexConstructorParamsOverrides,
    ParameterSetDigestConstructorParamsOverrides, PrincipalIdConstructorParamsOverrides,
    build_compatibility_suite_id, build_deployment_id, build_entitlement_id, build_interval_index,
    build_parameter_set_digest, build_principal_id,
};

pub(super) fn prepend_v1_tag(abi_bytes: Vec<u8>) -> Vec<u8> {
    let mut versioned = Vec::with_capacity(ENCODING_VERSION_TAG_BYTES + abi_bytes.len());
    versioned.push(DeploymentIdentityEncodingVersion::V1.wire_code());
    versioned.extend_from_slice(&abi_bytes);
    versioned
}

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

pub(super) fn encode_versioned_raw_evm_frame(
    schema: &FieldFrameSchema,
    fields: Vec<FieldValue>,
) -> Vec<u8> {
    prepend_v1_tag(encode_raw_evm_frame(schema, fields))
}

pub(super) fn evm_wire_corruption_strategy(
    schema: FieldFrameSchema,
    seed_versioned_bytes: Vec<u8>,
) -> BoxedStrategy<Vec<u8>> {
    let canonical_bytes = seed_versioned_bytes
        .get(ENCODING_VERSION_TAG_BYTES..)
        .unwrap_or_default()
        .to_vec();
    let canonical_for_bad_ver = canonical_bytes.clone();
    let bad_version_arm = prop_oneof![Just(0_u8), 2_u8..=u8::MAX].prop_map(move |bad_ver| {
        let mut out = Vec::with_capacity(ENCODING_VERSION_TAG_BYTES + canonical_for_bad_ver.len());
        out.push(bad_ver);
        out.extend_from_slice(&canonical_for_bad_ver);
        out
    });
    let abi_corrupt_arm = arb_malformed_evm_abi_bytes(build_malformed_evm_abi_strategy_params(
        MalformedEvmAbiStrategyParamsOverrides {
            schema: Some(schema),
            canonical_bytes: Some(canonical_bytes),
        },
    ))
    .prop_map(prepend_v1_tag);
    prop_oneof![Just(Vec::new()), bad_version_arm, abi_corrupt_arm].boxed()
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
    let zero_bytes = encode_versioned_raw_evm_frame(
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

/// Shrinking malformed-encoding `proptest` generator for move-only [`SingleUseDeploymentId`] under `form_descriptor`.
pub fn arb_malformed_single_use_deployment_id(
    form_descriptor: DeploymentIdFormDescriptor,
) -> BoxedStrategy<SingleUseDeploymentId> {
    let schema = form_descriptor
        .schema()
        .expect("DeploymentIdFormDescriptor::schema succeeds");
    let seed_product = build_deployment_id(DeploymentIdConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: None,
    });
    let valid_bytes = seed_product.encoding;
    let zero_bytes = encode_versioned_raw_evm_frame(
        &schema,
        vec![FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES])],
    );
    let expected_su_form = form_descriptor.single_use_form_descriptor();
    let wrong_kind_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
    };
    let wrong_len_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::DeploymentId,
        declared_byte_length: VERSIONED_SINGLE_WORD_PRODUCT_ENCODED_BYTES,
    };
    let secret_form = SecretFormDescriptor::ProtocolWitness {
        declared_byte_length: VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
    };
    let wrong_payload_form = SingleUseFormDescriptor::Unscoped { secret_form };

    let valid_for_ver = valid_bytes.clone();
    let bad_version_arm = prop_oneof![Just(0_u8), 2_u8..=u8::MAX].prop_map(move |bad_ver| {
        let mut bytes = valid_for_ver.clone();
        bytes[0] = bad_ver;
        (expected_su_form, bytes)
    });

    prop_oneof![
        Just((wrong_kind_form, valid_bytes.clone())),
        Just((
            wrong_len_form,
            vec![0x11_u8; VERSIONED_SINGLE_WORD_PRODUCT_ENCODED_BYTES]
        )),
        Just((wrong_payload_form, valid_bytes)),
        bad_version_arm,
        Just((expected_su_form, zero_bytes)),
    ]
    .prop_map(move |(su_form, raw_bytes)| {
        let material = match su_form {
            SingleUseFormDescriptor::PublicUnscoped { .. } => SingleUseMaterial::Public(raw_bytes),
            SingleUseFormDescriptor::Unscoped { secret_form }
            | SingleUseFormDescriptor::AssetScoped { secret_form }
            | SingleUseFormDescriptor::EntitlementScoped { secret_form } => {
                SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(raw_bytes),
                    },
                ))
            }
        };
        let wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(su_form),
            material: Some(material),
        });
        SingleUseDeploymentId {
            form_descriptor,
            wrapper,
        }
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
    let zero_bytes = encode_versioned_raw_evm_frame(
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
    let zero_bytes = encode_versioned_raw_evm_frame(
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
    let zero_bytes = encode_versioned_raw_evm_frame(&schema, vec![zero_field]);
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
    let zero_bytes = encode_versioned_raw_evm_frame(&schema, vec![zero_field]);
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
                        encode_versioned_raw_evm_frame(
                            &domain_schema,
                            vec![FieldValue::Uint64(non_zero)],
                        )
                    })
                    .boxed(),
            );
        }
        IntervalIndexFormDescriptor::PostGenesisPositive => {
            let zero_bytes = encode_versioned_raw_evm_frame(&schema, vec![FieldValue::Uint64(0)]);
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
