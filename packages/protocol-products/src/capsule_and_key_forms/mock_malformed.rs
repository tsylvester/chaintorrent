//! Shrinking malformed-encoding `proptest` generators (`arb_malformed_capsule_product`, `arb_malformed_encapsulated_key_product`, and `arb_malformed_single_use_encapsulated_key_product`) composing `arb_malformed_evm_abi_bytes` with wrapper and domain-invariant corruptions.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    MIN_SECRET_BYTE_LENGTH, SecretFormDescriptor, SecretMaterialKind, SecretWrapper,
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseScope, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use canonical_codec::evm_abi::{
    EvmAbiCodecConstructorParamsOverrides, MalformedEvmAbiStrategyParams,
    arb_malformed_evm_abi_bytes, build_evm_abi_codec,
};
use canonical_codec::field_frame::{
    EncodeFrameParams, EncodeFramePayload, FieldFrameConstructorParamsOverrides, FieldFrameSchema,
    FieldValue, ICanonicalWordCodec, build_field_frame,
};
use proptest::prelude::{BoxedStrategy, Just, Strategy};
use proptest::strategy::Union;

use crate::credential_forms::{
    BN254_EIP196_G1_BYTES, BN254_EIP197_G2_BYTES, CredentialForm, EIP2537_FP_WORD_BYTES,
    EIP2537_FP_ZERO_PAD_BYTES, IdentityScope,
};
use crate::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use crate::piece_geometry::CounterLayout;

use super::interface::{
    CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor, MIN_C12_MP_CAPSULE_C_A_BYTES,
    MIN_C12_MP_CAPSULE_C_U_BYTES, SidecarWrapSuiteIdentifier,
};
use super::interface_products::{
    CapsuleProduct, EncapsulatedKeyProduct, SingleUseEncapsulatedKeyProduct,
};
use super::mock::{
    CapsuleProductConstructorParamsOverrides, DEFAULT_BLS_G1_V_BYTE, DEFAULT_BLS_G1_W_BYTE,
    DEFAULT_BLS_G2_U_BYTE, DEFAULT_BN_G1_V_BYTE, DEFAULT_BN_G1_W_BYTE, DEFAULT_BN_G2_U_BYTE,
    DEFAULT_C12_C_A_BYTE, DEFAULT_C12_C_U_BYTE, DEFAULT_ENCAPSULATED_KEY_BYTE,
    EncapsulatedKeyProductConstructorParamsOverrides, build_capsule_product,
    build_encapsulated_key_product, canonical_eip2537_g1_bytes, canonical_eip2537_g2_bytes,
};

pub(super) const NON_ZERO_DEPLOYMENT_BYTES: [u8; BYTES64_IDENTIFIER_BYTES] =
    [0x11_u8; BYTES64_IDENTIFIER_BYTES];
pub(super) const NON_ZERO_DIGEST_BYTES: [u8; BYTES64_IDENTIFIER_BYTES] =
    [0x33_u8; BYTES64_IDENTIFIER_BYTES];
pub(super) const ZERO_BYTES64: [u8; BYTES64_IDENTIFIER_BYTES] = [0_u8; BYTES64_IDENTIFIER_BYTES];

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

pub(super) fn secret_form_for_kind(
    material_kind: SecretMaterialKind,
    declared_byte_length: usize,
) -> SecretFormDescriptor {
    match material_kind {
        SecretMaterialKind::DerivedKeyMaterial => SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length,
        },
        SecretMaterialKind::PieceGroupKey => SecretFormDescriptor::PieceGroupKey {
            declared_byte_length,
        },
        SecretMaterialKind::WrappingKey => SecretFormDescriptor::WrappingKey {
            declared_byte_length,
        },
        _ => SecretFormDescriptor::EntropyDraw {
            declared_byte_length,
        },
    }
}

pub(super) fn wrap_raw_secret_bytes(
    material_kind: SecretMaterialKind,
    secret_bytes: Vec<u8>,
) -> SecretWrapper {
    let declared_byte_length = secret_bytes.len();
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form_for_kind(material_kind, declared_byte_length)),
        secret_bytes: Some(secret_bytes),
    })
}

pub(super) fn wrap_raw_single_use_bytes(
    scope: SingleUseScope,
    material_kind: SecretMaterialKind,
    secret_bytes: Vec<u8>,
) -> SingleUseWrapper {
    let secret = wrap_raw_secret_bytes(material_kind, secret_bytes);
    let secret_form = secret.form_descriptor();
    let form_descriptor = match scope {
        SingleUseScope::Unscoped => SingleUseFormDescriptor::Unscoped { secret_form },
        SingleUseScope::AssetScope => SingleUseFormDescriptor::AssetScoped { secret_form },
        SingleUseScope::EntitlementScope => {
            SingleUseFormDescriptor::EntitlementScoped { secret_form }
        }
    };
    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        secret: Some(secret),
    })
}

pub(super) fn non_empty_evm_wire_corruption_strategy(
    schema: FieldFrameSchema,
    canonical_bytes: Vec<u8>,
) -> BoxedStrategy<Vec<u8>> {
    arb_malformed_evm_abi_bytes(MalformedEvmAbiStrategyParams {
        schema,
        canonical_bytes,
    })
    .prop_map(|bytes| {
        if bytes.len() < MIN_SECRET_BYTE_LENGTH {
            vec![0_u8; MIN_SECRET_BYTE_LENGTH]
        } else {
            bytes
        }
    })
    .boxed()
}

pub(super) fn non_canonical_eip2537_vec(canonical_point: Vec<u8>) -> BoxedStrategy<Vec<u8>> {
    let word_count = canonical_point.len() / EIP2537_FP_WORD_BYTES;
    (
        0_usize..word_count,
        0_usize..EIP2537_FP_ZERO_PAD_BYTES,
        1_u8..=u8::MAX,
    )
        .prop_map(move |(word_idx, pad_idx, dirty_byte)| {
            let mut out = canonical_point.clone();
            out[word_idx * EIP2537_FP_WORD_BYTES + pad_idx] = dirty_byte;
            out
        })
        .boxed()
}

pub(super) const fn mismatched_credential_form_code(expected: CredentialForm) -> u8 {
    match expected {
        CredentialForm::C12MpAsset => CredentialForm::BonehBoyenBls12_381Asset.wire_code(),
        _ => CredentialForm::C12MpAsset.wire_code(),
    }
}

pub(super) const fn mismatched_identity_scope_code(expected: IdentityScope) -> u8 {
    match expected {
        IdentityScope::AssetScope => IdentityScope::EntitlementScope.wire_code(),
        IdentityScope::EntitlementScope => IdentityScope::AssetScope.wire_code(),
    }
}

pub(super) const fn mismatched_wrap_suite_code(expected: SidecarWrapSuiteIdentifier) -> u8 {
    match expected {
        SidecarWrapSuiteIdentifier::Kmac256OptionH1 => {
            SidecarWrapSuiteIdentifier::Blake3KeyedClassical.wire_code()
        }
        SidecarWrapSuiteIdentifier::Blake3KeyedClassical => {
            SidecarWrapSuiteIdentifier::Kmac256OptionH1.wire_code()
        }
    }
}

pub(super) const fn mismatched_counter_layout_code(expected: CounterLayout) -> u8 {
    match expected {
        CounterLayout::AesCtr64Iv64Block => CounterLayout::AesCtr96Iv32Block.wire_code(),
        CounterLayout::AesCtr96Iv32Block => CounterLayout::AesCtr64Iv64Block.wire_code(),
    }
}

pub(super) fn capsule_valid_tail_fields(form_descriptor: CapsuleFormDescriptor) -> Vec<FieldValue> {
    match form_descriptor {
        CapsuleFormDescriptor::C12MpAsset => vec![
            FieldValue::Bytes(vec![DEFAULT_C12_C_A_BYTE; MIN_C12_MP_CAPSULE_C_A_BYTES]),
            FieldValue::Bytes(vec![DEFAULT_C12_C_U_BYTE; MIN_C12_MP_CAPSULE_C_U_BYTES]),
        ],
        CapsuleFormDescriptor::BonehBoyenBls12_381Asset
        | CapsuleFormDescriptor::BonehBoyenBls12_381Entitlement => vec![
            FieldValue::Bytes(canonical_eip2537_g2_bytes(DEFAULT_BLS_G2_U_BYTE).to_vec()),
            FieldValue::Bytes(canonical_eip2537_g1_bytes(DEFAULT_BLS_G1_V_BYTE).to_vec()),
            FieldValue::Bytes(canonical_eip2537_g1_bytes(DEFAULT_BLS_G1_W_BYTE).to_vec()),
        ],
        CapsuleFormDescriptor::BonehBoyenBn254Asset
        | CapsuleFormDescriptor::BonehBoyenBn254Entitlement => vec![
            FieldValue::Bytes(vec![DEFAULT_BN_G2_U_BYTE; BN254_EIP197_G2_BYTES]),
            FieldValue::Bytes(vec![DEFAULT_BN_G1_V_BYTE; BN254_EIP196_G1_BYTES]),
            FieldValue::Bytes(vec![DEFAULT_BN_G1_W_BYTE; BN254_EIP196_G1_BYTES]),
        ],
        CapsuleFormDescriptor::AlternativeDDualEntitlement => vec![
            FieldValue::Bytes(vec![DEFAULT_C12_C_A_BYTE; MIN_C12_MP_CAPSULE_C_A_BYTES]),
            FieldValue::Bytes(vec![DEFAULT_C12_C_U_BYTE; MIN_C12_MP_CAPSULE_C_U_BYTES]),
            FieldValue::Bytes(canonical_eip2537_g2_bytes(DEFAULT_BLS_G2_U_BYTE).to_vec()),
            FieldValue::Bytes(canonical_eip2537_g1_bytes(DEFAULT_BLS_G1_V_BYTE).to_vec()),
            FieldValue::Bytes(canonical_eip2537_g1_bytes(DEFAULT_BLS_G1_W_BYTE).to_vec()),
        ],
    }
}

fn build_two_tag_header_plus_tail(
    cf_code: u8,
    scope_code: u8,
    digest_bytes: [u8; BYTES64_IDENTIFIER_BYTES],
    tail: Vec<FieldValue>,
) -> Vec<FieldValue> {
    let mut fields = Vec::with_capacity(3 + tail.len());
    fields.push(FieldValue::Uint8(cf_code));
    fields.push(FieldValue::Uint8(scope_code));
    fields.push(FieldValue::Bytes64(digest_bytes));
    fields.extend(tail);
    fields
}

/// Shrinking malformed-encoding `proptest` generator for [`CapsuleProduct`] under `form_descriptor`.
pub fn arb_malformed_capsule_product(
    form_descriptor: CapsuleFormDescriptor,
) -> BoxedStrategy<CapsuleProduct> {
    let schema = form_descriptor
        .schema()
        .expect("CapsuleFormDescriptor::schema succeeds");
    let seed_product = build_capsule_product(CapsuleProductConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: None,
    });
    let cf = form_descriptor.credential_form();
    let scope = form_descriptor.identity_scope();
    let valid_tail = capsule_valid_tail_fields(form_descriptor);

    let mut zero_tail = valid_tail.clone();
    if let Some(FieldValue::Bytes(first)) = zero_tail.first_mut() {
        first.fill(0);
    }

    let mut arms: Vec<BoxedStrategy<Vec<u8>>> = vec![
        arb_malformed_evm_abi_bytes(MalformedEvmAbiStrategyParams {
            schema: schema.clone(),
            canonical_bytes: seed_product.encoding,
        }),
        Just(encode_raw_evm_frame(
            &schema,
            build_two_tag_header_plus_tail(
                0_u8,
                scope.wire_code(),
                NON_ZERO_DIGEST_BYTES,
                valid_tail.clone(),
            ),
        ))
        .boxed(),
        Just(encode_raw_evm_frame(
            &schema,
            build_two_tag_header_plus_tail(
                mismatched_credential_form_code(cf),
                scope.wire_code(),
                NON_ZERO_DIGEST_BYTES,
                valid_tail.clone(),
            ),
        ))
        .boxed(),
        Just(encode_raw_evm_frame(
            &schema,
            build_two_tag_header_plus_tail(
                cf.wire_code(),
                0_u8,
                NON_ZERO_DIGEST_BYTES,
                valid_tail.clone(),
            ),
        ))
        .boxed(),
        Just(encode_raw_evm_frame(
            &schema,
            build_two_tag_header_plus_tail(
                cf.wire_code(),
                mismatched_identity_scope_code(scope),
                NON_ZERO_DIGEST_BYTES,
                valid_tail.clone(),
            ),
        ))
        .boxed(),
        Just(encode_raw_evm_frame(
            &schema,
            build_two_tag_header_plus_tail(
                cf.wire_code(),
                scope.wire_code(),
                ZERO_BYTES64,
                valid_tail.clone(),
            ),
        ))
        .boxed(),
        Just(encode_raw_evm_frame(
            &schema,
            build_two_tag_header_plus_tail(
                cf.wire_code(),
                scope.wire_code(),
                NON_ZERO_DIGEST_BYTES,
                zero_tail,
            ),
        ))
        .boxed(),
    ];

    if matches!(
        form_descriptor,
        CapsuleFormDescriptor::BonehBoyenBls12_381Asset
            | CapsuleFormDescriptor::BonehBoyenBls12_381Entitlement
            | CapsuleFormDescriptor::AlternativeDDualEntitlement
    ) {
        let g2_slot_idx = match form_descriptor {
            CapsuleFormDescriptor::AlternativeDDualEntitlement => 2_usize,
            _ => 0_usize,
        };
        let schema_for_pad = schema;
        let tail_for_pad = valid_tail;
        arms.push(
            non_canonical_eip2537_vec(canonical_eip2537_g2_bytes(DEFAULT_BLS_G2_U_BYTE).to_vec())
                .prop_map(move |dirty_g2| {
                    let mut mutated_tail = tail_for_pad.clone();
                    mutated_tail[g2_slot_idx] = FieldValue::Bytes(dirty_g2);
                    encode_raw_evm_frame(
                        &schema_for_pad,
                        build_two_tag_header_plus_tail(
                            cf.wire_code(),
                            scope.wire_code(),
                            NON_ZERO_DIGEST_BYTES,
                            mutated_tail,
                        ),
                    )
                })
                .boxed(),
        );
    }

    Union::new(arms)
        .prop_map(move |encoding| CapsuleProduct {
            form_descriptor,
            encoding,
        })
        .boxed()
}

pub(super) struct CorruptSecretWireArms {
    pub(super) canonical_bytes: Vec<u8>,
    pub(super) wire_arms: Vec<BoxedStrategy<Vec<u8>>>,
}

fn encapsulated_key_corrupt_wire_arms(
    form_descriptor: EncapsulatedKeyFormDescriptor,
) -> CorruptSecretWireArms {
    let schema = form_descriptor
        .schema()
        .expect("EncapsulatedKeyFormDescriptor::schema succeeds");
    let seed_product =
        build_encapsulated_key_product(EncapsulatedKeyProductConstructorParamsOverrides {
            form_descriptor: Some(form_descriptor),
            view: None,
        });
    let canonical_bytes = seed_product.encoding.expose_secret_bytes().to_vec();
    let cf = form_descriptor.credential_form();
    let scope = form_descriptor.identity_scope();
    let key_len = form_descriptor.key_byte_length();

    let valid_key_field = match form_descriptor {
        EncapsulatedKeyFormDescriptor::C12MpAsset
        | EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement => {
            FieldValue::Bytes64([DEFAULT_ENCAPSULATED_KEY_BYTE; BYTES64_IDENTIFIER_BYTES])
        }
        _ => FieldValue::Bytes(vec![DEFAULT_ENCAPSULATED_KEY_BYTE; key_len]),
    };
    let zero_key_field = match form_descriptor {
        EncapsulatedKeyFormDescriptor::C12MpAsset
        | EncapsulatedKeyFormDescriptor::AlternativeDDualEntitlement => {
            FieldValue::Bytes64(ZERO_BYTES64)
        }
        _ => FieldValue::Bytes(vec![0_u8; key_len]),
    };

    let wire_arms = vec![
        non_empty_evm_wire_corruption_strategy(schema.clone(), canonical_bytes.clone()),
        Just(encode_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint8(0_u8),
                FieldValue::Uint8(scope.wire_code()),
                FieldValue::Bytes64(NON_ZERO_DIGEST_BYTES),
                valid_key_field.clone(),
            ],
        ))
        .boxed(),
        Just(encode_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint8(mismatched_credential_form_code(cf)),
                FieldValue::Uint8(scope.wire_code()),
                FieldValue::Bytes64(NON_ZERO_DIGEST_BYTES),
                valid_key_field.clone(),
            ],
        ))
        .boxed(),
        Just(encode_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint8(cf.wire_code()),
                FieldValue::Uint8(0_u8),
                FieldValue::Bytes64(NON_ZERO_DIGEST_BYTES),
                valid_key_field.clone(),
            ],
        ))
        .boxed(),
        Just(encode_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint8(cf.wire_code()),
                FieldValue::Uint8(mismatched_identity_scope_code(scope)),
                FieldValue::Bytes64(NON_ZERO_DIGEST_BYTES),
                valid_key_field.clone(),
            ],
        ))
        .boxed(),
        Just(encode_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint8(cf.wire_code()),
                FieldValue::Uint8(scope.wire_code()),
                FieldValue::Bytes64(ZERO_BYTES64),
                valid_key_field,
            ],
        ))
        .boxed(),
        Just(encode_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint8(cf.wire_code()),
                FieldValue::Uint8(scope.wire_code()),
                FieldValue::Bytes64(NON_ZERO_DIGEST_BYTES),
                zero_key_field,
            ],
        ))
        .boxed(),
    ];
    CorruptSecretWireArms {
        canonical_bytes,
        wire_arms,
    }
}

/// Shrinking malformed-encoding `proptest` generator for [`EncapsulatedKeyProduct`] under `form_descriptor`.
pub fn arb_malformed_encapsulated_key_product(
    form_descriptor: EncapsulatedKeyFormDescriptor,
) -> BoxedStrategy<EncapsulatedKeyProduct> {
    let built = encapsulated_key_corrupt_wire_arms(form_descriptor);
    let wrong_material_arm = Just(EncapsulatedKeyProduct {
        form_descriptor,
        encoding: wrap_raw_secret_bytes(SecretMaterialKind::PieceGroupKey, built.canonical_bytes),
    })
    .boxed();
    let corrupt_wire_products = Union::new(built.wire_arms)
        .prop_map(move |wire| EncapsulatedKeyProduct {
            form_descriptor,
            encoding: wrap_raw_secret_bytes(SecretMaterialKind::DerivedKeyMaterial, wire),
        })
        .boxed();
    Union::new(vec![wrong_material_arm, corrupt_wire_products]).boxed()
}

/// Shrinking malformed-encoding `proptest` generator for move-only [`SingleUseEncapsulatedKeyProduct`] under `form_descriptor`.
pub fn arb_malformed_single_use_encapsulated_key_product(
    form_descriptor: EncapsulatedKeyFormDescriptor,
) -> BoxedStrategy<SingleUseEncapsulatedKeyProduct> {
    let built = encapsulated_key_corrupt_wire_arms(form_descriptor);
    let expected_scope = form_descriptor.identity_scope().to_single_use_scope();
    let canonical_for_kind = built.canonical_bytes.clone();
    let wrong_material_arm = Just(canonical_for_kind)
        .prop_map(move |bytes| SingleUseEncapsulatedKeyProduct {
            form_descriptor,
            encoding: wrap_raw_single_use_bytes(
                expected_scope,
                SecretMaterialKind::PieceGroupKey,
                bytes,
            ),
        })
        .boxed();
    let wrong_scope_arm = Just(built.canonical_bytes)
        .prop_map(move |bytes| SingleUseEncapsulatedKeyProduct {
            form_descriptor,
            encoding: wrap_raw_single_use_bytes(
                SingleUseScope::Unscoped,
                SecretMaterialKind::DerivedKeyMaterial,
                bytes,
            ),
        })
        .boxed();
    let corrupt_wire_products = Union::new(built.wire_arms)
        .prop_map(move |wire| SingleUseEncapsulatedKeyProduct {
            form_descriptor,
            encoding: wrap_raw_single_use_bytes(
                expected_scope,
                SecretMaterialKind::DerivedKeyMaterial,
                wire,
            ),
        })
        .boxed();
    Union::new(vec![
        wrong_material_arm,
        wrong_scope_arm,
        corrupt_wire_products,
    ])
    .boxed()
}
