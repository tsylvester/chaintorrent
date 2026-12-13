//! Shrinking malformed-encoding `proptest` generators (`arb_malformed_*`) composing `arb_malformed_evm_abi_bytes` with wrapper and domain-invariant corruptions for [`super`].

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
use proptest::prop_oneof;
use proptest::strategy::Union;

use crate::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use super::interface::{
    BN254_EIP196_G1_BYTES, BN254_EIP197_G2_BYTES, CredentialForm, EIP2537_FP_WORD_BYTES,
    EIP2537_FP_ZERO_PAD_BYTES, IdentityScope, IssuanceSecretFormDescriptor,
    MIN_C12_MP_HINT_Z_PUB_BYTES, MIN_C12_MP_MATRIX_A_BYTES, MIN_C12_MP_SYNDROME_U_BYTES,
    MIN_C12_MP_TRAPDOOR_T0_BYTES, PAIRING_SCALAR_BYTES, ParameterSetFormDescriptor, WitnessOrigin,
};
use super::interface_products::{IssuanceSecretProduct, ParameterSetProduct};
use super::mock::{
    DEFAULT_BLS_G1_BYTE, DEFAULT_BLS_G2_BYTE, DEFAULT_BN_G1_BYTE, DEFAULT_BN_G2_BYTE,
    DEFAULT_HINT_Z_PUB_BYTE, DEFAULT_MATRIX_A_BYTE, DEFAULT_SCALAR_ALPHA_BYTE,
    DEFAULT_SYNDROME_U_BYTE, DEFAULT_TRAPDOOR_T0_BYTE,
    IssuanceSecretProductConstructorParamsOverrides, ParameterSetProductConstructorParamsOverrides,
    build_issuance_secret_product, build_parameter_set_product, canonical_eip2537_g1_bytes,
    canonical_eip2537_g2_bytes,
};

pub(super) const NON_ZERO_DIGEST_BYTES: [u8; BYTES64_IDENTIFIER_BYTES] =
    [0x33_u8; BYTES64_IDENTIFIER_BYTES];
pub(super) const ZERO_DIGEST_BYTES: [u8; BYTES64_IDENTIFIER_BYTES] =
    [0_u8; BYTES64_IDENTIFIER_BYTES];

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
        SecretMaterialKind::IssuanceSecret => SecretFormDescriptor::IssuanceSecret {
            declared_byte_length,
        },
        SecretMaterialKind::DecryptedCredential => SecretFormDescriptor::DecryptedCredential {
            declared_byte_length,
        },
        SecretMaterialKind::ProtocolWitness => SecretFormDescriptor::ProtocolWitness {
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

pub(super) const fn mismatched_witness_origin_code(expected: WitnessOrigin) -> u8 {
    match expected {
        WitnessOrigin::MintIssuance => WitnessOrigin::TransferReissue.wire_code(),
        WitnessOrigin::TransferReissue => WitnessOrigin::MintIssuance.wire_code(),
    }
}

fn parameter_set_valid_tail_fields(form_descriptor: ParameterSetFormDescriptor) -> Vec<FieldValue> {
    match form_descriptor {
        ParameterSetFormDescriptor::C12MpAsset => vec![
            FieldValue::Bytes(vec![DEFAULT_MATRIX_A_BYTE; MIN_C12_MP_MATRIX_A_BYTES]),
            FieldValue::Bytes(vec![DEFAULT_SYNDROME_U_BYTE; MIN_C12_MP_SYNDROME_U_BYTES]),
            FieldValue::Bytes(vec![DEFAULT_HINT_Z_PUB_BYTE; MIN_C12_MP_HINT_Z_PUB_BYTES]),
        ],
        ParameterSetFormDescriptor::BonehBoyenBls12_381Asset
        | ParameterSetFormDescriptor::BonehBoyenBls12_381Entitlement => vec![
            FieldValue::Bytes(canonical_eip2537_g1_bytes(DEFAULT_BLS_G1_BYTE).to_vec()),
            FieldValue::Bytes(canonical_eip2537_g1_bytes(DEFAULT_BLS_G1_BYTE).to_vec()),
            FieldValue::Bytes(canonical_eip2537_g1_bytes(DEFAULT_BLS_G1_BYTE).to_vec()),
            FieldValue::Bytes(canonical_eip2537_g2_bytes(DEFAULT_BLS_G2_BYTE).to_vec()),
            FieldValue::Bytes(canonical_eip2537_g2_bytes(DEFAULT_BLS_G2_BYTE).to_vec()),
        ],
        ParameterSetFormDescriptor::BonehBoyenBn254Asset
        | ParameterSetFormDescriptor::BonehBoyenBn254Entitlement => vec![
            FieldValue::Bytes(vec![DEFAULT_BN_G1_BYTE; BN254_EIP196_G1_BYTES]),
            FieldValue::Bytes(vec![DEFAULT_BN_G1_BYTE; BN254_EIP196_G1_BYTES]),
            FieldValue::Bytes(vec![DEFAULT_BN_G1_BYTE; BN254_EIP196_G1_BYTES]),
            FieldValue::Bytes(vec![DEFAULT_BN_G2_BYTE; BN254_EIP197_G2_BYTES]),
            FieldValue::Bytes(vec![DEFAULT_BN_G2_BYTE; BN254_EIP197_G2_BYTES]),
        ],
        ParameterSetFormDescriptor::AlternativeDDualEntitlement => vec![
            FieldValue::Bytes(vec![DEFAULT_MATRIX_A_BYTE; MIN_C12_MP_MATRIX_A_BYTES]),
            FieldValue::Bytes(vec![DEFAULT_SYNDROME_U_BYTE; MIN_C12_MP_SYNDROME_U_BYTES]),
            FieldValue::Bytes(vec![DEFAULT_HINT_Z_PUB_BYTE; MIN_C12_MP_HINT_Z_PUB_BYTES]),
            FieldValue::Bytes(canonical_eip2537_g1_bytes(DEFAULT_BLS_G1_BYTE).to_vec()),
            FieldValue::Bytes(canonical_eip2537_g1_bytes(DEFAULT_BLS_G1_BYTE).to_vec()),
            FieldValue::Bytes(canonical_eip2537_g1_bytes(DEFAULT_BLS_G1_BYTE).to_vec()),
            FieldValue::Bytes(canonical_eip2537_g2_bytes(DEFAULT_BLS_G2_BYTE).to_vec()),
            FieldValue::Bytes(canonical_eip2537_g2_bytes(DEFAULT_BLS_G2_BYTE).to_vec()),
        ],
    }
}

pub(super) fn build_header_plus_tail(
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

/// Shrinking malformed-encoding `proptest` generator for [`ParameterSetProduct`] under `form_descriptor`.
pub fn arb_malformed_parameter_set_product(
    form_descriptor: ParameterSetFormDescriptor,
) -> BoxedStrategy<ParameterSetProduct> {
    let schema = form_descriptor
        .schema()
        .expect("ParameterSetFormDescriptor::schema succeeds");
    let seed_product = build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: None,
    });
    let cf = form_descriptor.credential_form();
    let scope = form_descriptor.identity_scope();
    let valid_tail = parameter_set_valid_tail_fields(form_descriptor);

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
            build_header_plus_tail(
                0_u8,
                scope.wire_code(),
                NON_ZERO_DIGEST_BYTES,
                valid_tail.clone(),
            ),
        ))
        .boxed(),
        Just(encode_raw_evm_frame(
            &schema,
            build_header_plus_tail(
                mismatched_credential_form_code(cf),
                scope.wire_code(),
                NON_ZERO_DIGEST_BYTES,
                valid_tail.clone(),
            ),
        ))
        .boxed(),
        Just(encode_raw_evm_frame(
            &schema,
            build_header_plus_tail(
                cf.wire_code(),
                mismatched_identity_scope_code(scope),
                NON_ZERO_DIGEST_BYTES,
                valid_tail.clone(),
            ),
        ))
        .boxed(),
        Just(encode_raw_evm_frame(
            &schema,
            build_header_plus_tail(
                cf.wire_code(),
                scope.wire_code(),
                ZERO_DIGEST_BYTES,
                valid_tail.clone(),
            ),
        ))
        .boxed(),
        Just(encode_raw_evm_frame(
            &schema,
            build_header_plus_tail(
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
        ParameterSetFormDescriptor::BonehBoyenBls12_381Asset
            | ParameterSetFormDescriptor::BonehBoyenBls12_381Entitlement
            | ParameterSetFormDescriptor::AlternativeDDualEntitlement
    ) {
        let g1_slot = match form_descriptor {
            ParameterSetFormDescriptor::AlternativeDDualEntitlement => 3_usize,
            _ => 0_usize,
        };
        let pad_schema = schema;
        let base_tail = valid_tail;
        arms.push(
            non_canonical_eip2537_vec(canonical_eip2537_g1_bytes(DEFAULT_BLS_G1_BYTE).to_vec())
                .prop_map(move |dirty_g1| {
                    let mut tail = base_tail.clone();
                    tail[g1_slot] = FieldValue::Bytes(dirty_g1);
                    encode_raw_evm_frame(
                        &pad_schema,
                        build_header_plus_tail(
                            cf.wire_code(),
                            scope.wire_code(),
                            NON_ZERO_DIGEST_BYTES,
                            tail,
                        ),
                    )
                })
                .boxed(),
        );
    }

    Union::new(arms)
        .prop_map(move |encoding| ParameterSetProduct {
            form_descriptor,
            encoding,
        })
        .boxed()
}

/// Shrinking malformed-encoding `proptest` generator for [`IssuanceSecretProduct`] under `form_descriptor`.
pub fn arb_malformed_issuance_secret_product(
    form_descriptor: IssuanceSecretFormDescriptor,
) -> BoxedStrategy<IssuanceSecretProduct> {
    let schema = form_descriptor
        .schema()
        .expect("IssuanceSecretFormDescriptor::schema succeeds");
    let seed_product =
        build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
            form_descriptor: Some(form_descriptor),
            view: None,
        });
    let canonical_bytes = seed_product.encoding.expose_secret_bytes().to_vec();
    let cf = form_descriptor.credential_form();
    let scope = form_descriptor.identity_scope();
    let single_use_scope = scope.to_single_use_scope();
    let (valid_tail, zero_tail) = match form_descriptor {
        IssuanceSecretFormDescriptor::C12MpAsset => (
            vec![FieldValue::Bytes(vec![
                DEFAULT_TRAPDOOR_T0_BYTE;
                MIN_C12_MP_TRAPDOOR_T0_BYTES
            ])],
            vec![FieldValue::Bytes(vec![0_u8; MIN_C12_MP_TRAPDOOR_T0_BYTES])],
        ),
        IssuanceSecretFormDescriptor::AlternativeDDualEntitlement => (
            vec![
                FieldValue::Bytes(vec![DEFAULT_TRAPDOOR_T0_BYTE; MIN_C12_MP_TRAPDOOR_T0_BYTES]),
                FieldValue::Bytes32([DEFAULT_SCALAR_ALPHA_BYTE; PAIRING_SCALAR_BYTES]),
            ],
            vec![
                FieldValue::Bytes(vec![DEFAULT_TRAPDOOR_T0_BYTE; MIN_C12_MP_TRAPDOOR_T0_BYTES]),
                FieldValue::Bytes32([0_u8; PAIRING_SCALAR_BYTES]),
            ],
        ),
        _ => (
            vec![FieldValue::Bytes32(
                [DEFAULT_SCALAR_ALPHA_BYTE; PAIRING_SCALAR_BYTES],
            )],
            vec![FieldValue::Bytes32([0_u8; PAIRING_SCALAR_BYTES])],
        ),
    };

    let wire_arms: Vec<BoxedStrategy<Vec<u8>>> = vec![
        non_empty_evm_wire_corruption_strategy(schema.clone(), canonical_bytes.clone()),
        Just(encode_raw_evm_frame(
            &schema,
            build_header_plus_tail(
                0_u8,
                scope.wire_code(),
                NON_ZERO_DIGEST_BYTES,
                valid_tail.clone(),
            ),
        ))
        .boxed(),
        Just(encode_raw_evm_frame(
            &schema,
            build_header_plus_tail(
                mismatched_credential_form_code(cf),
                scope.wire_code(),
                NON_ZERO_DIGEST_BYTES,
                valid_tail.clone(),
            ),
        ))
        .boxed(),
        Just(encode_raw_evm_frame(
            &schema,
            build_header_plus_tail(
                cf.wire_code(),
                mismatched_identity_scope_code(scope),
                NON_ZERO_DIGEST_BYTES,
                valid_tail.clone(),
            ),
        ))
        .boxed(),
        Just(encode_raw_evm_frame(
            &schema,
            build_header_plus_tail(
                cf.wire_code(),
                scope.wire_code(),
                ZERO_DIGEST_BYTES,
                valid_tail,
            ),
        ))
        .boxed(),
        Just(encode_raw_evm_frame(
            &schema,
            build_header_plus_tail(
                cf.wire_code(),
                scope.wire_code(),
                NON_ZERO_DIGEST_BYTES,
                zero_tail,
            ),
        ))
        .boxed(),
    ];

    let corrupt_wire_products = Union::new(wire_arms)
        .prop_map(move |bytes| IssuanceSecretProduct {
            form_descriptor,
            encoding: wrap_raw_single_use_bytes(
                single_use_scope,
                SecretMaterialKind::IssuanceSecret,
                bytes,
            ),
        })
        .boxed();
    let wrong_wrapper_product = Just(canonical_bytes)
        .prop_map(move |bytes| IssuanceSecretProduct {
            form_descriptor,
            encoding: wrap_raw_single_use_bytes(
                SingleUseScope::Unscoped,
                SecretMaterialKind::ProtocolWitness,
                bytes,
            ),
        })
        .boxed();

    prop_oneof![corrupt_wire_products, wrong_wrapper_product].boxed()
}
