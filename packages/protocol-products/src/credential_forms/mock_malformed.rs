//! Shrinking malformed-encoding `proptest` generators (`arb_malformed_*`) composing `arb_malformed_evm_abi_bytes` with wrapper and domain-invariant corruptions for [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    MAX_SECRET_BYTE_LENGTH, SecretFormDescriptor, SecretWrapper,
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseScope, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_single_use_wrapper,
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
    BN254_EIP196_G1_BYTES, BN254_EIP197_G2_BYTES, CredentialForm, CredentialFormsEncodingVersion,
    EIP2537_FP_WORD_BYTES, EIP2537_FP_ZERO_PAD_BYTES, ENCODING_VERSION_TAG_BYTES, IdentityScope,
    IssuanceSecretFormDescriptor, MIN_C12_MP_HINT_Z_PUB_BYTES, MIN_C12_MP_MATRIX_A_BYTES,
    MIN_C12_MP_SYNDROME_U_BYTES, MIN_C12_MP_TRAPDOOR_T0_BYTES, PAIRING_SCALAR_BYTES,
    ParameterSetFormDescriptor, WitnessOrigin,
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

pub(super) fn prepend_version_tag(version_code: u8, abi_bytes: &[u8]) -> Vec<u8> {
    let mut versioned = Vec::with_capacity(ENCODING_VERSION_TAG_BYTES + abi_bytes.len());
    versioned.push(version_code);
    versioned.extend_from_slice(abi_bytes);
    versioned
}

pub(super) fn prepend_v1_tag(abi_bytes: Vec<u8>) -> Vec<u8> {
    prepend_version_tag(CredentialFormsEncodingVersion::V1.wire_code(), &abi_bytes)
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

pub(super) const fn make_issuance_secret_form(declared_byte_length: usize) -> SecretFormDescriptor {
    SecretFormDescriptor::IssuanceSecret {
        declared_byte_length,
    }
}

pub(super) const fn make_decrypted_credential_form(
    declared_byte_length: usize,
) -> SecretFormDescriptor {
    SecretFormDescriptor::DecryptedCredential {
        declared_byte_length,
    }
}

pub(super) const fn make_protocol_witness_form(
    declared_byte_length: usize,
) -> SecretFormDescriptor {
    SecretFormDescriptor::ProtocolWitness {
        declared_byte_length,
    }
}

pub(super) fn wrap_raw_secret_bytes(
    make_form: fn(usize) -> SecretFormDescriptor,
    secret_bytes: Vec<u8>,
) -> SecretWrapper {
    let declared_byte_length = secret_bytes.len();
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(make_form(declared_byte_length)),
        secret_bytes: Some(secret_bytes),
    })
}

pub(super) fn wrap_raw_single_use_bytes(
    scope: SingleUseScope,
    make_form: fn(usize) -> SecretFormDescriptor,
    secret_bytes: Vec<u8>,
) -> SingleUseWrapper {
    let secret = wrap_raw_secret_bytes(make_form, secret_bytes);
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
        material: Some(SingleUseMaterial::Secret(secret)),
    })
}

pub(super) fn unsupported_version_bytes_strategy(
    canonical_abi_bytes: Vec<u8>,
) -> BoxedStrategy<Vec<u8>> {
    prop_oneof![Just(0_u8), 2_u8..=u8::MAX]
        .prop_map(move |bad_ver| prepend_version_tag(bad_ver, &canonical_abi_bytes))
        .boxed()
}

pub(super) fn v1_prefixed_evm_wire_corruption_strategy(
    schema: FieldFrameSchema,
    canonical_abi_bytes: Vec<u8>,
) -> BoxedStrategy<Vec<u8>> {
    arb_malformed_evm_abi_bytes(MalformedEvmAbiStrategyParams {
        schema,
        canonical_bytes: canonical_abi_bytes,
    })
    .prop_map(|abi_bytes| {
        let max_abi = MAX_SECRET_BYTE_LENGTH - ENCODING_VERSION_TAG_BYTES;
        if abi_bytes.len() > max_abi {
            prepend_version_tag(
                CredentialFormsEncodingVersion::V1.wire_code(),
                &abi_bytes[..max_abi],
            )
        } else {
            prepend_v1_tag(abi_bytes)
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
        CredentialForm::C12MpCat5Asset => CredentialForm::BonehBoyenBls12_381Asset.wire_code(),
        CredentialForm::BonehBoyenBls12_381Asset
        | CredentialForm::BonehBoyenBls12_381Entitlement
        | CredentialForm::BonehBoyenBn254Asset
        | CredentialForm::BonehBoyenBn254Entitlement
        | CredentialForm::AlternativeDDualEntitlement
        | CredentialForm::C12MpCat3Asset => CredentialForm::C12MpCat5Asset.wire_code(),
    }
}

pub(super) const fn mismatched_identity_scope_code(expected: IdentityScope) -> u8 {
    match expected {
        IdentityScope::Asset => IdentityScope::Entitlement.wire_code(),
        IdentityScope::Entitlement => IdentityScope::Asset.wire_code(),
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
        ParameterSetFormDescriptor::C12MpCat5Asset | ParameterSetFormDescriptor::C12MpCat3Asset => {
            vec![
                FieldValue::Bytes(vec![DEFAULT_MATRIX_A_BYTE; MIN_C12_MP_MATRIX_A_BYTES]),
                FieldValue::Bytes(vec![DEFAULT_SYNDROME_U_BYTE; MIN_C12_MP_SYNDROME_U_BYTES]),
                FieldValue::Bytes(vec![DEFAULT_HINT_Z_PUB_BYTE; MIN_C12_MP_HINT_Z_PUB_BYTES]),
            ]
        }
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

const fn parameter_set_bls_g1_slot(form_descriptor: ParameterSetFormDescriptor) -> Option<usize> {
    match form_descriptor {
        ParameterSetFormDescriptor::BonehBoyenBls12_381Asset
        | ParameterSetFormDescriptor::BonehBoyenBls12_381Entitlement => Some(0),
        ParameterSetFormDescriptor::AlternativeDDualEntitlement => Some(3),
        ParameterSetFormDescriptor::C12MpCat5Asset
        | ParameterSetFormDescriptor::C12MpCat3Asset
        | ParameterSetFormDescriptor::BonehBoyenBn254Asset
        | ParameterSetFormDescriptor::BonehBoyenBn254Entitlement => None,
    }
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
    let canonical_abi_bytes = seed_product.encoding[ENCODING_VERSION_TAG_BYTES..].to_vec();
    let cf = form_descriptor.credential_form();
    let scope = form_descriptor.identity_scope();
    let valid_tail = parameter_set_valid_tail_fields(form_descriptor);

    let mut zero_tail = valid_tail.clone();
    if let Some(FieldValue::Bytes(first)) = zero_tail.first_mut() {
        first.fill(0);
    }

    let mut arms: Vec<BoxedStrategy<Vec<u8>>> = vec![
        Just(Vec::new()).boxed(),
        unsupported_version_bytes_strategy(canonical_abi_bytes.clone()),
        v1_prefixed_evm_wire_corruption_strategy(schema.clone(), canonical_abi_bytes),
        Just(encode_versioned_raw_evm_frame(
            &schema,
            build_header_plus_tail(
                0_u8,
                scope.wire_code(),
                NON_ZERO_DIGEST_BYTES,
                valid_tail.clone(),
            ),
        ))
        .boxed(),
        Just(encode_versioned_raw_evm_frame(
            &schema,
            build_header_plus_tail(
                mismatched_credential_form_code(cf),
                scope.wire_code(),
                NON_ZERO_DIGEST_BYTES,
                valid_tail.clone(),
            ),
        ))
        .boxed(),
        Just(encode_versioned_raw_evm_frame(
            &schema,
            build_header_plus_tail(
                cf.wire_code(),
                mismatched_identity_scope_code(scope),
                NON_ZERO_DIGEST_BYTES,
                valid_tail.clone(),
            ),
        ))
        .boxed(),
        Just(encode_versioned_raw_evm_frame(
            &schema,
            build_header_plus_tail(
                cf.wire_code(),
                scope.wire_code(),
                ZERO_DIGEST_BYTES,
                valid_tail.clone(),
            ),
        ))
        .boxed(),
        Just(encode_versioned_raw_evm_frame(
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

    if let Some(g1_slot) = parameter_set_bls_g1_slot(form_descriptor) {
        let pad_schema = schema;
        let base_tail = valid_tail;
        arms.push(
            non_canonical_eip2537_vec(canonical_eip2537_g1_bytes(DEFAULT_BLS_G1_BYTE).to_vec())
                .prop_map(move |dirty_g1| {
                    let mut tail = base_tail.clone();
                    tail[g1_slot] = FieldValue::Bytes(dirty_g1);
                    encode_versioned_raw_evm_frame(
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
    let canonical_versioned = seed_product.encoding.expose_secret_bytes().to_vec();
    let canonical_abi_bytes = canonical_versioned[ENCODING_VERSION_TAG_BYTES..].to_vec();
    let cf = form_descriptor.credential_form();
    let scope = form_descriptor.identity_scope();
    let single_use_scope = scope.to_single_use_scope();
    let (valid_tail, zero_tail) = match form_descriptor {
        IssuanceSecretFormDescriptor::C12MpCat5Asset
        | IssuanceSecretFormDescriptor::C12MpCat3Asset => (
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
        IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset
        | IssuanceSecretFormDescriptor::BonehBoyenBls12_381Entitlement
        | IssuanceSecretFormDescriptor::BonehBoyenBn254Asset
        | IssuanceSecretFormDescriptor::BonehBoyenBn254Entitlement => (
            vec![FieldValue::Bytes32(
                [DEFAULT_SCALAR_ALPHA_BYTE; PAIRING_SCALAR_BYTES],
            )],
            vec![FieldValue::Bytes32([0_u8; PAIRING_SCALAR_BYTES])],
        ),
    };

    let wire_arms: Vec<BoxedStrategy<Vec<u8>>> = vec![
        unsupported_version_bytes_strategy(canonical_abi_bytes.clone()),
        v1_prefixed_evm_wire_corruption_strategy(schema.clone(), canonical_abi_bytes),
        Just(encode_versioned_raw_evm_frame(
            &schema,
            build_header_plus_tail(
                0_u8,
                scope.wire_code(),
                NON_ZERO_DIGEST_BYTES,
                valid_tail.clone(),
            ),
        ))
        .boxed(),
        Just(encode_versioned_raw_evm_frame(
            &schema,
            build_header_plus_tail(
                mismatched_credential_form_code(cf),
                scope.wire_code(),
                NON_ZERO_DIGEST_BYTES,
                valid_tail.clone(),
            ),
        ))
        .boxed(),
        Just(encode_versioned_raw_evm_frame(
            &schema,
            build_header_plus_tail(
                cf.wire_code(),
                mismatched_identity_scope_code(scope),
                NON_ZERO_DIGEST_BYTES,
                valid_tail.clone(),
            ),
        ))
        .boxed(),
        Just(encode_versioned_raw_evm_frame(
            &schema,
            build_header_plus_tail(
                cf.wire_code(),
                scope.wire_code(),
                ZERO_DIGEST_BYTES,
                valid_tail,
            ),
        ))
        .boxed(),
        Just(encode_versioned_raw_evm_frame(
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
            encoding: wrap_raw_single_use_bytes(single_use_scope, make_issuance_secret_form, bytes),
        })
        .boxed();
    let wrong_secret_wrapper_product = Just(canonical_versioned.clone())
        .prop_map(move |bytes| IssuanceSecretProduct {
            form_descriptor,
            encoding: wrap_raw_single_use_bytes(
                SingleUseScope::Unscoped,
                make_protocol_witness_form,
                bytes,
            ),
        })
        .boxed();
    let public_wrapper_product = Just(canonical_versioned)
        .prop_map(move |bytes| IssuanceSecretProduct {
            form_descriptor,
            encoding: build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: None,
                material: Some(SingleUseMaterial::Public(bytes)),
            }),
        })
        .boxed();

    prop_oneof![
        corrupt_wire_products,
        wrong_secret_wrapper_product,
        public_wrapper_product,
    ]
    .boxed()
}
