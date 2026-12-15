//! Shrinking malformed-encoding `proptest` generators (`arb_malformed_*`) for [`EnvelopePublicKeyProduct`] and [`EnvelopeSecretKeyProduct`], plus shared wire and domain-invariant corruption helpers.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    MAX_SECRET_BYTE_LENGTH, SecretMaterialKind, SecretWrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseScope, SingleUseWrapper,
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
use proptest::prelude::{Just, Strategy};
use proptest::prop_oneof;
use proptest::strategy::Union;

use crate::credential_forms::{
    BN254_EIP196_G1_BYTES, BN254_EIP197_G2_BYTES, EIP2537_FP_WORD_BYTES, EIP2537_FP_ZERO_PAD_BYTES,
    PAIRING_SCALAR_BYTES,
};
use crate::deployment_identity::{BYTES64_IDENTIFIER_BYTES, ENCODING_VERSION_TAG_BYTES};
use crate::key_commitment::{ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES, SignatureSchemeId};

use super::interface::{
    EnvelopeAlgebraIdentifier, EnvelopeFormsEncodingVersion, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, FIPS203_ML_KEM_1024_DECAPSULATION_KEY_BYTES,
    FIPS203_ML_KEM_1024_POLY_VECTOR_BYTES, FIPS203_ML_KEM_FIELD_MODULUS_Q,
    MIN_MLWE_PUBLIC_VECTOR_TB_BYTES, MIN_MLWE_SECRET_KEY_BYTES, MLWE_MATRIX_SEED_B_BYTES,
    P384_SECRET_SCALAR_BYTES, RawBytesStrategy, SEC1_UNCOMPRESSED_POINT_TAG,
};
use super::interface_error::{EnvelopePublicKeyProductStrategy, EnvelopeSecretKeyProductStrategy};
use super::interface_keys_and_pop::{EnvelopePublicKeyProduct, EnvelopeSecretKeyProduct};
use super::mock::{
    DEFAULT_BLS_PK1_G1_BYTE, DEFAULT_BLS_PK2_G2_BYTE, DEFAULT_BN_PK1_G1_BYTE,
    DEFAULT_BN_PK2_G2_BYTE, DEFAULT_FIPS203_COEFF, DEFAULT_FIPS203_RHO_SEED_BYTE,
    DEFAULT_MATRIX_SEED_B_BYTE, DEFAULT_P384_COORD_X_BYTE, DEFAULT_P384_COORD_Y_BYTE,
    DEFAULT_PUBLIC_VECTOR_TB_BYTE, DEFAULT_READER_PQ_COMMITMENT_BYTE,
    EnvelopePublicKeyProductConstructorParamsOverrides, build_envelope_public_key_product,
    canonical_eip2537_g1_bytes, canonical_eip2537_g2_bytes, canonical_fips203_ek_bytes,
    canonical_p384_sec1_uncompressed_bytes, pack_fips203_coeff_pair, wrap_secret_for_kind,
};
use super::mock_secret_key::{
    DEFAULT_ELGAMAL_SCALAR_X_BYTE, DEFAULT_ELGAMAL_SCALAR_Y_BYTE, DEFAULT_MLKEM_DK_BYTE,
    DEFAULT_MLWE_SHORT_SECRET_BYTE, DEFAULT_P384_SCALAR_BYTE,
    EnvelopeSecretKeyProductConstructorParamsOverrides, build_envelope_secret_key_product,
};

pub(super) const NON_ZERO_BYTES64: [u8; BYTES64_IDENTIFIER_BYTES] =
    [0x33_u8; BYTES64_IDENTIFIER_BYTES];
pub(super) const ZERO_BYTES64: [u8; BYTES64_IDENTIFIER_BYTES] = [0_u8; BYTES64_IDENTIFIER_BYTES];

pub(super) fn prepend_version_tag(version_code: u8, abi_bytes: &[u8]) -> Vec<u8> {
    let mut versioned = Vec::with_capacity(ENCODING_VERSION_TAG_BYTES + abi_bytes.len());
    versioned.push(version_code);
    versioned.extend_from_slice(abi_bytes);
    versioned
}

pub(super) fn prepend_v1_tag(abi_bytes: Vec<u8>) -> Vec<u8> {
    prepend_version_tag(EnvelopeFormsEncodingVersion::V1.wire_code(), &abi_bytes)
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

pub(super) fn wrap_raw_secret_bytes(
    material_kind: SecretMaterialKind,
    secret_bytes: Vec<u8>,
) -> SecretWrapper {
    wrap_secret_for_kind(material_kind, secret_bytes)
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
        material: Some(SingleUseMaterial::Secret(secret)),
    })
}

pub(super) fn unsupported_version_bytes_strategy(canonical_abi_bytes: Vec<u8>) -> RawBytesStrategy {
    prop_oneof![Just(0_u8), 2_u8..=u8::MAX]
        .prop_map(move |bad_ver| prepend_version_tag(bad_ver, &canonical_abi_bytes))
        .boxed()
}

pub(super) fn v1_prefixed_evm_wire_corruption_strategy(
    schema: FieldFrameSchema,
    canonical_abi_bytes: Vec<u8>,
) -> RawBytesStrategy {
    arb_malformed_evm_abi_bytes(MalformedEvmAbiStrategyParams {
        schema,
        canonical_bytes: canonical_abi_bytes,
    })
    .prop_map(|abi_bytes| {
        let max_abi = MAX_SECRET_BYTE_LENGTH - ENCODING_VERSION_TAG_BYTES;
        if abi_bytes.len() > max_abi {
            prepend_version_tag(
                EnvelopeFormsEncodingVersion::V1.wire_code(),
                &abi_bytes[..max_abi],
            )
        } else {
            prepend_v1_tag(abi_bytes)
        }
    })
    .boxed()
}

pub(super) fn non_canonical_eip2537_vec(canonical_point: Vec<u8>) -> RawBytesStrategy {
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

pub(super) fn non_canonical_fips203_ek_strategy() -> RawBytesStrategy {
    let triple_count = FIPS203_ML_KEM_1024_POLY_VECTOR_BYTES / 3;
    (
        0_usize..triple_count,
        FIPS203_ML_KEM_FIELD_MODULUS_Q..=0x0FFF_u16,
        0_u8..=1_u8,
    )
        .prop_map(|(triple_idx, bad_coeff, slot_in_triple)| {
            let mut ek =
                canonical_fips203_ek_bytes(DEFAULT_FIPS203_COEFF, DEFAULT_FIPS203_RHO_SEED_BYTE);
            let triple = if slot_in_triple == 0 {
                pack_fips203_coeff_pair(bad_coeff, DEFAULT_FIPS203_COEFF)
            } else {
                pack_fips203_coeff_pair(DEFAULT_FIPS203_COEFF, bad_coeff)
            };
            let offset = triple_idx * 3;
            ek[offset..offset + 3].copy_from_slice(&triple);
            ek
        })
        .boxed()
}

pub(super) fn malformed_p384_sec1_strategy() -> RawBytesStrategy {
    let mut bad_tag_02 = canonical_p384_sec1_uncompressed_bytes(
        DEFAULT_P384_COORD_X_BYTE,
        DEFAULT_P384_COORD_Y_BYTE,
    );
    bad_tag_02[0] = 0x02_u8;
    let mut zero_x = canonical_p384_sec1_uncompressed_bytes(
        DEFAULT_P384_COORD_X_BYTE,
        DEFAULT_P384_COORD_Y_BYTE,
    );
    zero_x[1..49].fill(0);
    let mut zero_y = canonical_p384_sec1_uncompressed_bytes(
        DEFAULT_P384_COORD_X_BYTE,
        DEFAULT_P384_COORD_Y_BYTE,
    );
    zero_y[49..ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES].fill(0);
    let mut zero_all = vec![0_u8; ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES];
    zero_all[0] = SEC1_UNCOMPRESSED_POINT_TAG;
    zero_all[0] = 0_u8;
    prop_oneof![Just(bad_tag_02), Just(zero_x), Just(zero_y), Just(zero_all),].boxed()
}

pub(super) const fn mismatched_algebra_code(expected: EnvelopeAlgebraIdentifier) -> u8 {
    match expected {
        EnvelopeAlgebraIdentifier::ModuleLweCat5 => {
            EnvelopeAlgebraIdentifier::ModuleLweCat3.wire_code()
        }
        EnvelopeAlgebraIdentifier::ElGamalBls12_381
        | EnvelopeAlgebraIdentifier::ElGamalBn254
        | EnvelopeAlgebraIdentifier::DualModuleLweBls12_381
        | EnvelopeAlgebraIdentifier::MlKem1024Pairwise
        | EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise
        | EnvelopeAlgebraIdentifier::ModuleLweCat3 => {
            EnvelopeAlgebraIdentifier::ModuleLweCat5.wire_code()
        }
    }
}

fn zero_out_field_bytes(field: &mut FieldValue) {
    if let FieldValue::Bytes32(arr) = field {
        arr.fill(0);
    } else if let FieldValue::Bytes(vec) = field {
        vec.fill(0);
    }
}

fn public_key_valid_fields(form_descriptor: EnvelopePublicKeyFormDescriptor) -> Vec<FieldValue> {
    let alg_code = form_descriptor.envelope_algebra().wire_code();
    match form_descriptor {
        EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient
        | EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient => vec![
            FieldValue::Uint8(alg_code),
            FieldValue::Bytes64(NON_ZERO_BYTES64),
            FieldValue::Bytes32([DEFAULT_MATRIX_SEED_B_BYTE; MLWE_MATRIX_SEED_B_BYTES]),
            FieldValue::Bytes(vec![
                DEFAULT_PUBLIC_VECTOR_TB_BYTE;
                MIN_MLWE_PUBLIC_VECTOR_TB_BYTES
            ]),
        ],
        EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient => vec![
            FieldValue::Uint8(alg_code),
            FieldValue::Bytes64(NON_ZERO_BYTES64),
            FieldValue::Bytes(canonical_eip2537_g1_bytes(DEFAULT_BLS_PK1_G1_BYTE).to_vec()),
            FieldValue::Bytes(canonical_eip2537_g2_bytes(DEFAULT_BLS_PK2_G2_BYTE).to_vec()),
        ],
        EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient => vec![
            FieldValue::Uint8(alg_code),
            FieldValue::Bytes64(NON_ZERO_BYTES64),
            FieldValue::Bytes(vec![DEFAULT_BN_PK1_G1_BYTE; BN254_EIP196_G1_BYTES]),
            FieldValue::Bytes(vec![DEFAULT_BN_PK2_G2_BYTE; BN254_EIP197_G2_BYTES]),
        ],
        EnvelopePublicKeyFormDescriptor::AlternativeDDualRecipient => vec![
            FieldValue::Uint8(alg_code),
            FieldValue::Bytes64(NON_ZERO_BYTES64),
            FieldValue::Bytes32([DEFAULT_MATRIX_SEED_B_BYTE; MLWE_MATRIX_SEED_B_BYTES]),
            FieldValue::Bytes(vec![
                DEFAULT_PUBLIC_VECTOR_TB_BYTE;
                MIN_MLWE_PUBLIC_VECTOR_TB_BYTES
            ]),
            FieldValue::Bytes(canonical_eip2537_g1_bytes(DEFAULT_BLS_PK1_G1_BYTE).to_vec()),
            FieldValue::Bytes(canonical_eip2537_g2_bytes(DEFAULT_BLS_PK2_G2_BYTE).to_vec()),
        ],
        EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral => vec![
            FieldValue::Uint8(alg_code),
            FieldValue::Uint16(SignatureSchemeId::MlDsa87.wire_code()),
            FieldValue::Bytes64([DEFAULT_READER_PQ_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES]),
            FieldValue::Bytes(canonical_fips203_ek_bytes(
                DEFAULT_FIPS203_COEFF,
                DEFAULT_FIPS203_RHO_SEED_BYTE,
            )),
        ],
        EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral => vec![
            FieldValue::Uint8(alg_code),
            FieldValue::Uint16(SignatureSchemeId::MlDsa87.wire_code()),
            FieldValue::Bytes64([DEFAULT_READER_PQ_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES]),
            FieldValue::Bytes(canonical_fips203_ek_bytes(
                DEFAULT_FIPS203_COEFF,
                DEFAULT_FIPS203_RHO_SEED_BYTE,
            )),
            FieldValue::Bytes(canonical_p384_sec1_uncompressed_bytes(
                DEFAULT_P384_COORD_X_BYTE,
                DEFAULT_P384_COORD_Y_BYTE,
            )),
        ],
    }
}

/// Shrinking malformed-encoding `proptest` generator for [`EnvelopePublicKeyProduct`] under `form_descriptor`.
pub fn arb_malformed_envelope_public_key_product(
    form_descriptor: EnvelopePublicKeyFormDescriptor,
) -> EnvelopePublicKeyProductStrategy {
    let schema = form_descriptor
        .schema()
        .expect("EnvelopePublicKeyFormDescriptor::schema succeeds");
    let seed =
        build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
            form_descriptor: Some(form_descriptor),
            view: None,
        });
    let canonical_abi_bytes = seed.encoding[ENCODING_VERSION_TAG_BYTES..].to_vec();
    let base_fields = public_key_valid_fields(form_descriptor);
    let mut unknown_alg = base_fields.clone();
    unknown_alg[0] = FieldValue::Uint8(0_u8);
    let mut wrong_alg = base_fields.clone();
    wrong_alg[0] = FieldValue::Uint8(mismatched_algebra_code(form_descriptor.envelope_algebra()));

    let mut arms: Vec<RawBytesStrategy> = vec![
        Just(Vec::new()).boxed(),
        unsupported_version_bytes_strategy(canonical_abi_bytes.clone()),
        v1_prefixed_evm_wire_corruption_strategy(schema.clone(), canonical_abi_bytes),
        Just(encode_versioned_raw_evm_frame(&schema, unknown_alg)).boxed(),
        Just(encode_versioned_raw_evm_frame(&schema, wrong_alg)).boxed(),
    ];

    if form_descriptor
        .envelope_algebra()
        .is_recipient_delivery_algebra()
    {
        let mut zero_suite = base_fields.clone();
        zero_suite[1] = FieldValue::Bytes64(ZERO_BYTES64);
        let mut zero_comp = base_fields.clone();
        zero_out_field_bytes(&mut zero_comp[2]);
        arms.push(Just(encode_versioned_raw_evm_frame(&schema, zero_suite)).boxed());
        arms.push(Just(encode_versioned_raw_evm_frame(&schema, zero_comp)).boxed());
    } else {
        let mut bad_scheme = base_fields.clone();
        bad_scheme[1] = FieldValue::Uint16(SignatureSchemeId::Ed25519.wire_code());
        let mut zero_anchor = base_fields.clone();
        zero_anchor[2] = FieldValue::Bytes64(ZERO_BYTES64);
        let mut zero_rho = base_fields.clone();
        if let FieldValue::Bytes(ek) = &mut zero_rho[3] {
            ek[FIPS203_ML_KEM_1024_POLY_VECTOR_BYTES..].fill(0);
        }
        arms.push(Just(encode_versioned_raw_evm_frame(&schema, bad_scheme)).boxed());
        arms.push(Just(encode_versioned_raw_evm_frame(&schema, zero_anchor)).boxed());
        arms.push(Just(encode_versioned_raw_evm_frame(&schema, zero_rho)).boxed());
        let schema_ek = schema.clone();
        let fields_ek = base_fields.clone();
        arms.push(
            non_canonical_fips203_ek_strategy()
                .prop_map(move |bad_ek| {
                    let mut f = fields_ek.clone();
                    f[3] = FieldValue::Bytes(bad_ek);
                    encode_versioned_raw_evm_frame(&schema_ek, f)
                })
                .boxed(),
        );
    }

    match form_descriptor {
        EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient
        | EnvelopePublicKeyFormDescriptor::AlternativeDDualRecipient => {
            let pk1_idx =
                if form_descriptor == EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient {
                    2_usize
                } else {
                    4_usize
                };
            let schema_pad = schema.clone();
            let fields_pad = base_fields.clone();
            arms.push(
                non_canonical_eip2537_vec(
                    canonical_eip2537_g1_bytes(DEFAULT_BLS_PK1_G1_BYTE).to_vec(),
                )
                .prop_map(move |dirty_g1| {
                    let mut f = fields_pad.clone();
                    f[pk1_idx] = FieldValue::Bytes(dirty_g1);
                    encode_versioned_raw_evm_frame(&schema_pad, f)
                })
                .boxed(),
            );
        }
        EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient
        | EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient
        | EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient
        | EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral
        | EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral => {}
    }

    if form_descriptor == EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral {
        let schema_p384 = schema;
        let fields_p384 = base_fields;
        arms.push(
            malformed_p384_sec1_strategy()
                .prop_map(move |bad_p384| {
                    let mut f = fields_p384.clone();
                    f[4] = FieldValue::Bytes(bad_p384);
                    encode_versioned_raw_evm_frame(&schema_p384, f)
                })
                .boxed(),
        );
    }

    Union::new(arms)
        .prop_map(move |encoding| EnvelopePublicKeyProduct {
            form_descriptor,
            encoding,
        })
        .boxed()
}

fn secret_key_valid_fields(form_descriptor: EnvelopeSecretKeyFormDescriptor) -> Vec<FieldValue> {
    let alg_code = form_descriptor.envelope_algebra().wire_code();
    match form_descriptor {
        EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient
        | EnvelopeSecretKeyFormDescriptor::ModuleLweCat3Recipient => vec![
            FieldValue::Uint8(alg_code),
            FieldValue::Bytes64(NON_ZERO_BYTES64),
            FieldValue::Bytes(vec![
                DEFAULT_MLWE_SHORT_SECRET_BYTE;
                MIN_MLWE_SECRET_KEY_BYTES
            ]),
        ],
        EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient
        | EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient => vec![
            FieldValue::Uint8(alg_code),
            FieldValue::Bytes64(NON_ZERO_BYTES64),
            FieldValue::Bytes32([DEFAULT_ELGAMAL_SCALAR_X_BYTE; PAIRING_SCALAR_BYTES]),
            FieldValue::Bytes32([DEFAULT_ELGAMAL_SCALAR_Y_BYTE; PAIRING_SCALAR_BYTES]),
        ],
        EnvelopeSecretKeyFormDescriptor::AlternativeDDualRecipient => vec![
            FieldValue::Uint8(alg_code),
            FieldValue::Bytes64(NON_ZERO_BYTES64),
            FieldValue::Bytes(vec![
                DEFAULT_MLWE_SHORT_SECRET_BYTE;
                MIN_MLWE_SECRET_KEY_BYTES
            ]),
            FieldValue::Bytes32([DEFAULT_ELGAMAL_SCALAR_X_BYTE; PAIRING_SCALAR_BYTES]),
            FieldValue::Bytes32([DEFAULT_ELGAMAL_SCALAR_Y_BYTE; PAIRING_SCALAR_BYTES]),
        ],
        EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral => vec![
            FieldValue::Uint8(alg_code),
            FieldValue::Uint16(SignatureSchemeId::MlDsa87.wire_code()),
            FieldValue::Bytes64([DEFAULT_READER_PQ_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES]),
            FieldValue::Bytes(vec![
                DEFAULT_MLKEM_DK_BYTE;
                FIPS203_ML_KEM_1024_DECAPSULATION_KEY_BYTES
            ]),
        ],
        EnvelopeSecretKeyFormDescriptor::MlKem1024P384PairwiseEphemeral => vec![
            FieldValue::Uint8(alg_code),
            FieldValue::Uint16(SignatureSchemeId::MlDsa87.wire_code()),
            FieldValue::Bytes64([DEFAULT_READER_PQ_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES]),
            FieldValue::Bytes(vec![
                DEFAULT_MLKEM_DK_BYTE;
                FIPS203_ML_KEM_1024_DECAPSULATION_KEY_BYTES
            ]),
            FieldValue::Bytes(vec![DEFAULT_P384_SCALAR_BYTE; P384_SECRET_SCALAR_BYTES]),
        ],
    }
}

/// Shrinking malformed-encoding `proptest` generator for [`EnvelopeSecretKeyProduct`] under `form_descriptor`.
pub fn arb_malformed_envelope_secret_key_product(
    form_descriptor: EnvelopeSecretKeyFormDescriptor,
) -> EnvelopeSecretKeyProductStrategy {
    let schema = form_descriptor
        .schema()
        .expect("EnvelopeSecretKeyFormDescriptor::schema succeeds");
    let seed =
        build_envelope_secret_key_product(EnvelopeSecretKeyProductConstructorParamsOverrides {
            form_descriptor: Some(form_descriptor),
            view: None,
        });
    let canonical_bytes = seed.encoding.expose_secret_bytes().to_vec();
    let canonical_abi_bytes = canonical_bytes[ENCODING_VERSION_TAG_BYTES..].to_vec();
    let expected_kind = form_descriptor.secret_material_kind();
    let wrong_kind = if expected_kind == SecretMaterialKind::RecipientEnvelopeSecret {
        SecretMaterialKind::EphemeralPairingSecret
    } else {
        SecretMaterialKind::RecipientEnvelopeSecret
    };

    let base_fields = secret_key_valid_fields(form_descriptor);
    let mut unknown_alg = base_fields.clone();
    unknown_alg[0] = FieldValue::Uint8(0_u8);
    let mut wrong_alg = base_fields.clone();
    wrong_alg[0] = FieldValue::Uint8(mismatched_algebra_code(form_descriptor.envelope_algebra()));

    let mut wire_arms: Vec<RawBytesStrategy> = vec![
        unsupported_version_bytes_strategy(canonical_abi_bytes.clone()),
        v1_prefixed_evm_wire_corruption_strategy(schema.clone(), canonical_abi_bytes),
        Just(encode_versioned_raw_evm_frame(&schema, unknown_alg)).boxed(),
        Just(encode_versioned_raw_evm_frame(&schema, wrong_alg)).boxed(),
    ];

    if form_descriptor
        .envelope_algebra()
        .is_recipient_delivery_algebra()
    {
        let mut zero_suite = base_fields.clone();
        zero_suite[1] = FieldValue::Bytes64(ZERO_BYTES64);
        let mut zero_secret = base_fields.clone();
        zero_out_field_bytes(&mut zero_secret[2]);
        wire_arms.push(Just(encode_versioned_raw_evm_frame(&schema, zero_suite)).boxed());
        wire_arms.push(Just(encode_versioned_raw_evm_frame(&schema, zero_secret)).boxed());
    } else {
        let mut zero_anchor = base_fields.clone();
        zero_anchor[2] = FieldValue::Bytes64(ZERO_BYTES64);
        let mut zero_dk = base_fields.clone();
        if let FieldValue::Bytes(dk) = &mut zero_dk[3] {
            dk.fill(0);
        }
        wire_arms.push(Just(encode_versioned_raw_evm_frame(&schema, zero_anchor)).boxed());
        wire_arms.push(Just(encode_versioned_raw_evm_frame(&schema, zero_dk)).boxed());
    }

    match form_descriptor {
        EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient
        | EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient
        | EnvelopeSecretKeyFormDescriptor::AlternativeDDualRecipient => {
            let x_idx =
                if form_descriptor == EnvelopeSecretKeyFormDescriptor::AlternativeDDualRecipient {
                    3_usize
                } else {
                    2_usize
                };
            let mut dup_scalars = base_fields;
            dup_scalars[x_idx + 1] =
                FieldValue::Bytes32([DEFAULT_ELGAMAL_SCALAR_X_BYTE; PAIRING_SCALAR_BYTES]);
            wire_arms.push(Just(encode_versioned_raw_evm_frame(&schema, dup_scalars)).boxed());
        }
        EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient
        | EnvelopeSecretKeyFormDescriptor::ModuleLweCat3Recipient
        | EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral
        | EnvelopeSecretKeyFormDescriptor::MlKem1024P384PairwiseEphemeral => {}
    }

    let wire_corrupted = Union::new(wire_arms)
        .prop_map(move |bytes| EnvelopeSecretKeyProduct {
            form_descriptor,
            encoding: wrap_raw_secret_bytes(expected_kind, bytes),
        })
        .boxed();
    let wrong_material = Just(EnvelopeSecretKeyProduct {
        form_descriptor,
        encoding: wrap_raw_secret_bytes(wrong_kind, canonical_bytes),
    })
    .boxed();

    Union::new(vec![wire_corrupted, wrong_material]).boxed()
}
