//! Shrinking malformed-encoding `proptest` generator [`arb_malformed_delivery_statement_product`] composing empty encodings, unsupported `DeliveryStatementsEncodingVersion` tags, `V1`-prefixed `arb_malformed_evm_abi_bytes` from [`canonical_codec::evm_abi`], unsupported `EnvelopeFormsEncodingVersion` sub-frame tags, and header, category, scope, width, transition, and embedded sub-frame corruptions wrapped under valid [`DeliveryStatementFormDescriptor`] values.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use canonical_codec::evm_abi::{
    EvmAbiCodec, EvmAbiCodecConstructorParams, MalformedEvmAbiStrategyParamsOverrides,
    arb_malformed_evm_abi_bytes, build_malformed_evm_abi_strategy_params,
};
use canonical_codec::field_frame::{
    DecodeFrameParams, DecodeFramePayload, EncodeFrameParams, EncodeFramePayload, FieldFrame,
    FieldFrameConstructorParams, FieldFrameSchema, FieldValue, ICanonicalWordCodec,
};
use proptest::prelude::{Just, Strategy};
use proptest::strategy::Union;

use crate::credential_forms::{CredentialForm, IdentityScope};
use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ENCODING_VERSION_TAG_BYTES, EntitlementIdFormDescriptor,
    PrincipalIdFormDescriptor,
};
use crate::envelope_and_pop_forms::EnvelopeFormsEncodingVersion;
use crate::key_commitment::SignatureSchemeId;

use super::interface::{
    DeliveryPurpose, DeliveryStatementFormDescriptor, DeliveryStatementVersion,
    DeliveryStatementsEncodingVersion, RawBytesStrategy, VerifierForm,
};
use super::interface_error::DeliveryStatementProductStrategy;
use super::interface_products::DeliveryStatementProduct;
use super::mock::{DeliveryStatementConstructorParamsOverrides, build_delivery_statement_product};

pub(super) fn prepend_wire_version(version_code: u8, abi_bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ENCODING_VERSION_TAG_BYTES + abi_bytes.len());
    out.push(version_code);
    out.extend_from_slice(abi_bytes);
    out
}

pub(super) fn prepend_v1_tag(abi_bytes: Vec<u8>) -> Vec<u8> {
    prepend_wire_version(
        DeliveryStatementsEncodingVersion::V1.wire_code(),
        &abi_bytes,
    )
}

fn encode_raw_abi_fields(schema: &FieldFrameSchema, fields: Vec<FieldValue>) -> Vec<u8> {
    let frame = FieldFrame::try_new(FieldFrameConstructorParams { fields })
        .expect("corrupted test FieldFrame satisfies structural bounds");
    let codec = EvmAbiCodec::new(EvmAbiCodecConstructorParams);
    codec
        .encode_frame(
            EncodeFrameParams {
                schema: schema.clone(),
            },
            EncodeFramePayload { frame: &frame },
        )
        .expect("corrupted test FieldFrame encodes via EvmAbiCodec")
        .bytes
}

fn decode_raw_abi_fields(schema: &FieldFrameSchema, bytes: &[u8]) -> Vec<FieldValue> {
    let codec = EvmAbiCodec::new(EvmAbiCodecConstructorParams);
    codec
        .decode_frame(
            DecodeFrameParams {
                schema: schema.clone(),
            },
            DecodeFramePayload { bytes },
        )
        .expect("seed canonical ABI frame decodes via EvmAbiCodec")
        .frame
        .fields()
        .to_vec()
}

pub(super) fn encode_raw_v1_evm_fields(
    schema: &FieldFrameSchema,
    fields: Vec<FieldValue>,
) -> Vec<u8> {
    prepend_v1_tag(encode_raw_abi_fields(schema, fields))
}

pub(super) fn decode_raw_v1_evm_fields(
    schema: &FieldFrameSchema,
    versioned_bytes: &[u8],
) -> Vec<FieldValue> {
    assert_eq!(
        versioned_bytes.first().copied(),
        Some(DeliveryStatementsEncodingVersion::V1.wire_code()),
        "seed product encoding must carry V1 leading wire tag"
    );
    decode_raw_abi_fields(schema, &versioned_bytes[ENCODING_VERSION_TAG_BYTES..])
}

pub(super) fn encode_raw_subframe_v1_evm_fields(
    schema: &FieldFrameSchema,
    fields: Vec<FieldValue>,
) -> Vec<u8> {
    let abi_bytes = encode_raw_abi_fields(schema, fields);
    prepend_wire_version(EnvelopeFormsEncodingVersion::V1.wire_code(), &abi_bytes)
}

pub(super) fn decode_raw_subframe_v1_evm_fields(
    schema: &FieldFrameSchema,
    versioned_subframe: &[u8],
) -> Vec<FieldValue> {
    assert_eq!(
        versioned_subframe.first().copied(),
        Some(EnvelopeFormsEncodingVersion::V1.wire_code()),
        "seed embedded sub-frame must carry EnvelopeFormsEncodingVersion::V1 leading wire tag"
    );
    decode_raw_abi_fields(schema, &versioned_subframe[ENCODING_VERSION_TAG_BYTES..])
}

struct FieldMutation {
    index: usize,
    value: FieldValue,
}

fn build_header_and_zero_corruption_arms(
    form: DeliveryStatementFormDescriptor,
    schema: &FieldFrameSchema,
    base_fields: &[FieldValue],
) -> Vec<RawBytesStrategy> {
    let mut arms: Vec<RawBytesStrategy> = Vec::new();

    let wrong_version = match form.statement_version() {
        DeliveryStatementVersion::ChainedSchnorr => DeliveryStatementVersion::UnchainedLnp22,
        DeliveryStatementVersion::UnchainedLnp22
        | DeliveryStatementVersion::AlternativeDConjunctive => {
            DeliveryStatementVersion::ChainedSchnorr
        }
    };
    let wrong_verifier = match form.verifier_form() {
        VerifierForm::SchnorrG2Direct => VerifierForm::SchnorrBn254G2FirstMessage,
        VerifierForm::SchnorrBn254G2FirstMessage => VerifierForm::SchnorrG2Direct,
        VerifierForm::Lnp22VeCat5RegimeB => VerifierForm::Lnp22VeCat3RegimeB,
        VerifierForm::Lnp22VeCat5RegimeA => VerifierForm::Lnp22VeCat3RegimeA,
        VerifierForm::Lnp22VeCat3RegimeB => VerifierForm::Lnp22VeCat5RegimeB,
        VerifierForm::Lnp22VeCat3RegimeA => VerifierForm::Lnp22VeCat5RegimeA,
        VerifierForm::AlternativeDConjunctiveRegimeB => {
            VerifierForm::AlternativeDConjunctiveRegimeA
        }
        VerifierForm::AlternativeDConjunctiveRegimeA => {
            VerifierForm::AlternativeDConjunctiveRegimeB
        }
    };
    let wrong_cf = match form.credential_form() {
        CredentialForm::C12MpCat5Asset => CredentialForm::C12MpCat3Asset,
        CredentialForm::C12MpCat3Asset => CredentialForm::C12MpCat5Asset,
        CredentialForm::BonehBoyenBls12_381Asset => CredentialForm::BonehBoyenBls12_381Entitlement,
        CredentialForm::BonehBoyenBls12_381Entitlement => CredentialForm::BonehBoyenBls12_381Asset,
        CredentialForm::BonehBoyenBn254Asset => CredentialForm::BonehBoyenBn254Entitlement,
        CredentialForm::BonehBoyenBn254Entitlement => CredentialForm::BonehBoyenBn254Asset,
        CredentialForm::AlternativeDDualEntitlement => CredentialForm::C12MpCat5Asset,
    };
    let wrong_scope = match form.identity_scope() {
        IdentityScope::Asset => IdentityScope::Entitlement,
        IdentityScope::Entitlement => IdentityScope::Asset,
    };

    let header_mutations: [FieldMutation; 12] = [
        FieldMutation {
            index: 0,
            value: FieldValue::Uint16(0),
        },
        FieldMutation {
            index: 0,
            value: FieldValue::Uint16(wrong_version.wire_code()),
        },
        FieldMutation {
            index: 1,
            value: FieldValue::Uint8(0),
        },
        FieldMutation {
            index: 1,
            value: FieldValue::Uint8(wrong_verifier.wire_code()),
        },
        FieldMutation {
            index: 2,
            value: FieldValue::Uint8(wrong_cf.wire_code()),
        },
        FieldMutation {
            index: 3,
            value: FieldValue::Uint8(wrong_scope.wire_code()),
        },
        FieldMutation {
            index: 4,
            value: FieldValue::Uint16(0),
        },
        FieldMutation {
            index: 7,
            value: FieldValue::Uint8(99),
        },
        FieldMutation {
            index: 9,
            value: FieldValue::Uint8(99),
        },
        FieldMutation {
            index: 12,
            value: FieldValue::Uint8(99),
        },
        FieldMutation {
            index: 12,
            value: FieldValue::Uint8(EntitlementIdFormDescriptor::ProtocolBytes64.wire_code()),
        },
        FieldMutation {
            index: 19,
            value: FieldValue::Uint16(SignatureSchemeId::Secp256k1.wire_code()),
        },
    ];

    for mutation in header_mutations {
        let mut mutated = base_fields.to_vec();
        mutated[mutation.index] = mutation.value;
        arms.push(Just(encode_raw_v1_evm_fields(schema, mutated)).boxed());
    }

    for purpose in DeliveryPurpose::ALL {
        if !form.admits_purpose(purpose) {
            let mut mutated = base_fields.to_vec();
            mutated[4] = FieldValue::Uint16(purpose.wire_code());
            arms.push(Just(encode_raw_v1_evm_fields(schema, mutated)).boxed());
        }
    }

    let zero_mutations: [FieldMutation; 6] = [
        FieldMutation {
            index: 5,
            value: FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]),
        },
        FieldMutation {
            index: 6,
            value: FieldValue::Uint64(0),
        },
        FieldMutation {
            index: 10,
            value: FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]),
        },
        FieldMutation {
            index: 11,
            value: FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]),
        },
        FieldMutation {
            index: 20,
            value: FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]),
        },
        FieldMutation {
            index: 21,
            value: FieldValue::Uint64(0),
        },
    ];
    for mutation in zero_mutations {
        let mut mutated = base_fields.to_vec();
        mutated[mutation.index] = mutation.value;
        arms.push(Just(encode_raw_v1_evm_fields(schema, mutated)).boxed());
    }

    if form.carries_shared_t3_context_digest() {
        let mut mutated = base_fields.to_vec();
        mutated[22] = FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]);
        arms.push(Just(encode_raw_v1_evm_fields(schema, mutated)).boxed());
    }

    if form.chains_previous_envelope() {
        let prev_digest_idx = if form.carries_shared_t3_context_digest() {
            25
        } else {
            24
        };
        let mut mutated = base_fields.to_vec();
        mutated[prev_digest_idx] = FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]);
        arms.push(Just(encode_raw_v1_evm_fields(schema, mutated)).boxed());
    }

    arms
}

fn build_width_transition_and_subframe_arms(
    form: DeliveryStatementFormDescriptor,
    schema: &FieldFrameSchema,
    base_fields: &[FieldValue],
) -> Vec<RawBytesStrategy> {
    let mut arms: Vec<RawBytesStrategy> = Vec::new();

    // Interior 21..=63-byte principal slice.
    let principal_schema = schema.clone();
    let principal_base = base_fields.to_vec();
    arms.push(
        (21_usize..=63_usize)
            .prop_map(move |bad_len| {
                let mut mutated = principal_base.clone();
                mutated[8] = FieldValue::Bytes(vec![0x31_u8; bad_len]);
                encode_raw_v1_evm_fields(&principal_schema, mutated)
            })
            .boxed(),
    );

    // Interior 33..=63-byte entitlement slice.
    let ent_schema = schema.clone();
    let ent_base = base_fields.to_vec();
    arms.push(
        (33_usize..=63_usize)
            .prop_map(move |bad_len| {
                let mut mutated = ent_base.clone();
                mutated[13] = FieldValue::Bytes(vec![0x41_u8; bad_len]);
                encode_raw_v1_evm_fields(&ent_schema, mutated)
            })
            .boxed(),
    );

    // Invalid interval progression (old=4, new=9).
    let mut bad_interval = base_fields.to_vec();
    bad_interval[15] = FieldValue::Uint64(4);
    bad_interval[16] = FieldValue::Uint64(9);
    arms.push(Just(encode_raw_v1_evm_fields(schema, bad_interval)).boxed());

    // Invalid entitlement relation: distinct entitlements on non-Grant default purpose.
    let mut bad_ent_rel = base_fields.to_vec();
    bad_ent_rel[13] = FieldValue::Bytes(vec![0x41_u8; 32]);
    bad_ent_rel[14] = FieldValue::Bytes(vec![0x42_u8; 32]);
    arms.push(Just(encode_raw_v1_evm_fields(schema, bad_ent_rel)).boxed());

    // Self-transfer principal on Resale/Transfer forms.
    if form.admits_purpose(DeliveryPurpose::Resale) {
        let mut self_transfer = base_fields.to_vec();
        self_transfer[4] = FieldValue::Uint16(DeliveryPurpose::Resale.wire_code());
        self_transfer[15] = FieldValue::Uint64(0);
        self_transfer[16] = FieldValue::Uint64(1);
        self_transfer[17] = FieldValue::Bytes(vec![0x39_u8; 20]);
        self_transfer[18] = FieldValue::Bytes(vec![0x39_u8; 20]);
        arms.push(Just(encode_raw_v1_evm_fields(schema, self_transfer)).boxed());
    }

    // Mismatched PrincipalId form code (ProtocolBytes64 code with 20-byte slice).
    let mut bad_principal_width = base_fields.to_vec();
    bad_principal_width[7] =
        FieldValue::Uint8(PrincipalIdFormDescriptor::ProtocolBytes64.wire_code());
    bad_principal_width[12] =
        FieldValue::Uint8(EntitlementIdFormDescriptor::ProtocolBytes64.wire_code());
    arms.push(Just(encode_raw_v1_evm_fields(schema, bad_principal_width)).boxed());

    // Embedded sub-frame corruptions: unsupported EnvelopeFormsEncodingVersion (0 and 2..=u8::MAX), non-canonical algebra wire tag, mismatched suite_id, mismatched parameter_set_digest, and replayed E_o == E_n.
    let pk_idx = if form.carries_shared_t3_context_digest() {
        23
    } else {
        22
    };
    let new_env_idx = base_fields.len() - 1;

    if let FieldValue::Bytes(pk_bytes) = &base_fields[pk_idx] {
        let mut zero_ver_pk = pk_bytes.clone();
        zero_ver_pk[0] = 0_u8;
        let mut mutated_zero_ver = base_fields.to_vec();
        mutated_zero_ver[pk_idx] = FieldValue::Bytes(zero_ver_pk);
        arms.push(Just(encode_raw_v1_evm_fields(schema, mutated_zero_ver)).boxed());

        let pk_ver_schema = schema.clone();
        let pk_ver_base = base_fields.to_vec();
        let pk_ver_seed = pk_bytes.clone();
        arms.push(
            (2_u8..=u8::MAX)
                .prop_map(move |bad_ver| {
                    let mut bad_pk = pk_ver_seed.clone();
                    bad_pk[0] = bad_ver;
                    let mut mutated = pk_ver_base.clone();
                    mutated[pk_idx] = FieldValue::Bytes(bad_pk);
                    encode_raw_v1_evm_fields(&pk_ver_schema, mutated)
                })
                .boxed(),
        );

        let pk_schema = form
            .recipient_public_key_form()
            .schema()
            .expect("recipient public-key schema succeeds");
        let mut non_canonical_pk_fields = decode_raw_subframe_v1_evm_fields(&pk_schema, pk_bytes);
        non_canonical_pk_fields[0] = FieldValue::Uint8(0xFE);
        let mut mutated_non_canonical = base_fields.to_vec();
        mutated_non_canonical[pk_idx] = FieldValue::Bytes(encode_raw_subframe_v1_evm_fields(
            &pk_schema,
            non_canonical_pk_fields,
        ));
        arms.push(Just(encode_raw_v1_evm_fields(schema, mutated_non_canonical)).boxed());

        let mut pk_fields = decode_raw_subframe_v1_evm_fields(&pk_schema, pk_bytes);
        pk_fields[1] = FieldValue::Bytes64([0xEE_u8; BYTES64_IDENTIFIER_BYTES]);
        let mut suite_mismatch = base_fields.to_vec();
        suite_mismatch[pk_idx] =
            FieldValue::Bytes(encode_raw_subframe_v1_evm_fields(&pk_schema, pk_fields));
        arms.push(Just(encode_raw_v1_evm_fields(schema, suite_mismatch)).boxed());
    }

    if let FieldValue::Bytes(env_bytes) = &base_fields[new_env_idx] {
        let mut zero_ver_env = env_bytes.clone();
        zero_ver_env[0] = 0_u8;
        let mut mutated_zero_env_ver = base_fields.to_vec();
        mutated_zero_env_ver[new_env_idx] = FieldValue::Bytes(zero_ver_env);
        arms.push(Just(encode_raw_v1_evm_fields(schema, mutated_zero_env_ver)).boxed());

        let env_ver_schema = schema.clone();
        let env_ver_base = base_fields.to_vec();
        let env_ver_seed = env_bytes.clone();
        arms.push(
            (2_u8..=u8::MAX)
                .prop_map(move |bad_ver| {
                    let mut bad_env = env_ver_seed.clone();
                    bad_env[0] = bad_ver;
                    let mut mutated = env_ver_base.clone();
                    mutated[new_env_idx] = FieldValue::Bytes(bad_env);
                    encode_raw_v1_evm_fields(&env_ver_schema, mutated)
                })
                .boxed(),
        );

        let env_schema = form
            .envelope_form()
            .schema()
            .expect("recipient envelope schema succeeds");
        let mut env_fields = decode_raw_subframe_v1_evm_fields(&env_schema, env_bytes);
        env_fields[2] = FieldValue::Bytes64([0xEF_u8; BYTES64_IDENTIFIER_BYTES]);
        let mut digest_mismatch = base_fields.to_vec();
        digest_mismatch[new_env_idx] =
            FieldValue::Bytes(encode_raw_subframe_v1_evm_fields(&env_schema, env_fields));
        arms.push(Just(encode_raw_v1_evm_fields(schema, digest_mismatch)).boxed());
    }

    if form.chains_previous_envelope() {
        let prev_env_idx = new_env_idx - 1;
        let mut unchanged_env = base_fields.to_vec();
        unchanged_env[prev_env_idx] = unchanged_env[new_env_idx].clone();
        arms.push(Just(encode_raw_v1_evm_fields(schema, unchanged_env)).boxed());
    }

    arms
}

/// Shrinking malformed-encoding `proptest` generator for [`DeliveryStatementProduct`] under `form_descriptor`.
pub fn arb_malformed_delivery_statement_product(
    form_descriptor: DeliveryStatementFormDescriptor,
) -> DeliveryStatementProductStrategy {
    let schema = form_descriptor
        .schema()
        .expect("DeliveryStatementFormDescriptor::schema succeeds");
    let seed_product =
        build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(form_descriptor),
            view: None,
        });
    let base_fields = decode_raw_v1_evm_fields(&schema, &seed_product.encoding);
    let seed_abi = seed_product.encoding[ENCODING_VERSION_TAG_BYTES..].to_vec();
    let seed_abi_for_high_ver = seed_abi.clone();

    let mut arms: Vec<RawBytesStrategy> = vec![
        Just(Vec::new()).boxed(),
        Just(prepend_wire_version(0_u8, &seed_abi)).boxed(),
        (2_u8..=u8::MAX)
            .prop_map(move |bad_ver| prepend_wire_version(bad_ver, &seed_abi_for_high_ver))
            .boxed(),
        Just(vec![DeliveryStatementsEncodingVersion::V1.wire_code()]).boxed(),
        arb_malformed_evm_abi_bytes(build_malformed_evm_abi_strategy_params(
            MalformedEvmAbiStrategyParamsOverrides {
                schema: Some(schema.clone()),
                canonical_bytes: Some(seed_abi),
            },
        ))
        .prop_map(prepend_v1_tag)
        .boxed(),
    ];
    arms.extend(build_header_and_zero_corruption_arms(
        form_descriptor,
        &schema,
        &base_fields,
    ));
    arms.extend(build_width_transition_and_subframe_arms(
        form_descriptor,
        &schema,
        &base_fields,
    ));

    Union::new(arms)
        .prop_map(move |encoding| DeliveryStatementProduct {
            form_descriptor,
            encoding,
        })
        .boxed()
}
