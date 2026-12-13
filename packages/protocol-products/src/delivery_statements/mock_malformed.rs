//! Shrinking malformed-encoding `proptest` generator [`arb_malformed_delivery_statement_product`] composing `arb_malformed_evm_abi_bytes` from [`canonical_codec::evm_abi`] with header, scope, width, transition, and embedded sub-frame corruptions wrapped under valid [`DeliveryStatementFormDescriptor`] values.

#![allow(clippy::expect_used)]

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
    BYTES64_IDENTIFIER_BYTES, EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use crate::key_commitment::SignatureSchemeId;

use super::interface::{
    DeliveryPurpose, DeliveryStatementFormDescriptor, DeliveryStatementVersion, RawBytesStrategy,
    VerifierForm,
};
use super::interface_error::DeliveryStatementProductStrategy;
use super::interface_products::DeliveryStatementProduct;
use super::mock::{DeliveryStatementConstructorParamsOverrides, build_delivery_statement_product};

pub(super) fn encode_raw_evm_fields(schema: &FieldFrameSchema, fields: Vec<FieldValue>) -> Vec<u8> {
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

pub(super) fn decode_raw_evm_fields(schema: &FieldFrameSchema, bytes: &[u8]) -> Vec<FieldValue> {
    let codec = EvmAbiCodec::new(EvmAbiCodecConstructorParams);
    codec
        .decode_frame(
            DecodeFrameParams {
                schema: schema.clone(),
            },
            DecodeFramePayload { bytes },
        )
        .expect("seed canonical encoding decodes via EvmAbiCodec")
        .frame
        .fields()
        .to_vec()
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
        _ => DeliveryStatementVersion::ChainedSchnorr,
    };
    let wrong_verifier = match form.verifier_form() {
        VerifierForm::SchnorrG2Direct => VerifierForm::SchnorrBn254G2FirstMessage,
        _ => VerifierForm::SchnorrG2Direct,
    };
    let wrong_cf = match form.credential_form() {
        CredentialForm::C12MpAsset => CredentialForm::BonehBoyenBls12_381Asset,
        _ => CredentialForm::C12MpAsset,
    };
    let wrong_scope = match form.identity_scope() {
        IdentityScope::AssetScope => IdentityScope::EntitlementScope,
        IdentityScope::EntitlementScope => IdentityScope::AssetScope,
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
        arms.push(Just(encode_raw_evm_fields(schema, mutated)).boxed());
    }

    for purpose in DeliveryPurpose::ALL {
        if !form.admits_purpose(purpose) {
            let mut mutated = base_fields.to_vec();
            mutated[4] = FieldValue::Uint16(purpose.wire_code());
            arms.push(Just(encode_raw_evm_fields(schema, mutated)).boxed());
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
        arms.push(Just(encode_raw_evm_fields(schema, mutated)).boxed());
    }

    if form.carries_shared_t3_context_digest() {
        let mut mutated = base_fields.to_vec();
        mutated[22] = FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]);
        arms.push(Just(encode_raw_evm_fields(schema, mutated)).boxed());
    }

    if form.chains_previous_envelope() {
        let prev_digest_idx = if form.carries_shared_t3_context_digest() {
            25
        } else {
            24
        };
        let mut mutated = base_fields.to_vec();
        mutated[prev_digest_idx] = FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]);
        arms.push(Just(encode_raw_evm_fields(schema, mutated)).boxed());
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
                encode_raw_evm_fields(&principal_schema, mutated)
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
                encode_raw_evm_fields(&ent_schema, mutated)
            })
            .boxed(),
    );

    // Invalid interval progression (old=4, new=9).
    let mut bad_interval = base_fields.to_vec();
    bad_interval[15] = FieldValue::Uint64(4);
    bad_interval[16] = FieldValue::Uint64(9);
    arms.push(Just(encode_raw_evm_fields(schema, bad_interval)).boxed());

    // Invalid entitlement relation: distinct entitlements on non-Grant default purpose.
    let mut bad_ent_rel = base_fields.to_vec();
    bad_ent_rel[13] = FieldValue::Bytes(vec![0x41_u8; 32]);
    bad_ent_rel[14] = FieldValue::Bytes(vec![0x42_u8; 32]);
    arms.push(Just(encode_raw_evm_fields(schema, bad_ent_rel)).boxed());

    // Self-transfer principal on Resale/Transfer forms.
    if form.admits_purpose(DeliveryPurpose::Resale) {
        let mut self_transfer = base_fields.to_vec();
        self_transfer[4] = FieldValue::Uint16(DeliveryPurpose::Resale.wire_code());
        self_transfer[15] = FieldValue::Uint64(0);
        self_transfer[16] = FieldValue::Uint64(1);
        self_transfer[17] = FieldValue::Bytes(vec![0x39_u8; 20]);
        self_transfer[18] = FieldValue::Bytes(vec![0x39_u8; 20]);
        arms.push(Just(encode_raw_evm_fields(schema, self_transfer)).boxed());
    }

    // Mismatched PrincipalId form code (ProtocolBytes64 code with 20-byte slice).
    let mut bad_principal_width = base_fields.to_vec();
    bad_principal_width[7] =
        FieldValue::Uint8(PrincipalIdFormDescriptor::ProtocolBytes64.wire_code());
    bad_principal_width[12] =
        FieldValue::Uint8(EntitlementIdFormDescriptor::ProtocolBytes64.wire_code());
    arms.push(Just(encode_raw_evm_fields(schema, bad_principal_width)).boxed());

    // Embedded sub-frame corruptions: non-canonical tag, mismatched suite_id, mismatched parameter_set_digest, and replayed E_o == E_n.
    let pk_idx = if form.carries_shared_t3_context_digest() {
        23
    } else {
        22
    };
    let new_env_idx = base_fields.len() - 1;

    if let FieldValue::Bytes(pk_bytes) = &base_fields[pk_idx] {
        let mut non_canonical_pk = pk_bytes.clone();
        non_canonical_pk[31] = 0xFE;
        let mut mutated = base_fields.to_vec();
        mutated[pk_idx] = FieldValue::Bytes(non_canonical_pk);
        arms.push(Just(encode_raw_evm_fields(schema, mutated)).boxed());

        let pk_schema = form
            .recipient_public_key_form()
            .schema()
            .expect("recipient public-key schema succeeds");
        let mut pk_fields = decode_raw_evm_fields(&pk_schema, pk_bytes);
        pk_fields[1] = FieldValue::Bytes64([0xEE_u8; BYTES64_IDENTIFIER_BYTES]);
        let mut suite_mismatch = base_fields.to_vec();
        suite_mismatch[pk_idx] = FieldValue::Bytes(encode_raw_evm_fields(&pk_schema, pk_fields));
        arms.push(Just(encode_raw_evm_fields(schema, suite_mismatch)).boxed());
    }

    if let FieldValue::Bytes(env_bytes) = &base_fields[new_env_idx] {
        let env_schema = form
            .envelope_form()
            .schema()
            .expect("recipient envelope schema succeeds");
        let mut env_fields = decode_raw_evm_fields(&env_schema, env_bytes);
        env_fields[2] = FieldValue::Bytes64([0xEF_u8; BYTES64_IDENTIFIER_BYTES]);
        let mut digest_mismatch = base_fields.to_vec();
        digest_mismatch[new_env_idx] =
            FieldValue::Bytes(encode_raw_evm_fields(&env_schema, env_fields));
        arms.push(Just(encode_raw_evm_fields(schema, digest_mismatch)).boxed());
    }

    if form.chains_previous_envelope() {
        let prev_env_idx = new_env_idx - 1;
        let mut unchanged_env = base_fields.to_vec();
        unchanged_env[prev_env_idx] = unchanged_env[new_env_idx].clone();
        arms.push(Just(encode_raw_evm_fields(schema, unchanged_env)).boxed());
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
    let base_fields = decode_raw_evm_fields(&schema, &seed_product.encoding);

    let mut arms: Vec<RawBytesStrategy> = Vec::new();
    arms.push(arb_malformed_evm_abi_bytes(
        build_malformed_evm_abi_strategy_params(MalformedEvmAbiStrategyParamsOverrides {
            schema: Some(schema.clone()),
            canonical_bytes: Some(seed_product.encoding),
        }),
    ));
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
