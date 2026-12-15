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
use proptest::prelude::{Just, Strategy};
use proptest::prop_oneof;
use proptest::strategy::Union;

use crate::deployment_identity::{BYTES64_IDENTIFIER_BYTES, ENCODING_VERSION_TAG_BYTES};

use super::interface::{
    HandshakeKeyCommitmentFormDescriptor, KeyCommitmentEncodingVersion, ML_DSA_87_PUBLIC_KEY_BYTES,
    ML_DSA_87_SIGNATURE_BYTES, PqKeyCommitmentFormDescriptor, RawEncodingStrategy,
    SignatureSchemeId,
};
use super::interface_error::{HandshakeKeyCommitmentStrategy, PqKeyCommitmentStrategy};
use super::interface_products::{HandshakeKeyCommitment, PqKeyCommitment};
use super::mock::{
    DEFAULT_HANDSHAKE_COMMITMENT_BYTE, DEFAULT_MLDSA87_PUBLIC_KEY_BYTE,
    DEFAULT_MLDSA87_SIGNATURE_BYTE, DEFAULT_PQ_NEW_COMMITMENT_BYTE,
    DEFAULT_PQ_PREVIOUS_COMMITMENT_BYTE, HandshakeKeyCommitmentConstructorParamsOverrides,
    PqKeyCommitmentConstructorParamsOverrides, build_handshake_key_commitment,
    build_pq_key_commitment,
};

pub(super) fn prepend_v1_tag(abi_bytes: Vec<u8>) -> Vec<u8> {
    let mut versioned =
        Vec::with_capacity(ENCODING_VERSION_TAG_BYTES.saturating_add(abi_bytes.len()));
    versioned.push(KeyCommitmentEncodingVersion::V1.wire_code());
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
) -> RawEncodingStrategy {
    let canonical_bytes = seed_versioned_bytes
        .get(ENCODING_VERSION_TAG_BYTES..)
        .unwrap_or_default()
        .to_vec();
    let canonical_for_bad_ver = canonical_bytes.clone();
    let bad_version_arm = prop_oneof![Just(0_u8), 2_u8..=u8::MAX].prop_map(move |bad_ver| {
        let mut out = Vec::with_capacity(
            ENCODING_VERSION_TAG_BYTES.saturating_add(canonical_for_bad_ver.len()),
        );
        out.push(bad_ver);
        out.extend_from_slice(&canonical_for_bad_ver);
        out
    });
    let abi_corrupt_arm = arb_malformed_evm_abi_bytes(MalformedEvmAbiStrategyParams {
        schema,
        canonical_bytes,
    })
    .prop_map(prepend_v1_tag);
    prop_oneof![Just(Vec::new()), bad_version_arm, abi_corrupt_arm].boxed()
}

/// Shrinking malformed-encoding `proptest` generator for [`HandshakeKeyCommitment`] under `form_descriptor`.
pub fn arb_malformed_handshake_key_commitment(
    form_descriptor: HandshakeKeyCommitmentFormDescriptor,
) -> HandshakeKeyCommitmentStrategy {
    let schema = form_descriptor
        .schema()
        .expect("HandshakeKeyCommitmentFormDescriptor::schema succeeds");
    let seed_product =
        build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(form_descriptor),
            view: None,
        });
    let valid_commitment = [DEFAULT_HANDSHAKE_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES];
    let mut arms: Vec<RawEncodingStrategy> = vec![evm_wire_corruption_strategy(
        schema.clone(),
        seed_product.encoding,
    )];

    let unknown_schema = schema.clone();
    arms.push(
        prop_oneof![Just(0_u16), 9_u16..=u16::MAX]
            .prop_map(move |bad_code| {
                encode_versioned_raw_evm_frame(
                    &unknown_schema,
                    vec![
                        FieldValue::Uint16(bad_code),
                        FieldValue::Bytes64(valid_commitment),
                    ],
                )
            })
            .boxed(),
    );

    let disallowed_schemes: Vec<SignatureSchemeId> = SignatureSchemeId::ALL
        .into_iter()
        .filter(|scheme| !form_descriptor.admits_scheme(*scheme))
        .collect();
    if !disallowed_schemes.is_empty() {
        let disallowed_schema = schema.clone();
        let count = disallowed_schemes.len();
        arms.push(
            (0_usize..count)
                .prop_map(move |idx| {
                    encode_versioned_raw_evm_frame(
                        &disallowed_schema,
                        vec![
                            FieldValue::Uint16(disallowed_schemes[idx].wire_code()),
                            FieldValue::Bytes64(valid_commitment),
                        ],
                    )
                })
                .boxed(),
        );
    }

    arms.push(
        Just(encode_versioned_raw_evm_frame(
            &schema,
            vec![
                FieldValue::Uint16(SignatureSchemeId::MlDsa87.wire_code()),
                FieldValue::Bytes64([0_u8; BYTES64_IDENTIFIER_BYTES]),
            ],
        ))
        .boxed(),
    );

    Union::new(arms)
        .prop_map(move |encoding| HandshakeKeyCommitment {
            form_descriptor,
            encoding,
        })
        .boxed()
}

/// Shrinking malformed-encoding `proptest` generator for [`PqKeyCommitment`] under `form_descriptor`.
pub fn arb_malformed_pq_key_commitment(
    form_descriptor: PqKeyCommitmentFormDescriptor,
) -> PqKeyCommitmentStrategy {
    let schema = form_descriptor
        .schema()
        .expect("PqKeyCommitmentFormDescriptor::schema succeeds");
    let seed_product = build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: None,
    });
    let mut arms: Vec<RawEncodingStrategy> = vec![evm_wire_corruption_strategy(
        schema.clone(),
        seed_product.encoding,
    )];
    let prev = [DEFAULT_PQ_PREVIOUS_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES];
    let next = [DEFAULT_PQ_NEW_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES];
    let zero64 = [0_u8; BYTES64_IDENTIFIER_BYTES];

    match form_descriptor {
        PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor => {
            let unknown_schema = schema.clone();
            arms.push(
                prop_oneof![Just(0_u16), 9_u16..=u16::MAX]
                    .prop_map(move |bad_code| {
                        encode_versioned_raw_evm_frame(
                            &unknown_schema,
                            vec![FieldValue::Uint16(bad_code), FieldValue::Bytes64(next)],
                        )
                    })
                    .boxed(),
            );
            let non_mldsa87_schema = schema.clone();
            arms.push(
                prop_oneof![
                    Just(SignatureSchemeId::MlDsa65.wire_code()),
                    Just(SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512.wire_code()),
                    Just(SignatureSchemeId::Ed25519.wire_code()),
                    Just(SignatureSchemeId::Secp256k1.wire_code()),
                ]
                .prop_map(move |bad_scheme| {
                    encode_versioned_raw_evm_frame(
                        &non_mldsa87_schema,
                        vec![FieldValue::Uint16(bad_scheme), FieldValue::Bytes64(next)],
                    )
                })
                .boxed(),
            );
            arms.push(
                Just(encode_versioned_raw_evm_frame(
                    &schema,
                    vec![
                        FieldValue::Uint16(SignatureSchemeId::MlDsa87.wire_code()),
                        FieldValue::Bytes64(zero64),
                    ],
                ))
                .boxed(),
            );
        }
        PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87 => {
            let valid_pk = vec![DEFAULT_MLDSA87_PUBLIC_KEY_BYTE; ML_DSA_87_PUBLIC_KEY_BYTES];
            let valid_sig = vec![DEFAULT_MLDSA87_SIGNATURE_BYTE; ML_DSA_87_SIGNATURE_BYTES];
            let mldsa87 = SignatureSchemeId::MlDsa87.wire_code();

            let unknown_schema = schema.clone();
            let pk_a = valid_pk.clone();
            let sig_a = valid_sig.clone();
            arms.push(
                prop_oneof![Just(0_u16), 9_u16..=u16::MAX]
                    .prop_map(move |bad_code| {
                        encode_versioned_raw_evm_frame(
                            &unknown_schema,
                            vec![
                                FieldValue::Uint16(bad_code),
                                FieldValue::Bytes64(prev),
                                FieldValue::Bytes64(next),
                                FieldValue::Uint64(1),
                                FieldValue::Bytes(pk_a.clone()),
                                FieldValue::Bytes(sig_a.clone()),
                            ],
                        )
                    })
                    .boxed(),
            );
            arms.push(
                Just(encode_versioned_raw_evm_frame(
                    &schema,
                    vec![
                        FieldValue::Uint16(SignatureSchemeId::MlDsa65.wire_code()),
                        FieldValue::Bytes64(prev),
                        FieldValue::Bytes64(next),
                        FieldValue::Uint64(1),
                        FieldValue::Bytes(valid_pk.clone()),
                        FieldValue::Bytes(valid_sig.clone()),
                    ],
                ))
                .boxed(),
            );
            arms.push(
                prop_oneof![
                    Just(encode_versioned_raw_evm_frame(
                        &schema,
                        vec![
                            FieldValue::Uint16(mldsa87),
                            FieldValue::Bytes64(prev),
                            FieldValue::Bytes64(zero64),
                            FieldValue::Uint64(1),
                            FieldValue::Bytes(valid_pk.clone()),
                            FieldValue::Bytes(valid_sig.clone()),
                        ],
                    )),
                    Just(encode_versioned_raw_evm_frame(
                        &schema,
                        vec![
                            FieldValue::Uint16(mldsa87),
                            FieldValue::Bytes64(zero64),
                            FieldValue::Bytes64(next),
                            FieldValue::Uint64(1),
                            FieldValue::Bytes(valid_pk.clone()),
                            FieldValue::Bytes(valid_sig.clone()),
                        ],
                    )),
                    Just(encode_versioned_raw_evm_frame(
                        &schema,
                        vec![
                            FieldValue::Uint16(mldsa87),
                            FieldValue::Bytes64(prev),
                            FieldValue::Bytes64(prev),
                            FieldValue::Uint64(1),
                            FieldValue::Bytes(valid_pk.clone()),
                            FieldValue::Bytes(valid_sig.clone()),
                        ],
                    )),
                    Just(encode_versioned_raw_evm_frame(
                        &schema,
                        vec![
                            FieldValue::Uint16(mldsa87),
                            FieldValue::Bytes64(prev),
                            FieldValue::Bytes64(next),
                            FieldValue::Uint64(0),
                            FieldValue::Bytes(valid_pk.clone()),
                            FieldValue::Bytes(valid_sig.clone()),
                        ],
                    )),
                    Just(encode_versioned_raw_evm_frame(
                        &schema,
                        vec![
                            FieldValue::Uint16(mldsa87),
                            FieldValue::Bytes64(prev),
                            FieldValue::Bytes64(next),
                            FieldValue::Uint64(1),
                            FieldValue::Bytes(vec![0_u8; ML_DSA_87_PUBLIC_KEY_BYTES]),
                            FieldValue::Bytes(valid_sig),
                        ],
                    )),
                    Just(encode_versioned_raw_evm_frame(
                        &schema,
                        vec![
                            FieldValue::Uint16(mldsa87),
                            FieldValue::Bytes64(prev),
                            FieldValue::Bytes64(next),
                            FieldValue::Uint64(1),
                            FieldValue::Bytes(valid_pk),
                            FieldValue::Bytes(vec![0_u8; ML_DSA_87_SIGNATURE_BYTES]),
                        ],
                    )),
                ]
                .boxed(),
            );
        }
    }

    Union::new(arms)
        .prop_map(move |encoding| PqKeyCommitment {
            form_descriptor,
            encoding,
        })
        .boxed()
}
