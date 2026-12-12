//! Shrinking malformed-encoding `proptest` generators composing wire-level `FieldFrameCodec` / `EvmAbiCodec`
//! corruptions with domain-level root, disclosure-mode, secret, length-prefix, tree-depth, range, and relational
//! mutations wrapped under valid form descriptors.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use canonical_codec::evm_abi::{
    EvmAbiCodec, EvmAbiCodecConstructorParams, MalformedEvmAbiStrategyParams,
    arb_malformed_evm_abi_bytes,
};
use canonical_codec::field_frame::{
    ByteLengthBounds, EncodeFrameParams, EncodeFramePayload, FieldDescriptor, FieldFrame,
    FieldFrameCodec, FieldFrameCodecConstructorParams, FieldFrameConstructorParams,
    FieldFrameSchema, FieldFrameSchemaConstructorParams, FieldValue, ICanonicalWordCodec,
    MalformedFrameStrategyParams, arb_malformed_frame_bytes,
};
use proptest::prelude::{BoxedStrategy, Just, Strategy};
use proptest::prop_oneof;

use super::interface::{
    CommitmentSchemeId, MAX_CHALLENGE_LEAF_BYTES, MAX_CHALLENGE_PATH_BYTES,
    MAX_CUSTODY_CHALLENGE_AUDIT_PACKET_ENCODED_BYTES, MAX_CUSTODY_CHALLENGE_REQUEST_ENCODED_BYTES,
    MAX_MERKLE_OUTBOARD_ENCODED_BYTES, MAX_MERKLE_ROOT_ENCODED_BYTES,
    MAX_MERKLE_SLICE_ENCODED_BYTES, MAX_OUTBOARD_PAYLOAD_BYTES, MAX_SLICE_PROOF_BYTES,
    MAX_VERIFICATION_SECRET_ENCODED_BYTES, MAX_VERIFIED_SLICE_BYTES, MERKLE_ROOT_BYTE_LENGTH,
    MerkleCodecKind, PlaintextRootDisclosureMode, VERIFICATION_SECRET_BYTE_LENGTH,
};
use super::interface_products::{
    MerkleOutboardForm, MerkleOutboardProduct, MerkleRootForm, MerkleRootProduct,
    MerkleVerificationSecretForm, MerkleVerificationSecretProduct,
};
use super::mock::{
    MerkleRootProductConstructorParamsOverrides,
    MerkleVerificationSecretProductConstructorParamsOverrides, build_merkle_root_product,
    build_merkle_verification_secret_product, canonical_root_bytes_for_scheme,
};
use super::mock_streaming::{
    MerkleOutboardProductConstructorParamsOverrides, build_merkle_outboard_product,
    synthesize_outboard_bytes,
};

fn build_schema(descriptors: Vec<FieldDescriptor>, max_encoded_bytes: usize) -> FieldFrameSchema {
    FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
        descriptors,
        max_encoded_bytes,
    })
    .expect("product schema descriptors and max_encoded_bytes are within canonical bounds")
}

pub(super) fn encode_for_codec(
    codec_kind: MerkleCodecKind,
    schema: &FieldFrameSchema,
    fields: Vec<FieldValue>,
) -> Vec<u8> {
    let frame = FieldFrame::try_new(FieldFrameConstructorParams { fields })
        .expect("domain-corrupted fields fit FieldFrame structural limits");
    let params = EncodeFrameParams {
        schema: schema.clone(),
    };
    let payload = EncodeFramePayload { frame: &frame };
    match codec_kind {
        MerkleCodecKind::FieldFrame => {
            FieldFrameCodec::new(FieldFrameCodecConstructorParams)
                .encode_frame(params, payload)
                .expect("domain-corrupted frame encodes under FieldFrameCodec")
                .bytes
        }
        MerkleCodecKind::EvmAbi => {
            EvmAbiCodec::new(EvmAbiCodecConstructorParams)
                .encode_frame(params, payload)
                .expect("domain-corrupted frame encodes under EvmAbiCodec")
                .bytes
        }
    }
}

pub(super) fn arb_wire_corruptions(
    codec_kind: MerkleCodecKind,
    schema: FieldFrameSchema,
    canonical_bytes: Vec<u8>,
) -> BoxedStrategy<Vec<u8>> {
    match codec_kind {
        MerkleCodecKind::FieldFrame => arb_malformed_frame_bytes(MalformedFrameStrategyParams {
            schema,
            canonical_bytes,
        }),
        MerkleCodecKind::EvmAbi => arb_malformed_evm_abi_bytes(MalformedEvmAbiStrategyParams {
            schema,
            canonical_bytes,
        }),
    }
}

fn root_schema() -> FieldFrameSchema {
    build_schema(
        vec![
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes64,
        ],
        MAX_MERKLE_ROOT_ENCODED_BYTES,
    )
}

fn secret_schema() -> FieldFrameSchema {
    build_schema(
        vec![FieldDescriptor::Uint8, FieldDescriptor::Bytes32],
        MAX_VERIFICATION_SECRET_ENCODED_BYTES,
    )
}

fn outboard_schema() -> FieldFrameSchema {
    build_schema(
        vec![
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Uint64,
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: 0,
                max_bytes: MAX_OUTBOARD_PAYLOAD_BYTES,
            }),
        ],
        MAX_MERKLE_OUTBOARD_ENCODED_BYTES,
    )
}

pub(super) fn slice_schema() -> FieldFrameSchema {
    build_schema(
        vec![
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Uint64,
            FieldDescriptor::Uint64,
            FieldDescriptor::Uint64,
            FieldDescriptor::Uint32,
            FieldDescriptor::Uint32,
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: 0,
                max_bytes: MAX_SLICE_PROOF_BYTES,
            }),
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: 0,
                max_bytes: MAX_VERIFIED_SLICE_BYTES,
            }),
        ],
        MAX_MERKLE_SLICE_ENCODED_BYTES,
    )
}

pub(super) fn challenge_request_schema() -> FieldFrameSchema {
    build_schema(
        vec![
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes32,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Uint64,
            FieldDescriptor::Uint64,
            FieldDescriptor::Uint32,
        ],
        MAX_CUSTODY_CHALLENGE_REQUEST_ENCODED_BYTES,
    )
}

pub(super) fn challenge_audit_schema() -> FieldFrameSchema {
    build_schema(
        vec![
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes32,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Uint64,
            FieldDescriptor::Uint64,
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: 0,
                max_bytes: MAX_CHALLENGE_LEAF_BYTES,
            }),
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: 0,
                max_bytes: MAX_CHALLENGE_PATH_BYTES,
            }),
        ],
        MAX_CUSTODY_CHALLENGE_AUDIT_PACKET_ENCODED_BYTES,
    )
}

/// Composes shrinking malformed [`MerkleRootProduct`] encodings wrapped under `form`.
pub fn arb_malformed_merkle_root_product(form: MerkleRootForm) -> BoxedStrategy<MerkleRootProduct> {
    let schema = root_schema();
    let seed_product = build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
        form: Some(form),
        view: None,
    });
    let codec_kind = form.codec_kind();
    let role_code = form.role().wire_code();
    let scheme_code = form.scheme_id().map_or(0_u8, CommitmentSchemeId::wire_code);
    let disc_code = form
        .disclosure_mode()
        .map_or(0_u8, PlaintextRootDisclosureMode::wire_code);

    let wire_arm = arb_wire_corruptions(codec_kind, schema.clone(), seed_product.canonical_bytes);
    let bad_tag_bytes = encode_for_codec(
        codec_kind,
        &schema,
        vec![
            FieldValue::Uint8(role_code.wrapping_add(1)),
            FieldValue::Uint8(scheme_code),
            FieldValue::Uint8(disc_code),
            FieldValue::Bytes64([0x44_u8; MERKLE_ROOT_BYTE_LENGTH]),
        ],
    );
    let bad_root_payload = match form.scheme_id() {
        None => [0x7F_u8; MERKLE_ROOT_BYTE_LENGTH],
        Some(CommitmentSchemeId::CtMerkle512_4kV1) => [0_u8; MERKLE_ROOT_BYTE_LENGTH],
        Some(CommitmentSchemeId::Blake3Bao1k) => [0xAA_u8; MERKLE_ROOT_BYTE_LENGTH],
    };
    let bad_domain_bytes = encode_for_codec(
        codec_kind,
        &schema,
        vec![
            FieldValue::Uint8(role_code),
            FieldValue::Uint8(scheme_code),
            FieldValue::Uint8(disc_code),
            FieldValue::Bytes64(bad_root_payload),
        ],
    );
    let zero_domain_bytes = encode_for_codec(
        codec_kind,
        &schema,
        vec![
            FieldValue::Uint8(role_code),
            FieldValue::Uint8(scheme_code),
            FieldValue::Uint8(disc_code),
            FieldValue::Bytes64(if form.scheme_id().is_none() {
                [0x01_u8; MERKLE_ROOT_BYTE_LENGTH]
            } else {
                [0_u8; MERKLE_ROOT_BYTE_LENGTH]
            }),
        ],
    );

    prop_oneof![
        wire_arm,
        Just(bad_tag_bytes),
        Just(bad_domain_bytes),
        Just(zero_domain_bytes),
    ]
    .prop_map(move |canonical_bytes| MerkleRootProduct {
        form,
        canonical_bytes,
    })
    .boxed()
}

/// Composes shrinking malformed [`MerkleVerificationSecretProduct`] encodings wrapped under `form`.
pub fn arb_malformed_merkle_verification_secret_product(
    form: MerkleVerificationSecretForm,
) -> BoxedStrategy<MerkleVerificationSecretProduct> {
    let schema = secret_schema();
    let seed_product = build_merkle_verification_secret_product(
        MerkleVerificationSecretProductConstructorParamsOverrides {
            form: Some(form),
            view: None,
        },
    );
    let seed_bytes = seed_product.encoded_secret.expose_secret_bytes().to_vec();
    let wire_arm = arb_wire_corruptions(form.codec_kind, schema.clone(), seed_bytes).prop_map(
        move |mut raw_bytes| {
            if raw_bytes.is_empty() {
                raw_bytes.push(0xFF_u8);
            }
            let encoded_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
                    declared_byte_length: raw_bytes.len(),
                }),
                secret_bytes: Some(raw_bytes),
            });
            MerkleVerificationSecretProduct {
                form,
                encoded_secret,
            }
        },
    );
    let wrong_descriptor_product = MerkleVerificationSecretProduct {
        form,
        encoded_secret: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::PieceGroupKey {
                declared_byte_length: VERIFICATION_SECRET_BYTE_LENGTH,
            }),
            secret_bytes: Some(vec![0x55_u8; VERIFICATION_SECRET_BYTE_LENGTH]),
        }),
    };
    let bad_scheme_bytes = encode_for_codec(
        form.codec_kind,
        &schema,
        vec![
            FieldValue::Uint8(form.scheme_id.wire_code().wrapping_add(1)),
            FieldValue::Bytes32([0x55_u8; VERIFICATION_SECRET_BYTE_LENGTH]),
        ],
    );
    let bad_scheme_product = MerkleVerificationSecretProduct {
        form,
        encoded_secret: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
                declared_byte_length: bad_scheme_bytes.len(),
            }),
            secret_bytes: Some(bad_scheme_bytes),
        }),
    };
    let all_zero_bytes = encode_for_codec(
        form.codec_kind,
        &schema,
        vec![
            FieldValue::Uint8(form.scheme_id.wire_code()),
            FieldValue::Bytes32([0_u8; VERIFICATION_SECRET_BYTE_LENGTH]),
        ],
    );
    let all_zero_product = MerkleVerificationSecretProduct {
        form,
        encoded_secret: build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
                declared_byte_length: all_zero_bytes.len(),
            }),
            secret_bytes: Some(all_zero_bytes),
        }),
    };

    prop_oneof![
        wire_arm,
        Just(wrong_descriptor_product),
        Just(bad_scheme_product),
        Just(all_zero_product),
    ]
    .boxed()
}

/// Composes shrinking malformed [`MerkleOutboardProduct`] encodings wrapped under `form`.
pub fn arb_malformed_merkle_outboard_product(
    form: MerkleOutboardForm,
) -> BoxedStrategy<MerkleOutboardProduct> {
    let schema = outboard_schema();
    let seed_product =
        build_merkle_outboard_product(MerkleOutboardProductConstructorParamsOverrides {
            form: Some(form),
            view: None,
        });
    let codec_kind = form.codec_kind();
    let scheme_id = form.scheme_id();
    let role_code = form.role().wire_code();
    let scheme_code = scheme_id.wire_code();
    let disc_code = form
        .disclosure_mode()
        .map_or(0_u8, PlaintextRootDisclosureMode::wire_code);
    let root_bytes = canonical_root_bytes_for_scheme(scheme_id, 0x3A);
    let valid_outboard = synthesize_outboard_bytes(scheme_id, 8_192, 0x22);

    let wire_arm = arb_wire_corruptions(codec_kind, schema.clone(), seed_product.canonical_bytes);
    let bad_tag = encode_for_codec(
        codec_kind,
        &schema,
        vec![
            FieldValue::Uint8(role_code.wrapping_add(1)),
            FieldValue::Uint8(scheme_code),
            FieldValue::Uint8(disc_code),
            FieldValue::Bytes64(root_bytes),
            FieldValue::Uint64(8_192),
            FieldValue::Bytes(valid_outboard.clone()),
        ],
    );
    let bad_prefix = encode_for_codec(
        codec_kind,
        &schema,
        vec![
            FieldValue::Uint8(role_code),
            FieldValue::Uint8(scheme_code),
            FieldValue::Uint8(disc_code),
            FieldValue::Bytes64(root_bytes),
            FieldValue::Uint64(8_193),
            FieldValue::Bytes(valid_outboard),
        ],
    );
    let mut bad_len_payload = vec![0_u8; 24];
    bad_len_payload[..8].copy_from_slice(&8_192_u64.to_le_bytes());
    let bad_len = encode_for_codec(
        codec_kind,
        &schema,
        vec![
            FieldValue::Uint8(role_code),
            FieldValue::Uint8(scheme_code),
            FieldValue::Uint8(disc_code),
            FieldValue::Bytes64(root_bytes),
            FieldValue::Uint64(8_192),
            FieldValue::Bytes(bad_len_payload),
        ],
    );

    prop_oneof![wire_arm, Just(bad_tag), Just(bad_prefix), Just(bad_len)]
        .prop_map(move |canonical_bytes| MerkleOutboardProduct {
            form,
            canonical_bytes,
        })
        .boxed()
}
