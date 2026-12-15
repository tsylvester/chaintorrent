//! Shrinking malformed-encoding `proptest` generators for [`SwarmLocatorProduct`] across all `24`
//! [`SwarmLocatorForm::ALL`] variants.

#![allow(clippy::expect_used)]

use canonical_codec::evm_abi::{
    EvmAbiCodec, EvmAbiCodecConstructorParams, MalformedEvmAbiStrategyParams,
    arb_malformed_evm_abi_bytes,
};
use canonical_codec::field_frame::{
    EncodeFrameParams, EncodeFramePayload, FieldFrame, FieldFrameCodec,
    FieldFrameCodecConstructorParams, FieldFrameConstructorParams, FieldFrameSchema, FieldValue,
    ICanonicalWordCodec, MalformedFrameStrategyParams, arb_malformed_frame_bytes,
};
use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::strategy::Union;

use crate::merkle_commitment::{CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH};

use super::interface::{
    BTIH_V1_BYTE_LENGTH, ENCODING_VERSION_TAG_BYTES, SwarmCodecKind, SwarmLocatorEncodingVersion,
    SwarmLocatorKind, SwarmLocatorScope,
};
use super::interface_products::{SwarmLocatorForm, SwarmLocatorProduct};
use super::mock::{
    DEFAULT_BTIH_FILL_BYTE, SwarmLocatorProductConstructorParamsOverrides,
    build_swarm_locator_product, format_canonical_magnet_for_btih,
};

pub(super) fn prepend_version_byte(version_code: u8, frame_bytes: Vec<u8>) -> Vec<u8> {
    let mut out = Vec::with_capacity(ENCODING_VERSION_TAG_BYTES.saturating_add(frame_bytes.len()));
    out.push(version_code);
    out.extend_from_slice(&frame_bytes);
    out
}

pub(super) fn prepend_v1_version_byte(frame_bytes: Vec<u8>) -> Vec<u8> {
    prepend_version_byte(SwarmLocatorEncodingVersion::V1.wire_code(), frame_bytes)
}

pub(super) fn encode_raw_frame_for_codec(
    codec_kind: SwarmCodecKind,
    schema: &FieldFrameSchema,
    fields: Vec<FieldValue>,
) -> Vec<u8> {
    let frame = FieldFrame::try_new(FieldFrameConstructorParams { fields })
        .expect("domain-corrupted fields satisfy FieldFrame structural bounds");
    let params = EncodeFrameParams {
        schema: schema.clone(),
    };
    let payload = EncodeFramePayload { frame: &frame };
    match codec_kind {
        SwarmCodecKind::FieldFrame => {
            FieldFrameCodec::new(FieldFrameCodecConstructorParams)
                .encode_frame(params, payload)
                .expect("domain-corrupted frame encodes under FieldFrameCodec")
                .bytes
        }
        SwarmCodecKind::EvmAbi => {
            EvmAbiCodec::new(EvmAbiCodecConstructorParams)
                .encode_frame(params, payload)
                .expect("domain-corrupted frame encodes under EvmAbiCodec")
                .bytes
        }
    }
}

pub(super) fn encode_v1_raw_frame_for_codec(
    codec_kind: SwarmCodecKind,
    schema: &FieldFrameSchema,
    fields: Vec<FieldValue>,
) -> Vec<u8> {
    prepend_v1_version_byte(encode_raw_frame_for_codec(codec_kind, schema, fields))
}

pub(super) fn arb_version_and_v1_codec_corruptions(
    codec_kind: SwarmCodecKind,
    schema: FieldFrameSchema,
    v1_canonical_bytes: &[u8],
) -> Vec<BoxedStrategy<Vec<u8>>> {
    let inner_canonical_bytes = v1_canonical_bytes
        .get(ENCODING_VERSION_TAG_BYTES..)
        .unwrap_or(&[])
        .to_vec();
    let codec_corruptions = match codec_kind {
        SwarmCodecKind::FieldFrame => arb_malformed_frame_bytes(MalformedFrameStrategyParams {
            schema,
            canonical_bytes: inner_canonical_bytes.clone(),
        }),
        SwarmCodecKind::EvmAbi => arb_malformed_evm_abi_bytes(MalformedEvmAbiStrategyParams {
            schema,
            canonical_bytes: inner_canonical_bytes.clone(),
        }),
    }
    .prop_map(prepend_v1_version_byte)
    .boxed();
    let empty_arm = Just(Vec::new()).boxed();
    let zero_version_arm = collection::vec(any::<u8>(), 0..=64)
        .prop_map(|tail| prepend_version_byte(0_u8, tail))
        .boxed();
    let unsupported_version_arm = (2_u8..=u8::MAX, collection::vec(any::<u8>(), 0..=64))
        .prop_map(|(wire_code, tail)| prepend_version_byte(wire_code, tail))
        .boxed();
    vec![
        empty_arm,
        zero_version_arm,
        unsupported_version_arm,
        codec_corruptions,
    ]
}

pub(super) fn valid_root_bytes_for_scheme(
    scheme_id: CommitmentSchemeId,
) -> [u8; MERKLE_ROOT_BYTE_LENGTH] {
    match scheme_id {
        CommitmentSchemeId::CtMerkle512_4kV1 => [0x55_u8; MERKLE_ROOT_BYTE_LENGTH],
        CommitmentSchemeId::Blake3Bao1k => {
            let mut arr = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
            arr[..32].fill(0x55_u8);
            arr
        }
    }
}

fn valid_target_fields_for_form(form: SwarmLocatorForm) -> Vec<FieldValue> {
    let root_field = FieldValue::Bytes64(valid_root_bytes_for_scheme(form.scheme_id()));
    match form.scope() {
        SwarmLocatorScope::RootOnly => vec![root_field],
        SwarmLocatorScope::DeploymentCiphertext => {
            vec![FieldValue::Bytes64([0x11_u8; 64]), root_field]
        }
        SwarmLocatorScope::DeploymentSidecar => vec![
            FieldValue::Bytes64([0x11_u8; 64]),
            FieldValue::Bytes64([0x33_u8; 64]),
            root_field,
        ],
    }
}

fn valid_addressing_fields_for_form(form: SwarmLocatorForm) -> Vec<FieldValue> {
    match form.locator_kind() {
        SwarmLocatorKind::BitTorrentV1 => {
            let btih = [DEFAULT_BTIH_FILL_BYTE; BTIH_V1_BYTE_LENGTH];
            let magnet = format_canonical_magnet_for_btih(btih, "");
            vec![
                FieldValue::Bytes20(btih),
                FieldValue::Bytes(magnet.into_bytes()),
            ]
        }
        SwarmLocatorKind::MerkleStreamNative => vec![
            FieldValue::Bool(true),
            FieldValue::Bytes(b"iroh://a.b".to_vec()),
        ],
    }
}

fn assemble_locator_fields(
    header: [u8; 3],
    target_fields: Vec<FieldValue>,
    addressing_fields: Vec<FieldValue>,
) -> Vec<FieldValue> {
    let cap = 3_usize
        .saturating_add(target_fields.len())
        .saturating_add(addressing_fields.len());
    let mut fields = Vec::with_capacity(cap);
    fields.push(FieldValue::Uint8(header[0]));
    fields.push(FieldValue::Uint8(header[1]));
    fields.push(FieldValue::Uint8(header[2]));
    fields.extend(target_fields);
    fields.extend(addressing_fields);
    fields
}

/// Shrinking malformed-encoding `proptest` generator for [`SwarmLocatorProduct`] under `form`.
pub fn arb_malformed_swarm_locator_product_for_form(
    form: SwarmLocatorForm,
) -> BoxedStrategy<SwarmLocatorProduct> {
    let schema = form.schema().expect("SwarmLocatorForm::schema succeeds");
    let seed_product = build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
        form: Some(form),
        view: None,
    });
    let codec_kind = form.codec_kind();
    let header = [
        form.locator_kind().wire_code(),
        form.scope().wire_code(),
        form.scheme_id().wire_code(),
    ];
    let valid_target = valid_target_fields_for_form(form);
    let valid_addr = valid_addressing_fields_for_form(form);

    let mut domain_corruptions: Vec<Vec<u8>> = Vec::new();

    // Unknown and mismatched header tags.
    let other_kind = match form.locator_kind() {
        SwarmLocatorKind::BitTorrentV1 => SwarmLocatorKind::MerkleStreamNative.wire_code(),
        SwarmLocatorKind::MerkleStreamNative => SwarmLocatorKind::BitTorrentV1.wire_code(),
    };
    let other_scope = match form.scope() {
        SwarmLocatorScope::RootOnly => SwarmLocatorScope::DeploymentCiphertext.wire_code(),
        SwarmLocatorScope::DeploymentCiphertext | SwarmLocatorScope::DeploymentSidecar => {
            SwarmLocatorScope::RootOnly.wire_code()
        }
    };
    let other_scheme = match form.scheme_id() {
        CommitmentSchemeId::CtMerkle512_4kV1 => CommitmentSchemeId::Blake3Bao1k.wire_code(),
        CommitmentSchemeId::Blake3Bao1k => CommitmentSchemeId::CtMerkle512_4kV1.wire_code(),
    };
    for bad_header in [
        [0_u8, header[1], header[2]],
        [other_kind, header[1], header[2]],
        [header[0], 0_u8, header[2]],
        [header[0], other_scope, header[2]],
        [header[0], header[1], 99_u8],
        [header[0], header[1], other_scheme],
    ] {
        domain_corruptions.push(encode_v1_raw_frame_for_codec(
            codec_kind,
            &schema,
            assemble_locator_fields(bad_header, valid_target.clone(), valid_addr.clone()),
        ));
    }

    // All-zero target identities and MerkleRoot, plus non-canonical Blake3Bao1k padding.
    for slot_idx in 0..valid_target.len() {
        let mut zeroed_target = valid_target.clone();
        zeroed_target[slot_idx] = FieldValue::Bytes64([0_u8; MERKLE_ROOT_BYTE_LENGTH]);
        domain_corruptions.push(encode_v1_raw_frame_for_codec(
            codec_kind,
            &schema,
            assemble_locator_fields(header, zeroed_target, valid_addr.clone()),
        ));
    }
    if form.scheme_id() == CommitmentSchemeId::Blake3Bao1k {
        let mut dirty_bao_root = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
        dirty_bao_root[0] = 0x55_u8;
        dirty_bao_root[32] = 0x01_u8;
        let mut dirty_target = valid_target.clone();
        if let Some(last_slot) = dirty_target.last_mut() {
            *last_slot = FieldValue::Bytes64(dirty_bao_root);
        }
        domain_corruptions.push(encode_v1_raw_frame_for_codec(
            codec_kind,
            &schema,
            assemble_locator_fields(header, dirty_target, valid_addr.clone()),
        ));
    }

    // Addressing domain corruptions.
    match form.locator_kind() {
        SwarmLocatorKind::BitTorrentV1 => {
            let btih = [DEFAULT_BTIH_FILL_BYTE; BTIH_V1_BYTE_LENGTH];
            let valid_magnet = format_canonical_magnet_for_btih(btih, "");
            let uppercase_magnet = valid_magnet.to_ascii_uppercase();
            let mismatched_magnet =
                format_canonical_magnet_for_btih([0x77_u8; BTIH_V1_BYTE_LENGTH], "");
            let bad_hex_magnet = format!("magnet:?xt=urn:btih:{}", "z".repeat(40));
            let xpe_magnet = format_canonical_magnet_for_btih(btih, "&x.pe=192.0.2.1:6881");
            let raw_ipv4_magnet =
                format_canonical_magnet_for_btih(btih, "&tr=http://192.0.2.1:8080/announce");
            let raw_ipv6_magnet =
                format_canonical_magnet_for_btih(btih, "&tr=http://[2001:db8::1]:8080/announce");

            for bad_addr in [
                vec![
                    FieldValue::Bytes20([0_u8; BTIH_V1_BYTE_LENGTH]),
                    FieldValue::Bytes(valid_magnet.into_bytes()),
                ],
                vec![
                    FieldValue::Bytes20(btih),
                    FieldValue::Bytes(uppercase_magnet.into_bytes()),
                ],
                vec![
                    FieldValue::Bytes20(btih),
                    FieldValue::Bytes(bad_hex_magnet.into_bytes()),
                ],
                vec![
                    FieldValue::Bytes20(btih),
                    FieldValue::Bytes(mismatched_magnet.into_bytes()),
                ],
                vec![
                    FieldValue::Bytes20(btih),
                    FieldValue::Bytes(xpe_magnet.into_bytes()),
                ],
                vec![
                    FieldValue::Bytes20(btih),
                    FieldValue::Bytes(raw_ipv4_magnet.into_bytes()),
                ],
                vec![
                    FieldValue::Bytes20(btih),
                    FieldValue::Bytes(raw_ipv6_magnet.into_bytes()),
                ],
            ] {
                domain_corruptions.push(encode_v1_raw_frame_for_codec(
                    codec_kind,
                    &schema,
                    assemble_locator_fields(header, valid_target.clone(), bad_addr),
                ));
            }
        }
        SwarmLocatorKind::MerkleStreamNative => {
            for bad_addr in [
                vec![
                    FieldValue::Bool(false),
                    FieldValue::Bytes(b"iroh://a.b".to_vec()),
                ],
                vec![
                    FieldValue::Bool(true),
                    FieldValue::Bytes(b"iroh://ab".to_vec()),
                ],
                vec![
                    FieldValue::Bool(true),
                    FieldValue::Bytes(b"http://relay.example.com:80".to_vec()),
                ],
                vec![
                    FieldValue::Bool(true),
                    FieldValue::Bytes(b"https://relay.example.com:0".to_vec()),
                ],
                vec![
                    FieldValue::Bool(true),
                    FieldValue::Bytes(b"https://192.0.2.1:443".to_vec()),
                ],
                vec![
                    FieldValue::Bool(true),
                    FieldValue::Bytes(b"quic://[2001:db8::1]:4433".to_vec()),
                ],
            ] {
                domain_corruptions.push(encode_v1_raw_frame_for_codec(
                    codec_kind,
                    &schema,
                    assemble_locator_fields(header, valid_target.clone(), bad_addr),
                ));
            }
        }
    }

    let mut arms =
        arb_version_and_v1_codec_corruptions(codec_kind, schema, &seed_product.canonical_bytes);
    arms.reserve(domain_corruptions.len());
    for raw in domain_corruptions {
        arms.push(Just(raw).boxed());
    }
    Union::new(arms)
        .prop_map(move |canonical_bytes| SwarmLocatorProduct {
            form,
            canonical_bytes,
        })
        .boxed()
}

/// Shrinking malformed-encoding `proptest` generator covering all `24` [`SwarmLocatorForm::ALL`] variants.
pub fn arb_malformed_swarm_locator_product() -> BoxedStrategy<SwarmLocatorProduct> {
    let arms: Vec<BoxedStrategy<SwarmLocatorProduct>> = SwarmLocatorForm::ALL
        .into_iter()
        .map(arb_malformed_swarm_locator_product_for_form)
        .collect();
    Union::new(arms).boxed()
}
