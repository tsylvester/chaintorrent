//! Shrinking malformed-encoding `proptest` generators for [`CandidatePeerProduct`] across all `12`
//! [`CandidatePeerForm::ALL`] variants.

#![allow(clippy::expect_used)]

use canonical_codec::field_frame::FieldValue;
use proptest::prelude::{BoxedStrategy, Just, Strategy};
use proptest::strategy::Union;

use crate::merkle_commitment::{CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH};

use super::interface::{
    CandidatePeerEndpointKind, CandidatePeerPolicy, DiscoverySourceId, IPV4_OCTET_LENGTH,
    IPV6_OCTET_LENGTH, OVERLAY_ENDPOINT_ID_BYTES,
};
use super::interface_products::{CandidatePeerForm, CandidatePeerProduct};
use super::mock::{CandidatePeerProductConstructorParamsOverrides, build_candidate_peer_product};
use super::mock_malformed::{
    arb_version_and_v1_codec_corruptions, encode_v1_raw_frame_for_codec,
    valid_root_bytes_for_scheme,
};

fn build_candidate_fields(
    policy_code: u8,
    scheme_code: u8,
    source_code: u8,
    root_bytes: [u8; MERKLE_ROOT_BYTE_LENGTH],
    endpoint_kind_code: u8,
    port: u16,
    endpoint_payload: Vec<u8>,
) -> Vec<FieldValue> {
    vec![
        FieldValue::Uint8(policy_code),
        FieldValue::Uint8(scheme_code),
        FieldValue::Uint8(source_code),
        FieldValue::Bytes64(root_bytes),
        FieldValue::Uint8(endpoint_kind_code),
        FieldValue::Uint16(port),
        FieldValue::Bytes(endpoint_payload),
    ]
}

/// Shrinking malformed-encoding `proptest` generator for [`CandidatePeerProduct`] under `form`.
pub fn arb_malformed_candidate_peer_product_for_form(
    form: CandidatePeerForm,
) -> BoxedStrategy<CandidatePeerProduct> {
    let schema = form.schema().expect("CandidatePeerForm::schema succeeds");
    let seed_product =
        build_candidate_peer_product(CandidatePeerProductConstructorParamsOverrides {
            form: Some(form),
            view: None,
        });
    let codec_kind = form.codec_kind();
    let policy_code = form.policy().wire_code();
    let scheme_code = form.scheme_id().wire_code();
    let source_code = DiscoverySourceId::Dht.wire_code();
    let valid_root = valid_root_bytes_for_scheme(form.scheme_id());
    let ipv4_kind = CandidatePeerEndpointKind::Ipv4.wire_code();
    let ipv6_kind = CandidatePeerEndpointKind::Ipv6.wire_code();
    let overlay_kind = CandidatePeerEndpointKind::OverlayRelay.wire_code();

    let mut domain_corruptions: Vec<Vec<u8>> = Vec::new();

    let other_policy = match form.policy() {
        CandidatePeerPolicy::ObservedUnfiltered => {
            CandidatePeerPolicy::GlobalUnicastAdmitted.wire_code()
        }
        CandidatePeerPolicy::LocalNetworkAdmitted | CandidatePeerPolicy::GlobalUnicastAdmitted => {
            CandidatePeerPolicy::ObservedUnfiltered.wire_code()
        }
    };
    let other_scheme = match form.scheme_id() {
        CommitmentSchemeId::CtMerkle512_4kV1 => CommitmentSchemeId::Blake3Bao1k.wire_code(),
        CommitmentSchemeId::Blake3Bao1k => CommitmentSchemeId::CtMerkle512_4kV1.wire_code(),
    };

    for fields in [
        build_candidate_fields(
            0_u8,
            scheme_code,
            source_code,
            valid_root,
            ipv4_kind,
            6_881,
            vec![1, 1, 1, 1],
        ),
        build_candidate_fields(
            other_policy,
            scheme_code,
            source_code,
            valid_root,
            ipv4_kind,
            6_881,
            vec![1, 1, 1, 1],
        ),
        build_candidate_fields(
            policy_code,
            99_u8,
            source_code,
            valid_root,
            ipv4_kind,
            6_881,
            vec![1, 1, 1, 1],
        ),
        build_candidate_fields(
            policy_code,
            other_scheme,
            source_code,
            valid_root,
            ipv4_kind,
            6_881,
            vec![1, 1, 1, 1],
        ),
        build_candidate_fields(
            policy_code,
            scheme_code,
            0_u8,
            valid_root,
            ipv4_kind,
            6_881,
            vec![1, 1, 1, 1],
        ),
        build_candidate_fields(
            policy_code,
            scheme_code,
            source_code,
            valid_root,
            0_u8,
            6_881,
            vec![1, 1, 1, 1],
        ),
        build_candidate_fields(
            policy_code,
            scheme_code,
            source_code,
            [0_u8; MERKLE_ROOT_BYTE_LENGTH],
            ipv4_kind,
            6_881,
            vec![1, 1, 1, 1],
        ),
        build_candidate_fields(
            policy_code,
            scheme_code,
            source_code,
            valid_root,
            ipv4_kind,
            6_881,
            vec![1_u8; 5],
        ),
        build_candidate_fields(
            policy_code,
            scheme_code,
            source_code,
            valid_root,
            ipv6_kind,
            6_881,
            vec![1_u8; IPV4_OCTET_LENGTH],
        ),
        build_candidate_fields(
            policy_code,
            scheme_code,
            source_code,
            valid_root,
            overlay_kind,
            0,
            vec![0x42_u8; OVERLAY_ENDPOINT_ID_BYTES],
        ),
    ] {
        domain_corruptions.push(encode_v1_raw_frame_for_codec(codec_kind, &schema, fields));
    }

    if form.scheme_id() == CommitmentSchemeId::Blake3Bao1k {
        let mut dirty_bao_root = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
        dirty_bao_root[0] = 0x55_u8;
        dirty_bao_root[32] = 0x01_u8;
        domain_corruptions.push(encode_v1_raw_frame_for_codec(
            codec_kind,
            &schema,
            build_candidate_fields(
                policy_code,
                scheme_code,
                source_code,
                dirty_bao_root,
                ipv4_kind,
                6_881,
                vec![1, 1, 1, 1],
            ),
        ));
    }

    let mut valid_overlay_payload = vec![0x42_u8; OVERLAY_ENDPOINT_ID_BYTES];
    valid_overlay_payload.extend_from_slice(b"iroh://a.b");
    domain_corruptions.push(encode_v1_raw_frame_for_codec(
        codec_kind,
        &schema,
        build_candidate_fields(
            policy_code,
            scheme_code,
            source_code,
            valid_root,
            overlay_kind,
            443,
            valid_overlay_payload,
        ),
    ));
    let mut invalid_utf8_overlay = vec![0x42_u8; OVERLAY_ENDPOINT_ID_BYTES];
    invalid_utf8_overlay.extend_from_slice(&[0xFF_u8; 10]);
    domain_corruptions.push(encode_v1_raw_frame_for_codec(
        codec_kind,
        &schema,
        build_candidate_fields(
            policy_code,
            scheme_code,
            source_code,
            valid_root,
            overlay_kind,
            0,
            invalid_utf8_overlay,
        ),
    ));

    let is_admitted_policy = match form.policy() {
        CandidatePeerPolicy::ObservedUnfiltered => false,
        CandidatePeerPolicy::LocalNetworkAdmitted | CandidatePeerPolicy::GlobalUnicastAdmitted => {
            true
        }
    };
    if is_admitted_policy {
        let mut v6_mapped = vec![0_u8; IPV6_OCTET_LENGTH];
        v6_mapped[10] = 0xFF;
        v6_mapped[11] = 0xFF;
        v6_mapped[12..16].copy_from_slice(&[192, 0, 2, 1]);
        let mut zero_id_overlay = vec![0_u8; OVERLAY_ENDPOINT_ID_BYTES];
        zero_id_overlay.extend_from_slice(b"iroh://a.b");
        let mut bad_scheme_overlay = vec![0x42_u8; OVERLAY_ENDPOINT_ID_BYTES];
        bad_scheme_overlay.extend_from_slice(b"http://relay.example.com:80");

        for fields in [
            build_candidate_fields(
                policy_code,
                scheme_code,
                source_code,
                valid_root,
                ipv4_kind,
                0,
                vec![1, 1, 1, 1],
            ),
            build_candidate_fields(
                policy_code,
                scheme_code,
                source_code,
                valid_root,
                ipv4_kind,
                6_881,
                vec![0, 0, 0, 0],
            ),
            build_candidate_fields(
                policy_code,
                scheme_code,
                source_code,
                valid_root,
                ipv6_kind,
                6_881,
                v6_mapped,
            ),
            build_candidate_fields(
                policy_code,
                scheme_code,
                source_code,
                valid_root,
                overlay_kind,
                0,
                zero_id_overlay,
            ),
            build_candidate_fields(
                policy_code,
                scheme_code,
                source_code,
                valid_root,
                overlay_kind,
                0,
                bad_scheme_overlay,
            ),
        ] {
            domain_corruptions.push(encode_v1_raw_frame_for_codec(codec_kind, &schema, fields));
        }
    }

    if form.policy() == CandidatePeerPolicy::GlobalUnicastAdmitted {
        let mut v6_loopback = vec![0_u8; IPV6_OCTET_LENGTH];
        v6_loopback[15] = 1;
        let mut localhost_overlay = vec![0x42_u8; OVERLAY_ENDPOINT_ID_BYTES];
        localhost_overlay.extend_from_slice(b"https://localhost:443");
        for fields in [
            build_candidate_fields(
                policy_code,
                scheme_code,
                source_code,
                valid_root,
                ipv4_kind,
                6_881,
                vec![10, 0, 0, 1],
            ),
            build_candidate_fields(
                policy_code,
                scheme_code,
                source_code,
                valid_root,
                ipv4_kind,
                6_881,
                vec![127, 0, 0, 1],
            ),
            build_candidate_fields(
                policy_code,
                scheme_code,
                source_code,
                valid_root,
                ipv6_kind,
                6_881,
                v6_loopback,
            ),
            build_candidate_fields(
                policy_code,
                scheme_code,
                source_code,
                valid_root,
                overlay_kind,
                0,
                localhost_overlay,
            ),
        ] {
            domain_corruptions.push(encode_v1_raw_frame_for_codec(codec_kind, &schema, fields));
        }
    }

    let mut arms =
        arb_version_and_v1_codec_corruptions(codec_kind, schema, &seed_product.canonical_bytes);
    arms.reserve(domain_corruptions.len());
    for raw in domain_corruptions {
        arms.push(Just(raw).boxed());
    }
    Union::new(arms)
        .prop_map(move |canonical_bytes| CandidatePeerProduct {
            form,
            canonical_bytes,
        })
        .boxed()
}

/// Shrinking malformed-encoding `proptest` generator covering all `12` [`CandidatePeerForm::ALL`] variants.
pub fn arb_malformed_candidate_peer_product() -> BoxedStrategy<CandidatePeerProduct> {
    let arms: Vec<BoxedStrategy<CandidatePeerProduct>> = CandidatePeerForm::ALL
        .into_iter()
        .map(arb_malformed_candidate_peer_product_for_form)
        .collect();
    Union::new(arms).boxed()
}
