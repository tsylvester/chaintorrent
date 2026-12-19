//! Multi-sample deterministic seeded `proptest` product-form builders and boundary+interior sample-batch emitters
//! for [`MerkleVerifiedSliceProduct`] and [`MerkleCustodyChallengeProduct`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;

use super::interface::{
    CUSTODY_CHALLENGE_NONCE_BYTES, CommitmentSchemeId, LeafGeometryParams, MerkleRoot,
};
use super::interface_products::{
    MerkleCustodyChallengeForm, MerkleCustodyChallengeProduct, MerkleCustodyChallengeView,
    MerkleVerifiedSliceForm, MerkleVerifiedSliceProduct,
};
use super::mock::canonical_root_for_scheme;
use super::mock_proptest::{
    MerkleFormSampleParams, RelatedCustodyChallengeStrategyParams,
    RelatedMerkleCustodyChallengePair, arb_merkle_root_for_scheme, draw_seeded_samples,
};
use super::mock_streaming::{
    MerkleCustodyChallengeAuditPacketViewOverrides,
    MerkleCustodyChallengeProductConstructorParamsOverrides,
    MerkleCustodyChallengeRequestViewOverrides,
    MerkleVerifiedSliceProductConstructorParamsOverrides, MerkleVerifiedSliceViewOverrides,
    build_merkle_custody_challenge_audit_packet_view, build_merkle_custody_challenge_product,
    build_merkle_custody_challenge_request_view, build_merkle_verified_slice_product,
    build_merkle_verified_slice_view,
};

fn slice_product_from_range(
    form: MerkleVerifiedSliceForm,
    root: MerkleRoot,
    total_byte_length: u64,
    slice_start: u64,
    slice_len: usize,
    fill: u8,
) -> MerkleVerifiedSliceProduct {
    let scheme_id = form.scheme_id();
    let slice_bytes = if total_byte_length == 0 {
        Vec::new()
    } else {
        vec![fill; slice_len]
    };
    build_merkle_verified_slice_product(MerkleVerifiedSliceProductConstructorParamsOverrides {
        form: Some(form),
        view: Some(build_merkle_verified_slice_view(
            MerkleVerifiedSliceViewOverrides {
                scheme_id: Some(scheme_id),
                disclosure_mode: Some(form.disclosure_mode()),
                root: Some(root),
                total_byte_length: Some(total_byte_length),
                slice_start: Some(if total_byte_length == 0 {
                    0
                } else {
                    slice_start
                }),
                slice_bytes: Some(slice_bytes),
                ..Default::default()
            },
        )),
    })
}

/// Composes a `proptest` strategy emitting valid [`MerkleVerifiedSliceProduct`] instances for `form`.
pub fn arb_merkle_verified_slice_product(
    form: MerkleVerifiedSliceForm,
) -> BoxedStrategy<MerkleVerifiedSliceProduct> {
    let scheme_id = form.scheme_id();
    let leaf_usize = scheme_id.leaf_byte_length();
    let leaf_u64 = u64::try_from(leaf_usize).expect("leaf bytes fit in u64");
    let cases = prop_oneof![
        Just((0_u64, 0_u64, 0_usize)),
        Just((1_u64, 0_u64, 1_usize)),
        Just((leaf_u64, 0_u64, leaf_usize)),
        Just((leaf_u64 + 1, leaf_u64, 1_usize)),
        Just((leaf_u64 * 2 + 23, 0_u64, leaf_usize * 2 + 23)),
        Just((leaf_u64 * 2 + 23, 17_u64, leaf_usize + 5)),
        Just((leaf_u64 * 1_024, 0_u64, leaf_usize * 4)),
        (
            1_u64..=(leaf_u64 * 8),
            0_u64..16_u64,
            1_usize..=leaf_usize * 2
        )
            .prop_map(|(total, start_seed, raw_len)| {
                let start = start_seed % total;
                let max_rem = usize::try_from(total - start).unwrap_or(1);
                (total, start, raw_len.min(max_rem).max(1))
            }),
    ];
    (arb_merkle_root_for_scheme(scheme_id), cases, any::<u8>())
        .prop_map(move |(root, (total, start, len), fill)| {
            slice_product_from_range(form, root, total, start, len, fill)
        })
        .boxed()
}

/// Emits deterministic boundary plus seeded interior [`MerkleVerifiedSliceProduct`] samples for `form`.
pub fn build_merkle_verified_slice_form_samples(
    form: MerkleVerifiedSliceForm,
    params: MerkleFormSampleParams,
) -> Vec<MerkleVerifiedSliceProduct> {
    let scheme_id = form.scheme_id();
    let leaf_usize = scheme_id.leaf_byte_length();
    let leaf_u64 = u64::try_from(leaf_usize).expect("leaf bytes fit in u64");
    let root = canonical_root_for_scheme(scheme_id, 0x6B);
    let boundary_ranges = [
        (0_u64, 0_u64, 0_usize),
        (1_u64, 0_u64, 1_usize),
        (leaf_u64, 0_u64, leaf_usize),
        (leaf_u64 + 1, leaf_u64, 1_usize),
        (leaf_u64 * 2 + 23, leaf_u64, leaf_usize + 23),
        (leaf_u64 * 2 + 23, 17_u64, leaf_usize + 5),
        (leaf_u64 * 1_024, 0_u64, leaf_usize * 4),
    ];
    let mut samples: Vec<MerkleVerifiedSliceProduct> = boundary_ranges
        .into_iter()
        .map(|(total, start, len)| slice_product_from_range(form, root, total, start, len, 0x52))
        .collect();
    let strategy = arb_merkle_verified_slice_product(form);
    samples.extend(draw_seeded_samples(&strategy, params));
    samples
}

fn build_challenge_for_geometry(
    form: MerkleCustodyChallengeForm,
    nonce: [u8; CUSTODY_CHALLENGE_NONCE_BYTES],
    target_root: MerkleRoot,
    total_byte_length: u64,
    challenged_leaf_index: u64,
    fill: u8,
) -> MerkleCustodyChallengeProduct {
    let scheme_id = form.scheme_id();
    let view = match form {
        MerkleCustodyChallengeForm::Request { .. } => {
            MerkleCustodyChallengeView::Request(build_merkle_custody_challenge_request_view(
                MerkleCustodyChallengeRequestViewOverrides {
                    scheme_id: Some(scheme_id),
                    challenge_nonce: Some(nonce),
                    target_root: Some(target_root),
                    total_byte_length: Some(total_byte_length),
                    challenged_leaf_index: Some(challenged_leaf_index),
                    expected_leaf_byte_length: None,
                },
            ))
        }
        MerkleCustodyChallengeForm::AuditPacket { .. } => {
            let mut pkt = build_merkle_custody_challenge_audit_packet_view(
                MerkleCustodyChallengeAuditPacketViewOverrides {
                    scheme_id: Some(scheme_id),
                    challenge_nonce: Some(nonce),
                    target_root: Some(target_root),
                    total_byte_length: Some(total_byte_length),
                    challenged_leaf_index: Some(challenged_leaf_index),
                    ..Default::default()
                },
            );
            pkt.leaf_bytes.fill(fill);
            MerkleCustodyChallengeView::AuditPacket(pkt)
        }
    };
    build_merkle_custody_challenge_product(
        MerkleCustodyChallengeProductConstructorParamsOverrides {
            form: Some(form),
            view: Some(view),
        },
    )
}

pub(super) fn arb_non_zero_nonce() -> BoxedStrategy<[u8; CUSTODY_CHALLENGE_NONCE_BYTES]> {
    let mut min_nonce = [0_u8; CUSTODY_CHALLENGE_NONCE_BYTES];
    min_nonce[0] = 1;
    prop_oneof![
        Just(min_nonce),
        Just([0xFF_u8; CUSTODY_CHALLENGE_NONCE_BYTES]),
        any::<[u8; CUSTODY_CHALLENGE_NONCE_BYTES]>().prop_map(|mut n| {
            if n == [0_u8; CUSTODY_CHALLENGE_NONCE_BYTES] {
                n[0] = 1;
            }
            n
        }),
    ]
    .boxed()
}

fn arb_challenge_geometry(scheme_id: CommitmentSchemeId) -> BoxedStrategy<LeafGeometryParams> {
    let leaf_u64 = u64::try_from(scheme_id.leaf_byte_length()).expect("leaf bytes fit in u64");
    prop_oneof![
        Just(LeafGeometryParams {
            total_byte_length: 0,
            leaf_index: 0,
        }),
        Just(LeafGeometryParams {
            total_byte_length: 1,
            leaf_index: 0,
        }),
        Just(LeafGeometryParams {
            total_byte_length: leaf_u64,
            leaf_index: 0,
        }),
        Just(LeafGeometryParams {
            total_byte_length: leaf_u64 + 1,
            leaf_index: 1,
        }),
        Just(LeafGeometryParams {
            total_byte_length: leaf_u64 * 2 + 9,
            leaf_index: 0,
        }),
        Just(LeafGeometryParams {
            total_byte_length: leaf_u64 * 2 + 9,
            leaf_index: 2,
        }),
        Just(LeafGeometryParams {
            total_byte_length: leaf_u64 * 512,
            leaf_index: 17,
        }),
        (1_u64..=(leaf_u64 * 32), any::<u64>()).prop_map(move |(total_byte_length, raw_idx)| {
            let leaves = scheme_id.total_leaf_count(total_byte_length);
            LeafGeometryParams {
                total_byte_length,
                leaf_index: raw_idx % leaves,
            }
        }),
    ]
    .boxed()
}

/// Composes a `proptest` strategy emitting valid [`MerkleCustodyChallengeProduct`] instances for `form`.
pub fn arb_merkle_custody_challenge_product(
    form: MerkleCustodyChallengeForm,
) -> BoxedStrategy<MerkleCustodyChallengeProduct> {
    let scheme_id = form.scheme_id();
    (
        arb_non_zero_nonce(),
        arb_merkle_root_for_scheme(scheme_id),
        arb_challenge_geometry(scheme_id),
        any::<u8>(),
    )
        .prop_map(move |(nonce, root, geom, fill)| {
            build_challenge_for_geometry(
                form,
                nonce,
                root,
                geom.total_byte_length,
                geom.leaf_index,
                fill,
            )
        })
        .boxed()
}

/// Composes a `proptest` strategy emitting relationally matched [`RelatedMerkleCustodyChallengePair`] tuples.
pub fn arb_related_merkle_custody_challenge_pair(
    params: RelatedCustodyChallengeStrategyParams,
) -> BoxedStrategy<RelatedMerkleCustodyChallengePair> {
    let req_form = MerkleCustodyChallengeForm::Request {
        scheme_id: params.scheme_id,
        codec_kind: params.request_codec_kind,
    };
    let audit_form = MerkleCustodyChallengeForm::AuditPacket {
        scheme_id: params.scheme_id,
        codec_kind: params.audit_packet_codec_kind,
    };
    (
        arb_non_zero_nonce(),
        arb_merkle_root_for_scheme(params.scheme_id),
        arb_challenge_geometry(params.scheme_id),
        any::<u8>(),
    )
        .prop_map(move |(nonce, root, geom, fill)| {
            let request = build_challenge_for_geometry(
                req_form,
                nonce,
                root,
                geom.total_byte_length,
                geom.leaf_index,
                fill,
            );
            let audit_packet = build_challenge_for_geometry(
                audit_form,
                nonce,
                root,
                geom.total_byte_length,
                geom.leaf_index,
                fill,
            );
            RelatedMerkleCustodyChallengePair {
                request,
                audit_packet,
            }
        })
        .boxed()
}

/// Emits deterministic boundary plus seeded interior [`MerkleCustodyChallengeProduct`] samples for `form`.
pub fn build_merkle_custody_challenge_form_samples(
    form: MerkleCustodyChallengeForm,
    params: MerkleFormSampleParams,
) -> Vec<MerkleCustodyChallengeProduct> {
    let scheme_id = form.scheme_id();
    let leaf_u64 = u64::try_from(scheme_id.leaf_byte_length()).expect("leaf bytes fit in u64");
    let nonce = [0xA7_u8; CUSTODY_CHALLENGE_NONCE_BYTES];
    let root = canonical_root_for_scheme(scheme_id, 0x3E);
    let geometries = [
        LeafGeometryParams {
            total_byte_length: 0,
            leaf_index: 0,
        },
        LeafGeometryParams {
            total_byte_length: 1,
            leaf_index: 0,
        },
        LeafGeometryParams {
            total_byte_length: leaf_u64,
            leaf_index: 0,
        },
        LeafGeometryParams {
            total_byte_length: leaf_u64 + 1,
            leaf_index: 1,
        },
        LeafGeometryParams {
            total_byte_length: leaf_u64 * 2 + 9,
            leaf_index: 0,
        },
        LeafGeometryParams {
            total_byte_length: leaf_u64 * 2 + 9,
            leaf_index: 2,
        },
        LeafGeometryParams {
            total_byte_length: leaf_u64 * 512,
            leaf_index: 17,
        },
    ];
    let mut samples: Vec<MerkleCustodyChallengeProduct> = geometries
        .into_iter()
        .map(|geom| {
            build_challenge_for_geometry(
                form,
                nonce,
                root,
                geom.total_byte_length,
                geom.leaf_index,
                0x61,
            )
        })
        .collect();
    let strategy = arb_merkle_custody_challenge_product(form);
    samples.extend(draw_seeded_samples(&strategy, params));
    samples
}

/// Emits deterministic boundary plus seeded interior [`RelatedMerkleCustodyChallengePair`] samples.
pub fn build_related_merkle_custody_challenge_samples(
    strategy_params: RelatedCustodyChallengeStrategyParams,
    sample_params: MerkleFormSampleParams,
) -> Vec<RelatedMerkleCustodyChallengePair> {
    let req_form = MerkleCustodyChallengeForm::Request {
        scheme_id: strategy_params.scheme_id,
        codec_kind: strategy_params.request_codec_kind,
    };
    let audit_form = MerkleCustodyChallengeForm::AuditPacket {
        scheme_id: strategy_params.scheme_id,
        codec_kind: strategy_params.audit_packet_codec_kind,
    };
    let leaf_u64 =
        u64::try_from(strategy_params.scheme_id.leaf_byte_length()).expect("leaf bytes fit in u64");
    let nonce = [0xC3_u8; CUSTODY_CHALLENGE_NONCE_BYTES];
    let root = canonical_root_for_scheme(strategy_params.scheme_id, 0x8D);
    let geometries = [
        LeafGeometryParams {
            total_byte_length: 0,
            leaf_index: 0,
        },
        LeafGeometryParams {
            total_byte_length: leaf_u64 + 1,
            leaf_index: 1,
        },
        LeafGeometryParams {
            total_byte_length: leaf_u64 * 2 + 9,
            leaf_index: 2,
        },
        LeafGeometryParams {
            total_byte_length: leaf_u64 * 512,
            leaf_index: 17,
        },
    ];
    let mut samples: Vec<RelatedMerkleCustodyChallengePair> = geometries
        .into_iter()
        .map(|geom| RelatedMerkleCustodyChallengePair {
            request: build_challenge_for_geometry(
                req_form,
                nonce,
                root,
                geom.total_byte_length,
                geom.leaf_index,
                0x45,
            ),
            audit_packet: build_challenge_for_geometry(
                audit_form,
                nonce,
                root,
                geom.total_byte_length,
                geom.leaf_index,
                0x45,
            ),
        })
        .collect();
    let strategy = arb_related_merkle_custody_challenge_pair(strategy_params);
    samples.extend(draw_seeded_samples(&strategy, sample_params));
    samples
}
