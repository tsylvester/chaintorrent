//! Multi-sample deterministic seeded `proptest` product-form builders and sample-batch emitters for
//! [`SwarmLocatorProduct`].

#![allow(clippy::expect_used)]

use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;
use proptest::strategy::{Union, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use crate::deployment_identity::{arb_deployment_id, arb_parameter_set_digest};
use crate::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
};

use super::interface::{
    BTIH_V1_BYTE_LENGTH, MAX_MAGNET_URI_BYTES, MAX_RELAY_HINT_URI_BYTES, MIN_MAGNET_URI_BYTES,
    SwarmLocatorKind, SwarmLocatorScope,
};
use super::interface_products::{
    BitTorrentV1LocatorView, MerkleStreamLocatorView, SwarmLocatorForm, SwarmLocatorPayloadView,
    SwarmLocatorProduct, SwarmLocatorProductConstructorParams, SwarmLocatorTargetView,
    SwarmLocatorView,
};
use super::mock::{
    SwarmFormSampleParams, default_locator_target_for_scope_and_scheme,
    format_canonical_magnet_for_btih,
};

pub(super) const LOWER_ALPHA_DIGITS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";

pub(super) fn draw_seeded_samples<T: std::fmt::Debug>(
    strategy: &BoxedStrategy<T>,
    params: SwarmFormSampleParams,
) -> Vec<T> {
    let count = usize::try_from(params.seeded_cases).expect("u32 seeded_cases fits in usize");
    let config = Config {
        failure_persistence: None,
        ..Config::default()
    };
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &params.seed);
    let mut runner = TestRunner::new_with_rng(config, rng);
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let tree = strategy
            .new_tree(&mut runner)
            .expect("valid swarm_locators product-form strategy builds seeded value tree");
        out.push(tree.current());
    }
    out
}

pub(super) fn arb_non_zero_fixed_bytes<const N: usize>() -> BoxedStrategy<[u8; N]> {
    let mut min_non_zero = [0_u8; N];
    if let Some(last) = min_non_zero.last_mut() {
        *last = 1_u8;
    }
    let mut high_bit = [0_u8; N];
    high_bit[0] = 0x80_u8;
    let max_all_ff = [0xFF_u8; N];
    let interior = (0_usize..N, 1_u8..=u8::MAX, collection::vec(any::<u8>(), N)).prop_map(
        move |(idx, nz, raw)| {
            let mut arr = [0_u8; N];
            arr.copy_from_slice(&raw);
            arr[idx] = nz;
            arr
        },
    );
    prop_oneof![
        Just(min_non_zero),
        Just(high_bit),
        Just(max_all_ff),
        interior,
    ]
    .boxed()
}

pub(super) fn arb_merkle_root_for_scheme(
    scheme_id: CommitmentSchemeId,
) -> BoxedStrategy<MerkleRoot> {
    let mut min_bytes = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
    min_bytes[0] = 1_u8;
    let max_bytes = match scheme_id {
        CommitmentSchemeId::CtMerkle512_4kV1 => [0xFF_u8; MERKLE_ROOT_BYTE_LENGTH],
        CommitmentSchemeId::Blake3Bao1k => {
            let mut arr = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
            arr[..32].fill(0xFF_u8);
            arr
        }
    };
    let interior = (any::<[u8; 32]>(), any::<[u8; 32]>()).prop_map(move |(mut lo, hi)| {
        if lo == [0_u8; 32] && (scheme_id == CommitmentSchemeId::Blake3Bao1k || hi == [0_u8; 32]) {
            lo[0] = 1_u8;
        }
        let mut out = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
        out[..32].copy_from_slice(&lo);
        if scheme_id == CommitmentSchemeId::CtMerkle512_4kV1 {
            out[32..].copy_from_slice(&hi);
        }
        out
    });
    prop_oneof![Just(min_bytes), Just(max_bytes), interior]
        .prop_map(move |bytes| {
            MerkleRoot::try_new(MerkleRootConstructorParams { scheme_id, bytes })
                .expect("generated root bytes satisfy scheme MerkleRoot invariants")
        })
        .boxed()
}

fn arb_locator_target(
    scope: SwarmLocatorScope,
    scheme_id: CommitmentSchemeId,
) -> BoxedStrategy<SwarmLocatorTargetView> {
    let root_strategy = arb_merkle_root_for_scheme(scheme_id);
    match scope {
        SwarmLocatorScope::RootOnly => root_strategy
            .prop_map(|object_root| SwarmLocatorTargetView::RootOnly { object_root })
            .boxed(),
        SwarmLocatorScope::DeploymentCiphertext => (arb_deployment_id(), root_strategy)
            .prop_map(
                |(deployment_id, object_root)| SwarmLocatorTargetView::DeploymentCiphertext {
                    deployment_id,
                    object_root,
                },
            )
            .boxed(),
        SwarmLocatorScope::DeploymentSidecar => (
            arb_deployment_id(),
            arb_parameter_set_digest(),
            root_strategy,
        )
            .prop_map(|(deployment_id, parameter_set_digest, object_root)| {
                SwarmLocatorTargetView::DeploymentSidecar {
                    deployment_id,
                    parameter_set_digest,
                    object_root,
                }
            })
            .boxed(),
    }
}

pub(super) fn max_length_magnet_suffix() -> String {
    let prefix = "&dn=";
    let pad_len = MAX_MAGNET_URI_BYTES
        .saturating_sub(MIN_MAGNET_URI_BYTES)
        .saturating_sub(prefix.len());
    format!("{prefix}{}", "a".repeat(pad_len))
}

pub(super) fn max_length_relay_hint_uri() -> String {
    let base = "https://relay.chaintorrent.example:65535/";
    let pad_len = MAX_RELAY_HINT_URI_BYTES.saturating_sub(base.len());
    format!("{base}{}", "r".repeat(pad_len))
}

fn arb_bittorrent_v1_payload() -> BoxedStrategy<SwarmLocatorPayloadView> {
    let btih_strategy = arb_non_zero_fixed_bytes::<BTIH_V1_BYTE_LENGTH>();
    let suffix_strategy = prop_oneof![
        Just(String::new()),
        Just(max_length_magnet_suffix()),
        Just(String::from(
            "&dn=object.bin&tr=https://tracker.chaintorrent.example/announce"
        )),
        collection::vec(0_usize..LOWER_ALPHA_DIGITS.len(), 1..=64).prop_map(|indices| {
            let token: String = indices
                .into_iter()
                .map(|idx| char::from(LOWER_ALPHA_DIGITS[idx]))
                .collect();
            format!("&dn={token}")
        }),
    ];
    (btih_strategy, suffix_strategy)
        .prop_map(|(btih, suffix)| {
            let magnet_uri = format_canonical_magnet_for_btih(btih, &suffix);
            SwarmLocatorPayloadView::BitTorrentV1(BitTorrentV1LocatorView { btih, magnet_uri })
        })
        .boxed()
}

fn arb_merkle_stream_payload() -> BoxedStrategy<SwarmLocatorPayloadView> {
    let min_hint = String::from("iroh://a.b");
    let max_hint = max_length_relay_hint_uri();
    let quic_hint = String::from("quic://relay-node.chaintorrent.example:4433/v1");
    let interior_hint = (
        prop_oneof![Just("https://"), Just("quic://"), Just("iroh://"),],
        collection::vec(0_usize..LOWER_ALPHA_DIGITS.len(), 1..=20),
        1_u16..=65_535_u16,
    )
        .prop_map(|(scheme, host_indices, port)| {
            let label: String = host_indices
                .into_iter()
                .map(|idx| char::from(LOWER_ALPHA_DIGITS[idx]))
                .collect();
            format!("{scheme}node{label}.example:{port}")
        });
    prop_oneof![
        Just(None),
        Just(Some(min_hint)),
        Just(Some(max_hint)),
        Just(Some(quic_hint)),
        interior_hint.prop_map(Some),
    ]
    .prop_map(|relay_hint_uri| {
        SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView { relay_hint_uri })
    })
    .boxed()
}

/// Multi-sample seeded `proptest` form builder for [`SwarmLocatorProduct`] under `form`.
pub fn arb_swarm_locator_product_for_form(
    form: SwarmLocatorForm,
) -> BoxedStrategy<SwarmLocatorProduct> {
    let target_strategy = arb_locator_target(form.scope(), form.scheme_id());
    let payload_strategy = match form.locator_kind() {
        SwarmLocatorKind::BitTorrentV1 => arb_bittorrent_v1_payload(),
        SwarmLocatorKind::MerkleStreamNative => arb_merkle_stream_payload(),
    };
    (target_strategy, payload_strategy)
        .prop_map(move |(target, addressing)| {
            SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
                form,
                view: SwarmLocatorView { target, addressing },
            })
            .expect("generated SwarmLocatorView satisfies SwarmLocatorProduct::try_new")
        })
        .boxed()
}

/// Multi-sample seeded `proptest` form builder covering all `24` [`SwarmLocatorForm::ALL`] variants.
pub fn arb_swarm_locator_product() -> BoxedStrategy<SwarmLocatorProduct> {
    let arms: Vec<BoxedStrategy<SwarmLocatorProduct>> = SwarmLocatorForm::ALL
        .into_iter()
        .map(arb_swarm_locator_product_for_form)
        .collect();
    Union::new(arms).boxed()
}

/// Emits deterministic boundary extremes plus `params.seeded_cases` seeded interior [`SwarmLocatorProduct`] instances for `form`.
pub fn build_swarm_locator_form_samples(
    form: SwarmLocatorForm,
    params: SwarmFormSampleParams,
) -> Vec<SwarmLocatorProduct> {
    let target = default_locator_target_for_scope_and_scheme(form.scope(), form.scheme_id());
    let boundary_payloads: Vec<SwarmLocatorPayloadView> = match form.locator_kind() {
        SwarmLocatorKind::BitTorrentV1 => {
            let mut min_btih = [0_u8; BTIH_V1_BYTE_LENGTH];
            if let Some(last) = min_btih.last_mut() {
                *last = 1_u8;
            }
            let max_btih = [0xFF_u8; BTIH_V1_BYTE_LENGTH];
            vec![
                SwarmLocatorPayloadView::BitTorrentV1(BitTorrentV1LocatorView {
                    btih: min_btih,
                    magnet_uri: format_canonical_magnet_for_btih(min_btih, ""),
                }),
                SwarmLocatorPayloadView::BitTorrentV1(BitTorrentV1LocatorView {
                    btih: max_btih,
                    magnet_uri: format_canonical_magnet_for_btih(
                        max_btih,
                        &max_length_magnet_suffix(),
                    ),
                }),
            ]
        }
        SwarmLocatorKind::MerkleStreamNative => vec![
            SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
                relay_hint_uri: None,
            }),
            SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
                relay_hint_uri: Some(String::from("iroh://a.b")),
            }),
            SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
                relay_hint_uri: Some(max_length_relay_hint_uri()),
            }),
        ],
    };
    let mut samples: Vec<SwarmLocatorProduct> = boundary_payloads
        .into_iter()
        .map(|addressing| {
            SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
                form,
                view: SwarmLocatorView {
                    target: target.clone(),
                    addressing,
                },
            })
            .expect("boundary SwarmLocatorView encodes into SwarmLocatorProduct")
        })
        .collect();
    let strategy = arb_swarm_locator_product_for_form(form);
    samples.extend(draw_seeded_samples(&strategy, params));
    samples
}
