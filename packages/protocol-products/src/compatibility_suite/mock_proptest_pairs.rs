//! Seeded `proptest` locator/sidecar strategies and admitted `(ReleaseCompatibilitySetProduct, DeploymentHashCardProduct)` pair generators for [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::fmt::Write;

use proptest::prelude::{Just, Strategy, any};
use proptest::prop_oneof;
use proptest::strategy::Union;

use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, ParameterSetDigest,
    ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor, ParameterSetDigestView,
};
use crate::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
};
use crate::swarm_locators::{
    BTIH_V1_BYTE_LENGTH, BitTorrentV1LocatorView, MerkleStreamLocatorView, SwarmCodecKind,
    SwarmLocatorForm, SwarmLocatorPayloadView, SwarmLocatorProduct,
    SwarmLocatorProductConstructorParams, SwarmLocatorTargetView, SwarmLocatorView,
};

use super::interface::{
    DeploymentHashCardFormDescriptor, MAX_HASH_CARD_LIVE_PARAMETER_SETS,
    MAX_LOCATORS_PER_SWARM_OBJECT, ReleaseCompatibilitySetFormDescriptor,
    SidecarBindingVecStrategy, SwarmLocatorVecStrategy,
};
use super::interface_error::{
    RelatedReleaseAndHashCardPair, RelatedReleaseAndHashCardPairStrategy,
};
use super::interface_hash_card::DeploymentHashCardReceiptParams;
use super::interface_products::HashCardSidecarBindingView;
use super::mock_proptest_hash_card::arb_deployment_hash_card_product_for_form;
use super::mock_release_and_conformance::build_admitting_release_set_for_statement;

fn encode_hex_20(btih: [u8; BTIH_V1_BYTE_LENGTH]) -> String {
    let mut out = String::with_capacity(BTIH_V1_BYTE_LENGTH * 2);
    for byte in btih {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn build_distinct_locator(
    target: SwarmLocatorTargetView,
    scheme_id: CommitmentSchemeId,
    index: usize,
    seed_byte: u8,
) -> SwarmLocatorProduct {
    let codec_kind = if index.is_multiple_of(2) {
        SwarmCodecKind::EvmAbi
    } else {
        SwarmCodecKind::FieldFrame
    };
    let use_bt = !index.is_multiple_of(2);
    let idx_u8 = u8::try_from(index + 1).expect("locator index fits in u8");
    if use_bt {
        let mut btih = [seed_byte.max(1); BTIH_V1_BYTE_LENGTH];
        btih[0] = idx_u8;
        let magnet_uri = format!("magnet:?xt=urn:btih:{}", encode_hex_20(btih));
        let form = match &target {
            SwarmLocatorTargetView::DeploymentCiphertext { .. } => {
                SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                    scheme_id,
                    codec_kind,
                }
            }
            SwarmLocatorTargetView::RootOnly { .. }
            | SwarmLocatorTargetView::DeploymentSidecar { .. } => {
                SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                    scheme_id,
                    codec_kind,
                }
            }
        };
        SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
            form,
            view: SwarmLocatorView {
                target,
                addressing: SwarmLocatorPayloadView::BitTorrentV1(BitTorrentV1LocatorView {
                    btih,
                    magnet_uri,
                }),
            },
        })
        .expect("BitTorrentV1 locator builds validly")
    } else {
        let relay_hint_uri = if index == 0 {
            None
        } else {
            Some(format!(
                "https://relay-{idx_u8}.chaintorrent.example/stream"
            ))
        };
        let form = match &target {
            SwarmLocatorTargetView::DeploymentCiphertext { .. } => {
                SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                    scheme_id,
                    codec_kind,
                }
            }
            SwarmLocatorTargetView::RootOnly { .. }
            | SwarmLocatorTargetView::DeploymentSidecar { .. } => {
                SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                    scheme_id,
                    codec_kind,
                }
            }
        };
        SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
            form,
            view: SwarmLocatorView {
                target,
                addressing: SwarmLocatorPayloadView::MerkleStreamNative(MerkleStreamLocatorView {
                    relay_hint_uri,
                }),
            },
        })
        .expect("MerkleStreamNative locator builds validly")
    }
}

pub(super) fn arb_ciphertext_locators(
    deployment_id: DeploymentId,
    ciphertext_root: MerkleRoot,
) -> SwarmLocatorVecStrategy {
    let scheme_id = ciphertext_root.scheme_id();
    let count_strategy = prop_oneof![
        Just(1_usize),
        Just(MAX_LOCATORS_PER_SWARM_OBJECT),
        2_usize..=4_usize,
    ];
    (count_strategy, 1_u8..=u8::MAX)
        .prop_map(move |(count, seed_byte)| {
            (0..count)
                .map(|idx| {
                    build_distinct_locator(
                        SwarmLocatorTargetView::DeploymentCiphertext {
                            deployment_id: deployment_id.clone(),
                            object_root: ciphertext_root,
                        },
                        scheme_id,
                        idx,
                        seed_byte,
                    )
                })
                .collect()
        })
        .boxed()
}

pub(super) fn arb_live_sidecars(
    deployment_id: DeploymentId,
    scheme_id: CommitmentSchemeId,
) -> SidecarBindingVecStrategy {
    let sidecar_count_strategy = prop_oneof![
        Just(1_usize),
        Just(MAX_HASH_CARD_LIVE_PARAMETER_SETS),
        2_usize..=4_usize,
    ];
    let loc_count_strategy = prop_oneof![
        Just(1_usize),
        Just(2_usize),
        Just(MAX_LOCATORS_PER_SWARM_OBJECT),
    ];
    (sidecar_count_strategy, loc_count_strategy, 1_u8..=u8::MAX)
        .prop_map(move |(sidecar_count, loc_count, seed_byte)| {
            let eff_loc_count = if sidecar_count > 8 {
                loc_count.min(2)
            } else {
                loc_count
            };
            let mut out = Vec::with_capacity(sidecar_count);
            for s_idx in 0..sidecar_count {
                let tag = u8::try_from(s_idx + 1).expect("sidecar index fits in u8");
                let mut param_bytes = [seed_byte; BYTES64_IDENTIFIER_BYTES];
                param_bytes[0] = tag;
                let parameter_set_digest =
                    ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
                        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                        view: ParameterSetDigestView { bytes: param_bytes },
                    })
                    .expect("distinct ParameterSetDigest valid");
                let mut root_bytes = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
                let active_len = match scheme_id {
                    CommitmentSchemeId::CtMerkle512_4kV1 => MERKLE_ROOT_BYTE_LENGTH,
                    CommitmentSchemeId::Blake3Bao1k => 32,
                };
                root_bytes[..active_len].fill(seed_byte);
                root_bytes[0] = tag;
                let sidecar_root = MerkleRoot::try_new(MerkleRootConstructorParams {
                    scheme_id,
                    bytes: root_bytes,
                })
                .expect("sidecar MerkleRoot valid");
                let sidecar_locators = (0..eff_loc_count)
                    .map(|l_idx| {
                        build_distinct_locator(
                            SwarmLocatorTargetView::DeploymentSidecar {
                                deployment_id: deployment_id.clone(),
                                parameter_set_digest: parameter_set_digest.clone(),
                                object_root: sidecar_root,
                            },
                            scheme_id,
                            l_idx,
                            seed_byte,
                        )
                    })
                    .collect();
                out.push(HashCardSidecarBindingView {
                    parameter_set_digest,
                    sidecar_root,
                    sidecar_locators,
                });
            }
            out
        })
        .boxed()
}

/// Multi-sample seeded `proptest` generator for admitted `(ReleaseCompatibilitySetProduct, DeploymentHashCardProduct)` pairs under `hash_card_form`.
pub fn arb_admitted_release_and_hash_card_pair_for_form(
    hash_card_form: DeploymentHashCardFormDescriptor,
) -> RelatedReleaseAndHashCardPairStrategy {
    (
        arb_deployment_hash_card_product_for_form(hash_card_form),
        any::<bool>(),
        1_u8..=u8::MAX,
    )
        .prop_map(|(hash_card, prefer_pq_only, digest_fill)| {
            let hc_view = hash_card
                .decode_receipt(DeploymentHashCardReceiptParams {
                    accepted_form: hash_card.form_descriptor(),
                    admitted_release_set: None,
                })
                .expect("seeded hash_card decodes cleanly");
            let release_form = if prefer_pq_only
                && hc_view
                    .compatibility_statement
                    .form_descriptor()
                    .uses_lattice_algebra()
            {
                ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly
            } else {
                ReleaseCompatibilitySetFormDescriptor::DualStage
            };
            let release_set = build_admitting_release_set_for_statement(
                release_form,
                &hc_view.compatibility_statement,
                digest_fill,
            );
            RelatedReleaseAndHashCardPair {
                release_set,
                hash_card,
            }
        })
        .boxed()
}

/// Multi-sample seeded `proptest` generator spanning admitted `(ReleaseCompatibilitySetProduct, DeploymentHashCardProduct)` pairs across all `4` closed [`DeploymentHashCardFormDescriptor`] variants.
pub fn arb_admitted_release_and_hash_card_pair() -> RelatedReleaseAndHashCardPairStrategy {
    Union::new(
        DeploymentHashCardFormDescriptor::ALL
            .into_iter()
            .map(arb_admitted_release_and_hash_card_pair_for_form),
    )
    .boxed()
}
