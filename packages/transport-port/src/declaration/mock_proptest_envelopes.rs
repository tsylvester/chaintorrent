//! Multi-sample deterministic seeded `proptest` form builders for [`TransportTransferEnvelope`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;
use protocol_products::merkle_commitment::{
    DecodeMerkleOutboardParams, MerkleOutboardProduct,
    MerkleOutboardProductConstructorParamsOverrides, MerkleOutboardViewOverrides,
    arb_merkle_outboard_product, arb_merkle_root_product, arb_merkle_verified_slice_product,
    build_merkle_outboard_product, build_merkle_outboard_view,
};
use protocol_products::piece_geometry::{
    MIN_PIECE_SIZE_BYTES, PieceIndex, PieceIndexConstructorParamsOverrides, build_piece_index,
};
use protocol_products::swarm_locators::{
    CandidatePeerPolicy, DecodeSwarmLocatorParams, SwarmCodecKind, SwarmLocatorKind,
    SwarmLocatorPayloadView, arb_candidate_peer_product_for_form,
    arb_swarm_locator_product_for_form,
};

use super::interface::{
    MAX_TRANSPORT_CANDIDATE_PEERS, MAX_TRANSPORT_LOCATOR_SET_COUNT,
    MAX_TRANSPORT_PIECE_BATCH_COUNT, MAX_TRANSPORT_PIECE_PAYLOAD_BYTES,
    MAX_VERIFIED_SLICES_PER_PIECE, TransportObjectTargetForm, TransportTransferEnvelopeForm,
};
use super::interface_envelopes::{
    ObjectSeedingEnvelopeConstructorParams, ObjectSeedingTransferEnvelope,
    PieceAcquisitionEnvelopeConstructorParams, PieceAcquisitionSelection,
    PieceAcquisitionTransferEnvelope, RootToLocatorTranslationEnvelope,
    RootToLocatorTranslationEnvelopeConstructorParams, TransportTransferEnvelope,
};
use super::interface_products::SwarmObjectTarget;
use super::mock::DEFAULT_OUTBOARD_FILL_BYTE;
use super::mock_proptest::{
    arb_identity_for_kind, arb_swarm_object_target_for_form, build_locator_set_for_target,
    build_payload_for_piece_indices, build_peer_set_for_target, build_target_for_explicit_extent,
    max_piece_size_u32, select_ascending_window, slice_fill_from_sample,
};

pub(super) fn rebind_outboard_to_target(
    target: &SwarmObjectTarget,
    sample_outboard: &MerkleOutboardProduct,
) -> MerkleOutboardProduct {
    let outboard_form = target.form().merkle_outboard_form();
    let decoded = sample_outboard
        .decode_receipt(DecodeMerkleOutboardParams {
            accepted_form: outboard_form,
        })
        .expect("arb_merkle_outboard_product sample decodes cleanly");
    let fill = decoded
        .view
        .outboard_bytes
        .get(8)
        .copied()
        .unwrap_or(DEFAULT_OUTBOARD_FILL_BYTE);
    let scheme_id = outboard_form.scheme_id();
    let total_byte_length = target.total_byte_length();
    let expected_len = scheme_id
        .expected_outboard_byte_length(total_byte_length)
        .expect("outboard-bounded target fits MAX_OUTBOARD_PAYLOAD_BYTES");
    let mut outboard_bytes = vec![fill; expected_len];
    outboard_bytes[..8].copy_from_slice(&total_byte_length.to_le_bytes());
    build_merkle_outboard_product(MerkleOutboardProductConstructorParamsOverrides {
        form: Some(outboard_form),
        view: Some(build_merkle_outboard_view(MerkleOutboardViewOverrides {
            scheme_id: Some(scheme_id),
            disclosure_mode: Some(outboard_form.disclosure_mode()),
            root: Some(target.decoded_root()),
            total_byte_length: Some(total_byte_length),
            outboard_bytes: Some(outboard_bytes),
        })),
    })
}

fn arb_outboard_bounded_target_for_form(
    form: TransportObjectTargetForm,
    max_pieces: u64,
) -> BoxedStrategy<SwarmObjectTarget> {
    let max_piece = max_piece_size_u32();
    let extent_arm = prop_oneof![
        3 => Just((MIN_PIECE_SIZE_BYTES, 0_u64)),
        3 => Just((MIN_PIECE_SIZE_BYTES, 1_u64)),
        4 => Just((MIN_PIECE_SIZE_BYTES, u64::from(MIN_PIECE_SIZE_BYTES))),
        4 => (2_u64..=6_u64.min(max_pieces.max(2)))
            .prop_map(|pieces| (MIN_PIECE_SIZE_BYTES, pieces * u64::from(MIN_PIECE_SIZE_BYTES))),
        3 => (1_u64..=(u64::from(MIN_PIECE_SIZE_BYTES) * 4))
            .prop_map(|bytes| (MIN_PIECE_SIZE_BYTES, bytes)),
        1 => Just((max_piece, u64::from(max_piece))),
    ];
    (
        arb_identity_for_kind(form.object_kind),
        arb_merkle_root_product(form.merkle_root_form()),
        extent_arm,
    )
        .prop_map(move |(identity, object_root, (piece_bytes, total_bytes))| {
            build_target_for_explicit_extent(form, identity, object_root, piece_bytes, total_bytes)
        })
        .boxed()
}

pub(super) fn normalize_admitted_envelope_form(
    form: TransportTransferEnvelopeForm,
) -> TransportTransferEnvelopeForm {
    match form {
        TransportTransferEnvelopeForm::TranslateRootToLocator { .. } => form,
        TransportTransferEnvelopeForm::AcquireVerifiedPieces {
            target_form,
            accepted_locator_kind,
            swarm_codec_kind,
            candidate_peer_policy,
        } => TransportTransferEnvelopeForm::AcquireVerifiedPieces {
            target_form,
            accepted_locator_kind,
            swarm_codec_kind,
            candidate_peer_policy: match candidate_peer_policy {
                CandidatePeerPolicy::ObservedUnfiltered => {
                    CandidatePeerPolicy::GlobalUnicastAdmitted
                }
                CandidatePeerPolicy::LocalNetworkAdmitted
                | CandidatePeerPolicy::GlobalUnicastAdmitted => candidate_peer_policy,
            },
        },
        TransportTransferEnvelopeForm::StageVerifiedObjectForSeeding {
            target_form,
            locator_kind,
            swarm_codec_kind,
            candidate_peer_policy,
        } => TransportTransferEnvelopeForm::StageVerifiedObjectForSeeding {
            target_form,
            locator_kind,
            swarm_codec_kind,
            candidate_peer_policy: match candidate_peer_policy {
                CandidatePeerPolicy::ObservedUnfiltered => {
                    CandidatePeerPolicy::GlobalUnicastAdmitted
                }
                CandidatePeerPolicy::LocalNetworkAdmitted
                | CandidatePeerPolicy::GlobalUnicastAdmitted => candidate_peer_policy,
            },
        },
    }
}

fn admitted_transfer_envelope_forms() -> Vec<TransportTransferEnvelopeForm> {
    let mut forms = Vec::with_capacity(1_920);
    let admitted_policies = [
        CandidatePeerPolicy::LocalNetworkAdmitted,
        CandidatePeerPolicy::GlobalUnicastAdmitted,
    ];
    for target_form in TransportObjectTargetForm::ALL {
        for locator_kind in SwarmLocatorKind::ALL {
            for swarm_codec_kind in SwarmCodecKind::ALL {
                forms.push(TransportTransferEnvelopeForm::TranslateRootToLocator {
                    target_form,
                    emitted_locator_kind: locator_kind,
                    emitted_swarm_codec_kind: swarm_codec_kind,
                });
                for candidate_peer_policy in admitted_policies {
                    forms.push(TransportTransferEnvelopeForm::AcquireVerifiedPieces {
                        target_form,
                        accepted_locator_kind: locator_kind,
                        swarm_codec_kind,
                        candidate_peer_policy,
                    });
                    forms.push(
                        TransportTransferEnvelopeForm::StageVerifiedObjectForSeeding {
                            target_form,
                            locator_kind,
                            swarm_codec_kind,
                            candidate_peer_policy,
                        },
                    );
                }
            }
        }
    }
    forms
}

/// Multi-sample seeded `proptest` form builder emitting valid [`TransportTransferEnvelope`] instances for an admitted
/// `form`.
pub fn arb_transport_transfer_envelope_for_form(
    form: TransportTransferEnvelopeForm,
) -> BoxedStrategy<TransportTransferEnvelope> {
    let admitted_form = normalize_admitted_envelope_form(form);
    match admitted_form {
        TransportTransferEnvelopeForm::TranslateRootToLocator {
            target_form,
            emitted_locator_kind,
            emitted_swarm_codec_kind,
        } => {
            let max_pieces =
                u64::try_from(MAX_TRANSPORT_PIECE_BATCH_COUNT).expect("batch ceiling fits u64");
            let locator_form = target_form
                .expected_swarm_locator_form(emitted_locator_kind, emitted_swarm_codec_kind);
            (
                arb_outboard_bounded_target_for_form(target_form, max_pieces),
                arb_merkle_outboard_product(target_form.merkle_outboard_form()),
                arb_merkle_verified_slice_product(target_form.merkle_verified_slice_form()),
                arb_swarm_locator_product_for_form(locator_form),
                1_usize..=MAX_VERIFIED_SLICES_PER_PIECE,
            )
                .prop_map(
                    move |(target, sample_outboard, sample_slice, sample_loc, slice_count)| {
                        let outboard = rebind_outboard_to_target(&target, &sample_outboard);
                        let fill = slice_fill_from_sample(&target, &sample_slice);
                        let all_indices: Vec<u64> = (0..target.piece_count()).collect();
                        let verified_payload = build_payload_for_piece_indices(
                            &target,
                            &all_indices,
                            slice_count,
                            fill,
                        );
                        let relay_hint_uri = match emitted_locator_kind {
                            SwarmLocatorKind::BitTorrentV1 => None,
                            SwarmLocatorKind::MerkleStreamNative => sample_loc
                                .decode_receipt(DecodeSwarmLocatorParams {
                                    accepted_form: locator_form,
                                })
                                .ok()
                                .and_then(|dec| match dec.view.addressing {
                                    SwarmLocatorPayloadView::MerkleStreamNative(ms) => {
                                        ms.relay_hint_uri
                                    }
                                    SwarmLocatorPayloadView::BitTorrentV1(_) => None,
                                }),
                        };
                        TransportTransferEnvelope::TranslateRootToLocator(
                            RootToLocatorTranslationEnvelope::try_new(
                                RootToLocatorTranslationEnvelopeConstructorParams {
                                    form: admitted_form,
                                    target,
                                    outboard,
                                    verified_payload,
                                    relay_hint_uri,
                                },
                            )
                            .expect("generated translation envelope is valid"),
                        )
                    },
                )
                .boxed()
        }
        TransportTransferEnvelopeForm::AcquireVerifiedPieces {
            target_form,
            accepted_locator_kind,
            swarm_codec_kind,
            candidate_peer_policy,
        } => {
            let locator_form =
                target_form.expected_swarm_locator_form(accepted_locator_kind, swarm_codec_kind);
            let peer_form = admitted_form
                .candidate_peer_form()
                .expect("AcquireVerifiedPieces carries an admitted CandidatePeerForm");
            let peer_count_arm = prop_oneof![
                3 => Just(0_usize),
                4 => Just(1_usize),
                4 => 2_usize..=6_usize,
                1 => Just(MAX_TRANSPORT_CANDIDATE_PEERS),
            ];
            let sel_count_arm = prop_oneof![
                4 => Just(1_usize),
                4 => 2_usize..=8_usize,
                1 => Just(MAX_TRANSPORT_PIECE_BATCH_COUNT),
            ];
            (
                arb_swarm_object_target_for_form(target_form),
                arb_swarm_locator_product_for_form(locator_form),
                arb_candidate_peer_product_for_form(peer_form),
                1_usize..=MAX_TRANSPORT_LOCATOR_SET_COUNT,
                sel_count_arm,
                any::<u64>(),
                peer_count_arm,
            )
                .prop_map(
                    move |(
                        target,
                        sample_loc,
                        sample_peer,
                        loc_count,
                        sel_len,
                        start_seed,
                        peer_count,
                    )| {
                        let locators = build_locator_set_for_target(
                            &target,
                            accepted_locator_kind,
                            swarm_codec_kind,
                            &sample_loc,
                            loc_count,
                        );
                        let selection = if target.piece_count() == 0 {
                            PieceAcquisitionSelection::EmptyObjectRootLeaf
                        } else {
                            let piece_bytes = usize::try_from(target.piece_size_bytes())
                                .unwrap_or(MAX_TRANSPORT_PIECE_PAYLOAD_BYTES)
                                .max(1);
                            let byte_capped_len =
                                (MAX_TRANSPORT_PIECE_PAYLOAD_BYTES / piece_bytes).max(1);
                            let bounded_sel_len = sel_len.min(byte_capped_len);
                            let piece_indices: Vec<PieceIndex> = select_ascending_window(
                                target.piece_count(),
                                bounded_sel_len,
                                start_seed,
                            )
                            .into_iter()
                            .map(|index| {
                                build_piece_index(PieceIndexConstructorParamsOverrides {
                                    index: Some(index),
                                })
                            })
                            .collect();
                            PieceAcquisitionSelection::MissingPieces { piece_indices }
                        };
                        let candidate_peers = build_peer_set_for_target(
                            &target,
                            candidate_peer_policy,
                            swarm_codec_kind,
                            &sample_peer,
                            peer_count,
                        );
                        TransportTransferEnvelope::AcquireVerifiedPieces(
                            PieceAcquisitionTransferEnvelope::try_new(
                                PieceAcquisitionEnvelopeConstructorParams {
                                    form: admitted_form,
                                    target,
                                    locators,
                                    selection,
                                    candidate_peers,
                                },
                            )
                            .expect("generated acquisition envelope is valid"),
                        )
                    },
                )
                .boxed()
        }
        TransportTransferEnvelopeForm::StageVerifiedObjectForSeeding {
            target_form,
            locator_kind,
            swarm_codec_kind,
            candidate_peer_policy,
        } => {
            let locator_form =
                target_form.expected_swarm_locator_form(locator_kind, swarm_codec_kind);
            let peer_form = admitted_form
                .candidate_peer_form()
                .expect("StageVerifiedObjectForSeeding carries an admitted CandidatePeerForm");
            let peer_count_arm = prop_oneof![
                3 => Just(0_usize),
                4 => Just(1_usize),
                4 => 2_usize..=6_usize,
                1 => Just(MAX_TRANSPORT_CANDIDATE_PEERS),
            ];
            (
                arb_outboard_bounded_target_for_form(target_form, 16),
                arb_swarm_locator_product_for_form(locator_form),
                arb_merkle_outboard_product(target_form.merkle_outboard_form()),
                arb_merkle_verified_slice_product(target_form.merkle_verified_slice_form()),
                arb_candidate_peer_product_for_form(peer_form),
                1_usize..=MAX_TRANSPORT_LOCATOR_SET_COUNT,
                1_usize..=8_usize,
                1_usize..=MAX_VERIFIED_SLICES_PER_PIECE,
                any::<u64>(),
                peer_count_arm,
            )
                .prop_map(
                    move |(
                        target,
                        sample_loc,
                        sample_outboard,
                        sample_slice,
                        sample_peer,
                        loc_count,
                        batch_len,
                        slice_count,
                        start_seed,
                        peer_count,
                    )| {
                        let locators = build_locator_set_for_target(
                            &target,
                            locator_kind,
                            swarm_codec_kind,
                            &sample_loc,
                            loc_count,
                        );
                        let outboard = rebind_outboard_to_target(&target, &sample_outboard);
                        let fill = slice_fill_from_sample(&target, &sample_slice);
                        let chosen_indices =
                            select_ascending_window(target.piece_count(), batch_len, start_seed);
                        let verified_payload = build_payload_for_piece_indices(
                            &target,
                            &chosen_indices,
                            slice_count,
                            fill,
                        );
                        let candidate_peers = build_peer_set_for_target(
                            &target,
                            candidate_peer_policy,
                            swarm_codec_kind,
                            &sample_peer,
                            peer_count,
                        );
                        TransportTransferEnvelope::StageVerifiedObjectForSeeding(
                            ObjectSeedingTransferEnvelope::try_new(
                                ObjectSeedingEnvelopeConstructorParams {
                                    form: admitted_form,
                                    target,
                                    locators,
                                    outboard,
                                    verified_payload,
                                    candidate_peers,
                                },
                            )
                            .expect("generated seeding envelope is valid"),
                        )
                    },
                )
                .boxed()
        }
    }
}

/// Multi-sample seeded `proptest` form builder covering all `1_920` admitted [`TransportTransferEnvelopeForm`]
/// variants (`CandidatePeerPolicy` in `{LocalNetworkAdmitted, GlobalUnicastAdmitted}`).
pub fn arb_transport_transfer_envelope() -> BoxedStrategy<TransportTransferEnvelope> {
    let forms = admitted_transfer_envelope_forms();
    (0_usize..forms.len())
        .prop_flat_map(move |idx| arb_transport_transfer_envelope_for_form(forms[idx]))
        .boxed()
}
