//! Shrinking malformed and out-of-bound `proptest` generators for [`TransportTransferEnvelope`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use proptest::prelude::{BoxedStrategy, Just, Strategy};
use proptest::strategy::Union;
use protocol_products::merkle_commitment::{
    arb_malformed_merkle_outboard_product, arb_malformed_merkle_verified_slice_product,
};
use protocol_products::piece_geometry::{
    MIN_PIECE_SIZE_BYTES, PieceIndex, PieceIndexConstructorParamsOverrides, build_piece_index,
};
use protocol_products::swarm_locators::{
    CandidatePeerPolicy, DiscoverySourceId, MAX_RELAY_HINT_URI_BYTES, SwarmLocatorKind,
    arb_malformed_candidate_peer_product_for_form, arb_malformed_swarm_locator_product_for_form,
};

use super::interface::{
    MAX_TRANSPORT_PIECE_BATCH_COUNT, MAX_VERIFIED_SLICES_PER_PIECE, TransportTransferEnvelopeForm,
};
use super::interface_envelopes::{PieceAcquisitionSelection, TransportTransferEnvelope};
use super::interface_products::VerifiedPieceBatchPayload;
use super::mock::{
    SwarmObjectTargetOverrides, build_candidate_peer_for_target, build_complete_payload_for_target,
    build_locator_for_target, build_outboard_for_target, build_slice_for_target_window,
    build_swarm_object_target,
};
use super::mock_malformed::{
    admitted_or_global_peer_form, all_transfer_envelope_forms, alternate_root_target,
    arb_malformed_swarm_object_target_for_form, build_nine_locators, build_over_max_peers,
    raw_acquire_env, raw_piece_with_slices, raw_seed_env, raw_translate_env,
};

/// Shrinking malformed and out-of-bound `proptest` generator emitting [`TransportTransferEnvelope`] instances under
/// `form` that fail [`TransportTransferEnvelope::validate_receipt`].
pub fn arb_malformed_transport_transfer_envelope_for_form(
    form: TransportTransferEnvelopeForm,
) -> BoxedStrategy<TransportTransferEnvelope> {
    let target_form = form.target_form();
    let base_target = build_swarm_object_target(SwarmObjectTargetOverrides {
        form: Some(target_form),
        ..Default::default()
    });
    let alt_target = alternate_root_target(&base_target, 0xCA);
    let min_piece_usize =
        usize::try_from(MIN_PIECE_SIZE_BYTES).expect("MIN_PIECE_SIZE_BYTES fits usize");
    let single_slice = build_slice_for_target_window(&base_target, 0, min_piece_usize, 0x31);
    let piece_zero = raw_piece_with_slices(&base_target, 0, vec![single_slice.clone()]);
    let piece_one = raw_piece_with_slices(
        &base_target,
        1,
        vec![build_slice_for_target_window(
            &base_target,
            u64::from(MIN_PIECE_SIZE_BYTES),
            min_piece_usize,
            0x32,
        )],
    );

    let mut arms: Vec<BoxedStrategy<TransportTransferEnvelope>> = Vec::new();

    match form {
        TransportTransferEnvelopeForm::TranslateRootToLocator {
            emitted_locator_kind,
            ..
        } => {
            let valid_ob = build_outboard_for_target(&base_target);
            let valid_pay = build_complete_payload_for_target(&base_target);
            let ob_mt = valid_ob.clone();
            let pay_mt = valid_pay.clone();
            arms.push(
                arb_malformed_swarm_object_target_for_form(target_form)
                    .prop_map(move |bad_t| {
                        raw_translate_env(form, bad_t, ob_mt.clone(), pay_mt.clone(), None)
                    })
                    .boxed(),
            );
            let t_ob = base_target.clone();
            let p_ob = valid_pay.clone();
            arms.push(
                arb_malformed_merkle_outboard_product(target_form.merkle_outboard_form())
                    .prop_map(move |bad_ob| {
                        raw_translate_env(form, t_ob.clone(), bad_ob, p_ob.clone(), None)
                    })
                    .boxed(),
            );
            let t_sl = base_target.clone();
            let ob_sl = valid_ob.clone();
            let p1_sl = piece_one.clone();
            arms.push(
                arb_malformed_merkle_verified_slice_product(
                    target_form.merkle_verified_slice_form(),
                )
                .prop_map(move |bad_slice| {
                    let bad_p = raw_piece_with_slices(&t_sl, 0, vec![bad_slice]);
                    let pay = VerifiedPieceBatchPayload::Pieces {
                        pieces: vec![bad_p, p1_sl.clone()],
                    };
                    raw_translate_env(form, t_sl.clone(), ob_sl.clone(), pay, None)
                })
                .boxed(),
            );

            let empty_sl = raw_piece_with_slices(&base_target, 0, Vec::new());
            let over_sl = raw_piece_with_slices(
                &base_target,
                0,
                vec![single_slice; MAX_VERIFIED_SLICES_PER_PIECE + 1],
            );
            let over_batch = vec![piece_zero.clone(); MAX_TRANSPORT_PIECE_BATCH_COUNT + 1];
            let bad_hint = match emitted_locator_kind {
                SwarmLocatorKind::BitTorrentV1 => {
                    Some(String::from("https://relay.chaintorrent.example:443"))
                }
                SwarmLocatorKind::MerkleStreamNative => Some(String::from("https://192.0.2.1:443")),
            };
            let over_hint = Some(format!(
                "https://relay.chaintorrent.example/{}",
                "x".repeat(MAX_RELAY_HINT_URI_BYTES)
            ));
            for bad_env in [
                raw_translate_env(
                    form,
                    base_target.clone(),
                    build_outboard_for_target(&alt_target),
                    valid_pay.clone(),
                    None,
                ),
                raw_translate_env(
                    form,
                    base_target.clone(),
                    valid_ob.clone(),
                    valid_pay.clone(),
                    bad_hint,
                ),
                raw_translate_env(
                    form,
                    base_target.clone(),
                    valid_ob.clone(),
                    valid_pay,
                    over_hint,
                ),
                raw_translate_env(
                    form,
                    base_target.clone(),
                    valid_ob.clone(),
                    VerifiedPieceBatchPayload::Pieces {
                        pieces: vec![piece_zero.clone()],
                    },
                    None,
                ),
                raw_translate_env(
                    form,
                    base_target.clone(),
                    valid_ob.clone(),
                    VerifiedPieceBatchPayload::Pieces { pieces: Vec::new() },
                    None,
                ),
                raw_translate_env(
                    form,
                    base_target.clone(),
                    valid_ob.clone(),
                    VerifiedPieceBatchPayload::Pieces { pieces: over_batch },
                    None,
                ),
                raw_translate_env(
                    form,
                    base_target.clone(),
                    valid_ob.clone(),
                    VerifiedPieceBatchPayload::Pieces {
                        pieces: vec![piece_one.clone(), piece_zero],
                    },
                    None,
                ),
                raw_translate_env(
                    form,
                    base_target.clone(),
                    valid_ob.clone(),
                    VerifiedPieceBatchPayload::Pieces {
                        pieces: vec![empty_sl, piece_one.clone()],
                    },
                    None,
                ),
                raw_translate_env(
                    form,
                    base_target,
                    valid_ob,
                    VerifiedPieceBatchPayload::Pieces {
                        pieces: vec![over_sl, piece_one],
                    },
                    None,
                ),
            ] {
                arms.push(Just(bad_env).boxed());
            }
        }
        TransportTransferEnvelopeForm::AcquireVerifiedPieces {
            accepted_locator_kind,
            swarm_codec_kind,
            candidate_peer_policy,
            ..
        } => {
            let valid_loc = build_locator_for_target(
                &base_target,
                accepted_locator_kind,
                swarm_codec_kind,
                0x2A,
            );
            let idx0 = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(0) });
            let idx1 = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(1) });
            let idx9 = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(9) });
            let valid_sel = PieceAcquisitionSelection::MissingPieces {
                piece_indices: vec![idx0],
            };
            let peer_form =
                admitted_or_global_peer_form(target_form, swarm_codec_kind, candidate_peer_policy);

            let l_mt = vec![valid_loc.clone()];
            let s_mt = valid_sel.clone();
            arms.push(
                arb_malformed_swarm_object_target_for_form(target_form)
                    .prop_map(move |bad_t| {
                        raw_acquire_env(form, bad_t, l_mt.clone(), s_mt.clone(), Vec::new())
                    })
                    .boxed(),
            );
            let t_loc = base_target.clone();
            let s_loc = valid_sel.clone();
            arms.push(
                arb_malformed_swarm_locator_product_for_form(form.locator_form())
                    .prop_map(move |bad_loc| {
                        raw_acquire_env(
                            form,
                            t_loc.clone(),
                            vec![bad_loc],
                            s_loc.clone(),
                            Vec::new(),
                        )
                    })
                    .boxed(),
            );
            let t_pr = base_target.clone();
            let l_pr = vec![valid_loc.clone()];
            let s_pr = valid_sel.clone();
            arms.push(
                arb_malformed_candidate_peer_product_for_form(peer_form)
                    .prop_map(move |bad_peer| {
                        raw_acquire_env(
                            form,
                            t_pr.clone(),
                            l_pr.clone(),
                            s_pr.clone(),
                            vec![bad_peer],
                        )
                    })
                    .boxed(),
            );

            let nine_locs =
                build_nine_locators(&base_target, accepted_locator_kind, swarm_codec_kind);
            let wrong_loc = build_locator_for_target(
                &alt_target,
                accepted_locator_kind,
                swarm_codec_kind,
                0x51,
            );
            let over_sel: Vec<PieceIndex> = (0..=u64::try_from(MAX_TRANSPORT_PIECE_BATCH_COUNT)
                .expect("batch ceiling fits u64"))
                .map(|i| build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(i) }))
                .collect();
            let over_peers =
                build_over_max_peers(&base_target, peer_form.policy(), swarm_codec_kind);
            let wrong_peer = build_candidate_peer_for_target(
                &alt_target,
                peer_form.policy(),
                swarm_codec_kind,
                6_881,
                DiscoverySourceId::Tracker,
            );
            let unfiltered_peer = build_candidate_peer_for_target(
                &base_target,
                CandidatePeerPolicy::ObservedUnfiltered,
                swarm_codec_kind,
                6_882,
                DiscoverySourceId::Local,
            );
            let dup_a = build_candidate_peer_for_target(
                &base_target,
                peer_form.policy(),
                swarm_codec_kind,
                6_881,
                DiscoverySourceId::Dht,
            );
            let dup_b = build_candidate_peer_for_target(
                &base_target,
                peer_form.policy(),
                swarm_codec_kind,
                6_881,
                DiscoverySourceId::Pex,
            );

            for bad_env in [
                raw_acquire_env(
                    form,
                    base_target.clone(),
                    Vec::new(),
                    valid_sel.clone(),
                    Vec::new(),
                ),
                raw_acquire_env(
                    form,
                    base_target.clone(),
                    nine_locs,
                    valid_sel.clone(),
                    Vec::new(),
                ),
                raw_acquire_env(
                    form,
                    base_target.clone(),
                    vec![valid_loc.clone(), valid_loc.clone()],
                    valid_sel.clone(),
                    Vec::new(),
                ),
                raw_acquire_env(
                    form,
                    base_target.clone(),
                    vec![wrong_loc],
                    valid_sel.clone(),
                    Vec::new(),
                ),
                raw_acquire_env(
                    form,
                    base_target.clone(),
                    vec![valid_loc.clone()],
                    PieceAcquisitionSelection::EmptyObjectRootLeaf,
                    Vec::new(),
                ),
                raw_acquire_env(
                    form,
                    base_target.clone(),
                    vec![valid_loc.clone()],
                    PieceAcquisitionSelection::MissingPieces {
                        piece_indices: Vec::new(),
                    },
                    Vec::new(),
                ),
                raw_acquire_env(
                    form,
                    base_target.clone(),
                    vec![valid_loc.clone()],
                    PieceAcquisitionSelection::MissingPieces {
                        piece_indices: over_sel,
                    },
                    Vec::new(),
                ),
                raw_acquire_env(
                    form,
                    base_target.clone(),
                    vec![valid_loc.clone()],
                    PieceAcquisitionSelection::MissingPieces {
                        piece_indices: vec![idx1, idx0],
                    },
                    Vec::new(),
                ),
                raw_acquire_env(
                    form,
                    base_target.clone(),
                    vec![valid_loc.clone()],
                    PieceAcquisitionSelection::MissingPieces {
                        piece_indices: vec![idx9],
                    },
                    Vec::new(),
                ),
                raw_acquire_env(
                    form,
                    base_target.clone(),
                    vec![valid_loc.clone()],
                    valid_sel.clone(),
                    over_peers,
                ),
                raw_acquire_env(
                    form,
                    base_target.clone(),
                    vec![valid_loc.clone()],
                    valid_sel.clone(),
                    vec![wrong_peer],
                ),
                raw_acquire_env(
                    form,
                    base_target.clone(),
                    vec![valid_loc.clone()],
                    valid_sel.clone(),
                    vec![unfiltered_peer],
                ),
                raw_acquire_env(
                    form,
                    base_target,
                    vec![valid_loc],
                    valid_sel,
                    vec![dup_a, dup_b],
                ),
            ] {
                arms.push(Just(bad_env).boxed());
            }
        }
        TransportTransferEnvelopeForm::StageVerifiedObjectForSeeding {
            locator_kind,
            swarm_codec_kind,
            candidate_peer_policy,
            ..
        } => {
            let valid_loc =
                build_locator_for_target(&base_target, locator_kind, swarm_codec_kind, 0x2A);
            let valid_ob = build_outboard_for_target(&base_target);
            let valid_pay = build_complete_payload_for_target(&base_target);
            let peer_form =
                admitted_or_global_peer_form(target_form, swarm_codec_kind, candidate_peer_policy);

            let l_mt = vec![valid_loc.clone()];
            let ob_mt = valid_ob.clone();
            let p_mt = valid_pay.clone();
            arms.push(
                arb_malformed_swarm_object_target_for_form(target_form)
                    .prop_map(move |bad_t| {
                        raw_seed_env(
                            form,
                            bad_t,
                            l_mt.clone(),
                            ob_mt.clone(),
                            p_mt.clone(),
                            Vec::new(),
                        )
                    })
                    .boxed(),
            );
            let t_loc = base_target.clone();
            let ob_loc = valid_ob.clone();
            let p_loc = valid_pay.clone();
            arms.push(
                arb_malformed_swarm_locator_product_for_form(form.locator_form())
                    .prop_map(move |bad_loc| {
                        raw_seed_env(
                            form,
                            t_loc.clone(),
                            vec![bad_loc],
                            ob_loc.clone(),
                            p_loc.clone(),
                            Vec::new(),
                        )
                    })
                    .boxed(),
            );
            let t_ob = base_target.clone();
            let l_ob = vec![valid_loc.clone()];
            let p_ob = valid_pay.clone();
            arms.push(
                arb_malformed_merkle_outboard_product(target_form.merkle_outboard_form())
                    .prop_map(move |bad_ob| {
                        raw_seed_env(
                            form,
                            t_ob.clone(),
                            l_ob.clone(),
                            bad_ob,
                            p_ob.clone(),
                            Vec::new(),
                        )
                    })
                    .boxed(),
            );
            let t_sl = base_target.clone();
            let l_sl = vec![valid_loc.clone()];
            let ob_sl = valid_ob.clone();
            arms.push(
                arb_malformed_merkle_verified_slice_product(
                    target_form.merkle_verified_slice_form(),
                )
                .prop_map(move |bad_slice| {
                    let pay = VerifiedPieceBatchPayload::Pieces {
                        pieces: vec![raw_piece_with_slices(&t_sl, 0, vec![bad_slice])],
                    };
                    raw_seed_env(
                        form,
                        t_sl.clone(),
                        l_sl.clone(),
                        ob_sl.clone(),
                        pay,
                        Vec::new(),
                    )
                })
                .boxed(),
            );
            let t_pr = base_target.clone();
            let l_pr = vec![valid_loc.clone()];
            let ob_pr = valid_ob.clone();
            let p_pr = valid_pay.clone();
            arms.push(
                arb_malformed_candidate_peer_product_for_form(peer_form)
                    .prop_map(move |bad_peer| {
                        raw_seed_env(
                            form,
                            t_pr.clone(),
                            l_pr.clone(),
                            ob_pr.clone(),
                            p_pr.clone(),
                            vec![bad_peer],
                        )
                    })
                    .boxed(),
            );

            let nine_locs = build_nine_locators(&base_target, locator_kind, swarm_codec_kind);
            let over_peers =
                build_over_max_peers(&base_target, peer_form.policy(), swarm_codec_kind);
            let over_batch = vec![piece_zero.clone(); MAX_TRANSPORT_PIECE_BATCH_COUNT + 1];

            for bad_env in [
                raw_seed_env(
                    form,
                    base_target.clone(),
                    Vec::new(),
                    valid_ob.clone(),
                    valid_pay.clone(),
                    Vec::new(),
                ),
                raw_seed_env(
                    form,
                    base_target.clone(),
                    nine_locs,
                    valid_ob.clone(),
                    valid_pay.clone(),
                    Vec::new(),
                ),
                raw_seed_env(
                    form,
                    base_target.clone(),
                    vec![valid_loc.clone()],
                    build_outboard_for_target(&alt_target),
                    valid_pay.clone(),
                    Vec::new(),
                ),
                raw_seed_env(
                    form,
                    base_target.clone(),
                    vec![valid_loc.clone()],
                    valid_ob.clone(),
                    VerifiedPieceBatchPayload::Pieces { pieces: over_batch },
                    Vec::new(),
                ),
                raw_seed_env(
                    form,
                    base_target.clone(),
                    vec![valid_loc.clone()],
                    valid_ob.clone(),
                    VerifiedPieceBatchPayload::Pieces {
                        pieces: vec![piece_one, piece_zero],
                    },
                    Vec::new(),
                ),
                raw_seed_env(
                    form,
                    base_target,
                    vec![valid_loc],
                    valid_ob,
                    valid_pay,
                    over_peers,
                ),
            ] {
                arms.push(Just(bad_env).boxed());
            }
        }
    }

    Union::new(arms).boxed()
}

/// Shrinking malformed and out-of-bound `proptest` generator covering all `2_688` [`TransportTransferEnvelopeForm`]
/// combinations (including `CandidatePeerPolicy::ObservedUnfiltered`).
pub fn arb_malformed_transport_transfer_envelope() -> BoxedStrategy<TransportTransferEnvelope> {
    let forms = all_transfer_envelope_forms();
    (0_usize..forms.len())
        .prop_flat_map(move |idx| arb_malformed_transport_transfer_envelope_for_form(forms[idx]))
        .boxed()
}
