//! Shrinking malformed, out-of-bound, and request-mismatched `proptest` generators for [`TransportFamilyOutput`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use proptest::prelude::{BoxedStrategy, Just, Strategy};
use proptest::strategy::Union;
use protocol_products::merkle_commitment::arb_malformed_merkle_verified_slice_product;
use protocol_products::piece_geometry::MIN_PIECE_SIZE_BYTES;
use protocol_products::swarm_locators::arb_malformed_swarm_locator_product_for_form;

use super::interface::{
    MAX_TRANSPORT_LOCATOR_SET_COUNT, MAX_TRANSPORT_PIECE_BATCH_COUNT,
    MAX_VERIFIED_SLICES_PER_PIECE, TransportLocatorTranslationForm, TransportVerifiedOutputForm,
};
use super::interface_envelopes::{
    PieceAcquisitionSelection, TransportFamilyOutput, TransportTransferEnvelope,
    VerifiedPieceAcquisitionOutput, VerifiedPieceAcquisitionOutputConstructorParams,
    VerifiedSeedStagingOutput, VerifiedSeedStagingOutputConstructorParams,
};
use super::interface_products::{ValidateSwarmObjectTargetParams, VerifiedPieceBatchPayload};
use super::mock::{
    SwarmObjectTargetOverrides, build_locator_for_target, build_slice_for_target_window,
    build_swarm_object_target,
};
use super::mock_malformed::{
    EnvelopeLocatorAndCodec, alternate_root_target, arb_malformed_swarm_object_target_for_form,
    envelope_locator_and_codec, find_unrequested_locator_for_target, flip_locator_kind,
    raw_acq_out, raw_piece_with_slices, raw_seed_out, raw_translate_out,
};
use super::mock_outputs::{
    VerifiedPieceAcquisitionOutputOverrides, VerifiedSeedStagingOutputOverrides,
    build_verified_piece_acquisition_output, build_verified_seed_staging_output,
};
use super::mock_pieces_and_translation::build_transport_locator_translation_product;
use super::mock_proptest::build_verified_piece_with_slices;

fn try_acq_out(
    form: TransportVerifiedOutputForm,
    target: super::interface_products::SwarmObjectTarget,
    active_locator: protocol_products::swarm_locators::SwarmLocatorProduct,
    verified_payload: VerifiedPieceBatchPayload,
    remaining_unfetched_piece_count: u64,
) -> TransportFamilyOutput {
    TransportFamilyOutput::VerifiedPiecesAcquired(
        VerifiedPieceAcquisitionOutput::try_new(VerifiedPieceAcquisitionOutputConstructorParams {
            form,
            target,
            active_locator,
            verified_payload,
            remaining_unfetched_piece_count,
        })
        .expect("isolated mismatched acquisition output is valid"),
    )
}

fn try_seed_out(
    form: TransportVerifiedOutputForm,
    target: super::interface_products::SwarmObjectTarget,
    registered_locators: Vec<protocol_products::swarm_locators::SwarmLocatorProduct>,
    staged_piece_count: u64,
    complete_object_staged: bool,
) -> TransportFamilyOutput {
    TransportFamilyOutput::ObjectStagedForSeeding(
        VerifiedSeedStagingOutput::try_new(VerifiedSeedStagingOutputConstructorParams {
            form,
            target,
            registered_locators,
            staged_piece_count,
            complete_object_staged,
        })
        .expect("isolated mismatched seed-staging output is valid"),
    )
}

/// Shrinking malformed and out-of-bound `proptest` generator emitting [`TransportFamilyOutput`] instances under valid
/// `form` that fail [`TransportFamilyOutput::validate_receipt`].
pub fn arb_malformed_transport_family_output_for_form(
    form: TransportVerifiedOutputForm,
) -> BoxedStrategy<TransportFamilyOutput> {
    let target_form = form.target_form();
    let base_target = build_swarm_object_target(SwarmObjectTargetOverrides {
        form: Some(target_form),
        ..Default::default()
    });
    let alt_target = alternate_root_target(&base_target, 0xD4);
    let min_piece_usize =
        usize::try_from(MIN_PIECE_SIZE_BYTES).expect("MIN_PIECE_SIZE_BYTES fits usize");
    let single_slice = build_slice_for_target_window(&base_target, 0, min_piece_usize, 0x41);
    let piece_zero = raw_piece_with_slices(&base_target, 0, vec![single_slice.clone()]);
    let piece_one = raw_piece_with_slices(
        &base_target,
        1,
        vec![build_slice_for_target_window(
            &base_target,
            u64::from(MIN_PIECE_SIZE_BYTES),
            min_piece_usize,
            0x42,
        )],
    );

    let mut arms: Vec<BoxedStrategy<TransportFamilyOutput>> = Vec::new();

    match form {
        TransportVerifiedOutputForm::LocatorTranslation(translation_form) => {
            let valid_loc = build_locator_for_target(
                &base_target,
                translation_form.locator_kind,
                translation_form.swarm_codec_kind,
                0x2B,
            );
            let loc_mt = valid_loc.clone();
            arms.push(
                arb_malformed_swarm_object_target_for_form(target_form)
                    .prop_map(move |bad_t| {
                        raw_translate_out(translation_form, bad_t, loc_mt.clone())
                    })
                    .boxed(),
            );
            let t_loc = base_target.clone();
            arms.push(
                arb_malformed_swarm_locator_product_for_form(translation_form.swarm_locator_form())
                    .prop_map(move |bad_l| {
                        raw_translate_out(translation_form, t_loc.clone(), bad_l)
                    })
                    .boxed(),
            );
            let wrong_target_loc = build_locator_for_target(
                &alt_target,
                translation_form.locator_kind,
                translation_form.swarm_codec_kind,
                0x61,
            );
            arms.push(
                Just(raw_translate_out(
                    translation_form,
                    base_target,
                    wrong_target_loc,
                ))
                .boxed(),
            );
        }
        TransportVerifiedOutputForm::VerifiedPieceBatch {
            locator_kind,
            swarm_codec_kind,
            ..
        } => {
            let valid_loc =
                build_locator_for_target(&base_target, locator_kind, swarm_codec_kind, 0x2C);
            let valid_payload = VerifiedPieceBatchPayload::Pieces {
                pieces: vec![piece_zero.clone()],
            };
            let loc_mt = valid_loc.clone();
            let pay_mt = valid_payload.clone();
            arms.push(
                arb_malformed_swarm_object_target_for_form(target_form)
                    .prop_map(move |bad_t| {
                        raw_acq_out(form, bad_t, loc_mt.clone(), pay_mt.clone(), 1)
                    })
                    .boxed(),
            );
            let t_loc = base_target.clone();
            let p_loc = valid_payload.clone();
            arms.push(
                arb_malformed_swarm_locator_product_for_form(form.locator_form())
                    .prop_map(move |bad_l| {
                        raw_acq_out(form, t_loc.clone(), bad_l, p_loc.clone(), 1)
                    })
                    .boxed(),
            );
            let t_sl = base_target.clone();
            let l_sl = valid_loc.clone();
            arms.push(
                arb_malformed_merkle_verified_slice_product(
                    target_form.merkle_verified_slice_form(),
                )
                .prop_map(move |bad_slice| {
                    let pay = VerifiedPieceBatchPayload::Pieces {
                        pieces: vec![raw_piece_with_slices(&t_sl, 0, vec![bad_slice])],
                    };
                    raw_acq_out(form, t_sl.clone(), l_sl.clone(), pay, 1)
                })
                .boxed(),
            );

            let wrong_loc =
                build_locator_for_target(&alt_target, locator_kind, swarm_codec_kind, 0x62);
            let empty_sl = raw_piece_with_slices(&base_target, 0, Vec::new());
            let over_sl = raw_piece_with_slices(
                &base_target,
                0,
                vec![single_slice; MAX_VERIFIED_SLICES_PER_PIECE + 1],
            );
            let over_batch = vec![piece_zero.clone(); MAX_TRANSPORT_PIECE_BATCH_COUNT + 1];

            for bad_out in [
                raw_acq_out(
                    form,
                    base_target.clone(),
                    wrong_loc,
                    valid_payload.clone(),
                    1,
                ),
                raw_acq_out(
                    form,
                    base_target.clone(),
                    valid_loc.clone(),
                    VerifiedPieceBatchPayload::Pieces { pieces: Vec::new() },
                    2,
                ),
                raw_acq_out(
                    form,
                    base_target.clone(),
                    valid_loc.clone(),
                    VerifiedPieceBatchPayload::Pieces { pieces: over_batch },
                    0,
                ),
                raw_acq_out(
                    form,
                    base_target.clone(),
                    valid_loc.clone(),
                    VerifiedPieceBatchPayload::Pieces {
                        pieces: vec![piece_one, piece_zero],
                    },
                    0,
                ),
                raw_acq_out(
                    form,
                    base_target.clone(),
                    valid_loc.clone(),
                    VerifiedPieceBatchPayload::Pieces {
                        pieces: vec![empty_sl],
                    },
                    1,
                ),
                raw_acq_out(
                    form,
                    base_target.clone(),
                    valid_loc.clone(),
                    VerifiedPieceBatchPayload::Pieces {
                        pieces: vec![over_sl],
                    },
                    1,
                ),
                raw_acq_out(form, base_target, valid_loc, valid_payload, 5),
            ] {
                arms.push(Just(bad_out).boxed());
            }
        }
        TransportVerifiedOutputForm::StagedSeedReceipt {
            locator_kind,
            swarm_codec_kind,
            ..
        } => {
            let valid_loc =
                build_locator_for_target(&base_target, locator_kind, swarm_codec_kind, 0x2D);
            let loc_mt = vec![valid_loc.clone()];
            arms.push(
                arb_malformed_swarm_object_target_for_form(target_form)
                    .prop_map(move |bad_t| raw_seed_out(form, bad_t, loc_mt.clone(), 2, true))
                    .boxed(),
            );
            let t_loc = base_target.clone();
            arms.push(
                arb_malformed_swarm_locator_product_for_form(form.locator_form())
                    .prop_map(move |bad_l| raw_seed_out(form, t_loc.clone(), vec![bad_l], 2, true))
                    .boxed(),
            );

            let nine_locs: Vec<_> = (1_u8..=u8::try_from(MAX_TRANSPORT_LOCATOR_SET_COUNT + 1)
                .expect("9 fits u8"))
                .map(|tag| {
                    build_locator_for_target(&base_target, locator_kind, swarm_codec_kind, tag)
                })
                .collect();
            let wrong_loc =
                build_locator_for_target(&alt_target, locator_kind, swarm_codec_kind, 0x63);

            for bad_out in [
                raw_seed_out(form, base_target.clone(), Vec::new(), 2, true),
                raw_seed_out(form, base_target.clone(), nine_locs, 2, true),
                raw_seed_out(
                    form,
                    base_target.clone(),
                    vec![valid_loc.clone(), valid_loc.clone()],
                    2,
                    true,
                ),
                raw_seed_out(form, base_target.clone(), vec![wrong_loc], 2, true),
                raw_seed_out(form, base_target.clone(), vec![valid_loc.clone()], 3, false),
                raw_seed_out(form, base_target.clone(), vec![valid_loc.clone()], 1, true),
                raw_seed_out(form, base_target, vec![valid_loc], 2, false),
            ] {
                arms.push(Just(bad_out).boxed());
            }
        }
    }

    Union::new(arms).boxed()
}

/// Shrinking malformed and out-of-bound `proptest` generator covering all `1_152` closed
/// [`TransportVerifiedOutputForm::ALL`] variants.
pub fn arb_malformed_transport_family_output() -> BoxedStrategy<TransportFamilyOutput> {
    (0_usize..TransportVerifiedOutputForm::ALL.len())
        .prop_flat_map(|idx| {
            arb_malformed_transport_family_output_for_form(TransportVerifiedOutputForm::ALL[idx])
        })
        .boxed()
}

/// Shrinking `proptest` generator emitting [`TransportFamilyOutput`] instances mismatched against `envelope` so
/// relational checks (`validate_against_request` or receipt form verification) return `Err(TransportDeclarationError)`.
pub fn arb_mismatched_transport_output_for_envelope(
    envelope: &TransportTransferEnvelope,
) -> BoxedStrategy<TransportFamilyOutput> {
    let EnvelopeLocatorAndCodec {
        locator_kind,
        swarm_codec_kind,
    } = envelope_locator_and_codec(envelope.form());
    match envelope {
        TransportTransferEnvelope::TranslateRootToLocator(req) => {
            let target = req.target().clone();
            let alt_target = alternate_root_target(&target, 0xE1);
            let expected_form = TransportLocatorTranslationForm {
                target_form: target.form(),
                locator_kind,
                swarm_codec_kind,
            };
            let flipped_kind = flip_locator_kind(locator_kind);
            let flipped_form = TransportLocatorTranslationForm {
                target_form: target.form(),
                locator_kind: flipped_kind,
                swarm_codec_kind,
            };
            let wrong_binding = raw_translate_out(
                expected_form,
                target.clone(),
                build_locator_for_target(&alt_target, locator_kind, swarm_codec_kind, 0x71),
            );
            let wrong_kind_out = raw_translate_out(
                flipped_form,
                target,
                build_locator_for_target(&alt_target, flipped_kind, swarm_codec_kind, 0x72),
            );
            let wrong_op_out = TransportFamilyOutput::VerifiedPiecesAcquired(
                build_verified_piece_acquisition_output(
                    VerifiedPieceAcquisitionOutputOverrides::default(),
                ),
            );
            Union::new([
                Just(wrong_binding).boxed(),
                Just(wrong_kind_out).boxed(),
                Just(wrong_op_out).boxed(),
            ])
            .boxed()
        }
        TransportTransferEnvelope::AcquireVerifiedPieces(req) => {
            let target = req.target().clone();
            let alt_target = alternate_root_target(&target, 0xE2);
            let out_form = TransportVerifiedOutputForm::VerifiedPieceBatch {
                target_form: target.form(),
                locator_kind,
                swarm_codec_kind,
            };
            let active_loc = req.locators()[0].clone();
            let unrequested_loc = find_unrequested_locator_for_target(
                &target,
                locator_kind,
                swarm_codec_kind,
                req.locators(),
            );
            let target_view = target
                .validate_receipt(ValidateSwarmObjectTargetParams {
                    accepted_form: target.form(),
                })
                .expect("validated SwarmObjectTarget decodes cleanly");
            let valid_for_req_payload = match req.selection() {
                PieceAcquisitionSelection::EmptyObjectRootLeaf => {
                    VerifiedPieceBatchPayload::EmptyObjectRootLeaf {
                        root_leaf_slice: super::mock::build_root_leaf_slice_for_target(&target),
                    }
                }
                PieceAcquisitionSelection::MissingPieces { piece_indices } => {
                    let pieces = piece_indices
                        .iter()
                        .map(|idx| {
                            build_verified_piece_with_slices(
                                &target,
                                &target_view,
                                idx.index(),
                                1,
                                0x51,
                            )
                        })
                        .collect();
                    VerifiedPieceBatchPayload::Pieces { pieces }
                }
            };
            let delivered_u64 = match &valid_for_req_payload {
                VerifiedPieceBatchPayload::EmptyObjectRootLeaf { .. } => 0_u64,
                VerifiedPieceBatchPayload::Pieces { pieces } => {
                    u64::try_from(pieces.len()).expect("piece batch fits u64")
                }
            };
            let rem = target.piece_count().saturating_sub(delivered_u64);

            let mut arms: Vec<BoxedStrategy<TransportFamilyOutput>> = Vec::new();
            let alt_payload = match req.selection() {
                PieceAcquisitionSelection::EmptyObjectRootLeaf => {
                    VerifiedPieceBatchPayload::EmptyObjectRootLeaf {
                        root_leaf_slice: super::mock::build_root_leaf_slice_for_target(&alt_target),
                    }
                }
                PieceAcquisitionSelection::MissingPieces { piece_indices } => {
                    let alt_target_view = alt_target
                        .validate_receipt(ValidateSwarmObjectTargetParams {
                            accepted_form: alt_target.form(),
                        })
                        .expect("validated alternate SwarmObjectTarget decodes cleanly");
                    let pieces = piece_indices
                        .iter()
                        .map(|idx| {
                            build_verified_piece_with_slices(
                                &alt_target,
                                &alt_target_view,
                                idx.index(),
                                1,
                                0x52,
                            )
                        })
                        .collect();
                    VerifiedPieceBatchPayload::Pieces { pieces }
                }
            };
            arms.push(
                Just(try_acq_out(
                    out_form,
                    alt_target.clone(),
                    build_locator_for_target(&alt_target, locator_kind, swarm_codec_kind, 0x73),
                    alt_payload,
                    rem,
                ))
                .boxed(),
            );
            arms.push(
                Just(try_acq_out(
                    out_form,
                    target.clone(),
                    unrequested_loc,
                    valid_for_req_payload,
                    rem,
                ))
                .boxed(),
            );

            if let PieceAcquisitionSelection::MissingPieces { piece_indices } = req.selection() {
                if piece_indices.len() >= 2 {
                    let subset_piece = build_verified_piece_with_slices(
                        &target,
                        &target_view,
                        piece_indices[0].index(),
                        1,
                        0x53,
                    );
                    arms.push(
                        Just(try_acq_out(
                            out_form,
                            target.clone(),
                            active_loc.clone(),
                            VerifiedPieceBatchPayload::Pieces {
                                pieces: vec![subset_piece],
                            },
                            target.piece_count().saturating_sub(1),
                        ))
                        .boxed(),
                    );
                } else if target.piece_count() >= 2 {
                    let req_idx = piece_indices[0].index();
                    let other_idx = if req_idx == 0 { 1 } else { 0 };
                    let wrong_piece =
                        build_verified_piece_with_slices(&target, &target_view, other_idx, 1, 0x54);
                    arms.push(
                        Just(try_acq_out(
                            out_form,
                            target.clone(),
                            active_loc.clone(),
                            VerifiedPieceBatchPayload::Pieces {
                                pieces: vec![wrong_piece],
                            },
                            target.piece_count().saturating_sub(1),
                        ))
                        .boxed(),
                    );
                }
            }

            let flipped_out_form = TransportVerifiedOutputForm::VerifiedPieceBatch {
                target_form: target.form(),
                locator_kind: flip_locator_kind(locator_kind),
                swarm_codec_kind,
            };
            arms.push(
                Just(raw_acq_out(
                    flipped_out_form,
                    target,
                    active_loc,
                    VerifiedPieceBatchPayload::Pieces { pieces: Vec::new() },
                    0,
                ))
                .boxed(),
            );
            arms.push(
                Just(TransportFamilyOutput::ObjectStagedForSeeding(
                    build_verified_seed_staging_output(
                        VerifiedSeedStagingOutputOverrides::default(),
                    ),
                ))
                .boxed(),
            );

            Union::new(arms).boxed()
        }
        TransportTransferEnvelope::StageVerifiedObjectForSeeding(req) => {
            let target = req.target().clone();
            let alt_target = alternate_root_target(&target, 0xE3);
            let out_form = TransportVerifiedOutputForm::StagedSeedReceipt {
                target_form: target.form(),
                locator_kind,
                swarm_codec_kind,
            };
            let unrequested_loc = find_unrequested_locator_for_target(
                &target,
                locator_kind,
                swarm_codec_kind,
                req.locators(),
            );
            let mut arms: Vec<BoxedStrategy<TransportFamilyOutput>> = vec![
                Just(try_seed_out(
                    out_form,
                    alt_target.clone(),
                    vec![build_locator_for_target(
                        &alt_target,
                        locator_kind,
                        swarm_codec_kind,
                        0x75,
                    )],
                    alt_target.piece_count(),
                    true,
                ))
                .boxed(),
                Just(try_seed_out(
                    out_form,
                    target.clone(),
                    vec![unrequested_loc],
                    target.piece_count(),
                    true,
                ))
                .boxed(),
                Just(TransportFamilyOutput::LocatorTranslated(
                    build_transport_locator_translation_product(Default::default()),
                ))
                .boxed(),
            ];

            if let VerifiedPieceBatchPayload::Pieces { pieces } = req.verified_payload()
                && !pieces.is_empty()
            {
                let below = u64::try_from(pieces.len() - 1).expect("below count fits u64");
                let complete = below == target.piece_count();
                arms.push(
                    Just(try_seed_out(
                        out_form,
                        target,
                        req.locators().to_vec(),
                        below,
                        complete,
                    ))
                    .boxed(),
                );
            }

            Union::new(arms).boxed()
        }
    }
}
