//! Multi-sample deterministic seeded `proptest` form builders, relational request-consistent output strategies, and
//! sample-batch emitters for [`TransportFamilyOutput`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;
use protocol_products::merkle_commitment::arb_merkle_verified_slice_product;
use protocol_products::swarm_locators::{
    MerkleStreamLocatorView, SwarmCodecKind, SwarmLocatorKind, SwarmLocatorPayloadView,
    SwarmLocatorProduct, SwarmLocatorProductConstructorParams, SwarmLocatorView,
    arb_swarm_locator_product_for_form,
};

use super::interface::{
    MAX_TRANSPORT_LOCATOR_SET_COUNT, MAX_TRANSPORT_PIECE_BATCH_COUNT,
    MAX_TRANSPORT_PIECE_PAYLOAD_BYTES, MAX_VERIFIED_SLICES_PER_PIECE,
    TransportLocatorTranslationForm, TransportTransferEnvelopeForm, TransportVerifiedOutputForm,
};
use super::interface_envelopes::{
    PieceAcquisitionSelection, TransportFamilyOutput, TransportTransferEnvelope,
    VerifiedPieceAcquisitionOutput, VerifiedPieceAcquisitionOutputConstructorParams,
    VerifiedSeedStagingOutput, VerifiedSeedStagingOutputConstructorParams,
};
use super::interface_products::{
    SwarmObjectTarget, TransportLocatorTranslationConstructorParams,
    TransportLocatorTranslationProduct, VerifiedPieceBatchPayload,
};
use super::mock::{build_locator_for_target, build_root_leaf_slice_for_target};
use super::mock_proptest::{
    arb_swarm_object_target_for_form, build_locator_set_for_target,
    build_payload_for_piece_indices, build_verified_piece_with_slices,
    locator_target_view_for_target, rebind_locator_to_target, select_ascending_window,
    slice_fill_from_sample,
};

pub use super::mock_proptest_samples::build_transport_family_output_form_samples;

/// Multi-sample seeded `proptest` form builder emitting valid [`TransportFamilyOutput`] instances for `form`.
pub fn arb_transport_family_output_for_form(
    form: TransportVerifiedOutputForm,
) -> BoxedStrategy<TransportFamilyOutput> {
    match form {
        TransportVerifiedOutputForm::LocatorTranslation(translation_form) => {
            let locator_form = translation_form.swarm_locator_form();
            (
                arb_swarm_object_target_for_form(translation_form.target_form),
                arb_swarm_locator_product_for_form(locator_form),
            )
                .prop_map(move |(target, sample_loc)| {
                    let locator = rebind_locator_to_target(&target, locator_form, &sample_loc);
                    TransportFamilyOutput::LocatorTranslated(
                        TransportLocatorTranslationProduct::try_new(
                            TransportLocatorTranslationConstructorParams {
                                form: translation_form,
                                target,
                                locator,
                            },
                        )
                        .expect(
                            "generated translation output satisfies TransportLocatorTranslationProduct::try_new",
                        ),
                    )
                })
                .boxed()
        }
        TransportVerifiedOutputForm::VerifiedPieceBatch {
            target_form,
            locator_kind,
            swarm_codec_kind,
        } => {
            let locator_form =
                target_form.expected_swarm_locator_form(locator_kind, swarm_codec_kind);
            let batch_count_arm = prop_oneof![
                4 => Just(1_usize),
                4 => 2_usize..=6_usize,
                1 => Just(MAX_TRANSPORT_PIECE_BATCH_COUNT),
            ];
            (
                arb_swarm_object_target_for_form(target_form),
                arb_swarm_locator_product_for_form(locator_form),
                arb_merkle_verified_slice_product(target_form.merkle_verified_slice_form()),
                batch_count_arm,
                1_usize..=MAX_VERIFIED_SLICES_PER_PIECE,
                any::<u64>(),
                0_u8..=3_u8,
            )
                .prop_map(
                    move |(
                        target,
                        sample_loc,
                        sample_slice,
                        raw_batch_len,
                        slice_count,
                        start_seed,
                        rem_mode,
                    )| {
                        let active_locator =
                            rebind_locator_to_target(&target, locator_form, &sample_loc);
                        let fill = slice_fill_from_sample(&target, &sample_slice);
                        let piece_bytes = usize::try_from(target.piece_size_bytes())
                            .unwrap_or(MAX_TRANSPORT_PIECE_PAYLOAD_BYTES)
                            .max(1);
                        let byte_capped_batch =
                            (MAX_TRANSPORT_PIECE_PAYLOAD_BYTES / piece_bytes).max(1);
                        let batch_len = raw_batch_len.min(byte_capped_batch);
                        let chosen_indices =
                            select_ascending_window(target.piece_count(), batch_len, start_seed);
                        let delivered_count =
                            u64::try_from(chosen_indices.len()).expect("batch len fits u64");
                        let verified_payload = build_payload_for_piece_indices(
                            &target,
                            &chosen_indices,
                            slice_count,
                            fill,
                        );
                        let max_rem = target.piece_count().saturating_sub(delivered_count);
                        let remaining_unfetched_piece_count = match rem_mode {
                            0 => 0,
                            1 => max_rem,
                            _ => {
                                if max_rem == 0 {
                                    0
                                } else {
                                    start_seed % max_rem.saturating_add(1)
                                }
                            }
                        };
                        TransportFamilyOutput::VerifiedPiecesAcquired(
                            VerifiedPieceAcquisitionOutput::try_new(
                                VerifiedPieceAcquisitionOutputConstructorParams {
                                    form,
                                    target,
                                    active_locator,
                                    verified_payload,
                                    remaining_unfetched_piece_count,
                                },
                            )
                            .expect(
                                "generated acquisition output satisfies VerifiedPieceAcquisitionOutput::try_new",
                            ),
                        )
                    },
                )
                .boxed()
        }
        TransportVerifiedOutputForm::StagedSeedReceipt {
            target_form,
            locator_kind,
            swarm_codec_kind,
        } => {
            let locator_form =
                target_form.expected_swarm_locator_form(locator_kind, swarm_codec_kind);
            (
                arb_swarm_object_target_for_form(target_form),
                arb_swarm_locator_product_for_form(locator_form),
                1_usize..=MAX_TRANSPORT_LOCATOR_SET_COUNT,
                0_u8..=3_u8,
                any::<u64>(),
            )
                .prop_map(move |(target, sample_loc, loc_count, stage_mode, seed_val)| {
                    let registered_locators = build_locator_set_for_target(
                        &target,
                        locator_kind,
                        swarm_codec_kind,
                        &sample_loc,
                        loc_count,
                    );
                    let piece_count = target.piece_count();
                    let staged_piece_count = match stage_mode {
                        0 => 0,
                        1 => piece_count,
                        _ => {
                            if piece_count == 0 {
                                0
                            } else {
                                seed_val % piece_count.saturating_add(1)
                            }
                        }
                    };
                    let complete_object_staged = staged_piece_count == piece_count;
                    TransportFamilyOutput::ObjectStagedForSeeding(
                        VerifiedSeedStagingOutput::try_new(
                            VerifiedSeedStagingOutputConstructorParams {
                                form,
                                target,
                                registered_locators,
                                staged_piece_count,
                                complete_object_staged,
                            },
                        )
                        .expect(
                            "generated seed-staging output satisfies VerifiedSeedStagingOutput::try_new",
                        ),
                    )
                })
                .boxed()
        }
    }
}

/// Multi-sample seeded `proptest` form builder covering all `1_152` closed [`TransportVerifiedOutputForm::ALL`]
/// variants.
pub fn arb_transport_family_output() -> BoxedStrategy<TransportFamilyOutput> {
    (0_usize..TransportVerifiedOutputForm::ALL.len())
        .prop_flat_map(|idx| {
            arb_transport_family_output_for_form(TransportVerifiedOutputForm::ALL[idx])
        })
        .boxed()
}

/// Multi-sample seeded `proptest` relational output builder emitting request-consistent [`TransportFamilyOutput`]
/// instances for `envelope` that pass receipt validation and `validate_against_request`.
pub fn arb_transport_family_output_for_envelope(
    envelope: &TransportTransferEnvelope,
) -> BoxedStrategy<TransportFamilyOutput> {
    match envelope {
        TransportTransferEnvelope::TranslateRootToLocator(req) => {
            let target = req.target().clone();
            let (locator_kind, swarm_codec_kind) = match req.form() {
                TransportTransferEnvelopeForm::TranslateRootToLocator {
                    emitted_locator_kind,
                    emitted_swarm_codec_kind,
                    ..
                } => (emitted_locator_kind, emitted_swarm_codec_kind),
                TransportTransferEnvelopeForm::AcquireVerifiedPieces {
                    accepted_locator_kind,
                    swarm_codec_kind,
                    ..
                } => (accepted_locator_kind, swarm_codec_kind),
                TransportTransferEnvelopeForm::StageVerifiedObjectForSeeding {
                    locator_kind,
                    swarm_codec_kind,
                    ..
                } => (locator_kind, swarm_codec_kind),
            };
            let translation_form = TransportLocatorTranslationForm {
                target_form: target.form(),
                locator_kind,
                swarm_codec_kind,
            };
            let locator_form = translation_form.swarm_locator_form();
            let explicit_hint = req.relay_hint_uri().map(str::to_owned);
            (
                arb_swarm_locator_product_for_form(locator_form),
                any::<bool>(),
            )
                .prop_map(move |(sample_loc, preserve_req_hint)| {
                    let locator = if preserve_req_hint
                        && locator_kind == SwarmLocatorKind::MerkleStreamNative
                    {
                        SwarmLocatorProduct::try_new(SwarmLocatorProductConstructorParams {
                            form: locator_form,
                            view: SwarmLocatorView {
                                target: locator_target_view_for_target(&target),
                                addressing: SwarmLocatorPayloadView::MerkleStreamNative(
                                    MerkleStreamLocatorView {
                                        relay_hint_uri: explicit_hint.clone(),
                                    },
                                ),
                            },
                        })
                        .expect("request relay_hint_uri encodes into MerkleStreamNative locator")
                    } else {
                        rebind_locator_to_target(&target, locator_form, &sample_loc)
                    };
                    TransportFamilyOutput::LocatorTranslated(
                        TransportLocatorTranslationProduct::try_new(
                            TransportLocatorTranslationConstructorParams {
                                form: translation_form,
                                target: target.clone(),
                                locator,
                            },
                        )
                        .expect("request-consistent translation output is valid"),
                    )
                })
                .boxed()
        }
        TransportTransferEnvelope::AcquireVerifiedPieces(req) => {
            let target = req.target().clone();
            let locators = req.locators().to_vec();
            let selection = req.selection().clone();
            let (locator_kind, swarm_codec_kind) = match req.form() {
                TransportTransferEnvelopeForm::AcquireVerifiedPieces {
                    accepted_locator_kind,
                    swarm_codec_kind,
                    ..
                } => (accepted_locator_kind, swarm_codec_kind),
                TransportTransferEnvelopeForm::TranslateRootToLocator {
                    emitted_locator_kind,
                    emitted_swarm_codec_kind,
                    ..
                } => (emitted_locator_kind, emitted_swarm_codec_kind),
                TransportTransferEnvelopeForm::StageVerifiedObjectForSeeding {
                    locator_kind,
                    swarm_codec_kind,
                    ..
                } => (locator_kind, swarm_codec_kind),
            };
            let out_form = TransportVerifiedOutputForm::VerifiedPieceBatch {
                target_form: target.form(),
                locator_kind,
                swarm_codec_kind,
            };
            (
                0_usize..locators.len().max(1),
                arb_merkle_verified_slice_product(target.form().merkle_verified_slice_form()),
                1_usize..=MAX_VERIFIED_SLICES_PER_PIECE,
                0_u8..=3_u8,
                any::<u64>(),
            )
                .prop_map(
                    move |(loc_idx, sample_slice, slice_count, rem_mode, rem_seed)| {
                        let active_locator = locators[loc_idx % locators.len()].clone();
                        let fill = slice_fill_from_sample(&target, &sample_slice);
                        let (verified_payload, delivered_count) = match &selection {
                            PieceAcquisitionSelection::EmptyObjectRootLeaf => (
                                VerifiedPieceBatchPayload::EmptyObjectRootLeaf {
                                    root_leaf_slice: build_root_leaf_slice_for_target(&target),
                                },
                                0_u64,
                            ),
                            PieceAcquisitionSelection::MissingPieces { piece_indices } => {
                                let pieces: Vec<_> = piece_indices
                                    .iter()
                                    .enumerate()
                                    .map(|(i, idx)| {
                                        build_verified_piece_with_slices(
                                            &target,
                                            idx.index(),
                                            slice_count,
                                            fill.wrapping_add(u8::try_from(i % 251).unwrap_or(0)),
                                        )
                                    })
                                    .collect();
                                let delivered =
                                    u64::try_from(pieces.len()).expect("piece batch fits u64");
                                (VerifiedPieceBatchPayload::Pieces { pieces }, delivered)
                            }
                        };
                        let max_rem = target.piece_count().saturating_sub(delivered_count);
                        let remaining_unfetched_piece_count = match rem_mode {
                            0 => 0,
                            1 => max_rem,
                            _ => {
                                if max_rem == 0 {
                                    0
                                } else {
                                    rem_seed % max_rem.saturating_add(1)
                                }
                            }
                        };
                        TransportFamilyOutput::VerifiedPiecesAcquired(
                            VerifiedPieceAcquisitionOutput::try_new(
                                VerifiedPieceAcquisitionOutputConstructorParams {
                                    form: out_form,
                                    target: target.clone(),
                                    active_locator,
                                    verified_payload,
                                    remaining_unfetched_piece_count,
                                },
                            )
                            .expect("request-consistent acquisition output is valid"),
                        )
                    },
                )
                .boxed()
        }
        TransportTransferEnvelope::StageVerifiedObjectForSeeding(req) => {
            let target = req.target().clone();
            let registered_locators = req.locators().to_vec();
            let delivered_count = match req.verified_payload() {
                VerifiedPieceBatchPayload::EmptyObjectRootLeaf { .. } => 0_u64,
                VerifiedPieceBatchPayload::Pieces { pieces } => {
                    u64::try_from(pieces.len()).expect("delivered piece count fits u64")
                }
            };
            let (locator_kind, swarm_codec_kind) = match req.form() {
                TransportTransferEnvelopeForm::StageVerifiedObjectForSeeding {
                    locator_kind,
                    swarm_codec_kind,
                    ..
                } => (locator_kind, swarm_codec_kind),
                TransportTransferEnvelopeForm::TranslateRootToLocator {
                    emitted_locator_kind,
                    emitted_swarm_codec_kind,
                    ..
                } => (emitted_locator_kind, emitted_swarm_codec_kind),
                TransportTransferEnvelopeForm::AcquireVerifiedPieces {
                    accepted_locator_kind,
                    swarm_codec_kind,
                    ..
                } => (accepted_locator_kind, swarm_codec_kind),
            };
            let out_form = TransportVerifiedOutputForm::StagedSeedReceipt {
                target_form: target.form(),
                locator_kind,
                swarm_codec_kind,
            };
            let piece_count = target.piece_count();
            let extra_span = piece_count.saturating_sub(delivered_count);
            (0_u8..=3_u8, any::<u64>())
                .prop_map(move |(mode, seed_val)| {
                    let staged_piece_count = match mode {
                        0 => delivered_count,
                        1 => piece_count,
                        _ => {
                            if extra_span == 0 {
                                delivered_count
                            } else {
                                delivered_count + (seed_val % extra_span.saturating_add(1))
                            }
                        }
                    };
                    let complete_object_staged = staged_piece_count == piece_count;
                    TransportFamilyOutput::ObjectStagedForSeeding(
                        VerifiedSeedStagingOutput::try_new(
                            VerifiedSeedStagingOutputConstructorParams {
                                form: out_form,
                                target: target.clone(),
                                registered_locators: registered_locators.clone(),
                                staged_piece_count,
                                complete_object_staged,
                            },
                        )
                        .expect("request-consistent seed-staging output is valid"),
                    )
                })
                .boxed()
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct AcqOutSampleSliceSpec {
    pub(super) slices: usize,
    pub(super) fill: u8,
    pub(super) remaining_unfetched_piece_count: u64,
}

pub(super) fn mk_acq_out_sample(
    form: TransportVerifiedOutputForm,
    target: &SwarmObjectTarget,
    locator_kind: SwarmLocatorKind,
    codec_kind: SwarmCodecKind,
    tag: u8,
    indices: &[u64],
    slice_spec: AcqOutSampleSliceSpec,
) -> TransportFamilyOutput {
    TransportFamilyOutput::VerifiedPiecesAcquired(
        VerifiedPieceAcquisitionOutput::try_new(VerifiedPieceAcquisitionOutputConstructorParams {
            form,
            target: target.clone(),
            active_locator: build_locator_for_target(target, locator_kind, codec_kind, tag),
            verified_payload: build_payload_for_piece_indices(
                target,
                indices,
                slice_spec.slices,
                slice_spec.fill,
            ),
            remaining_unfetched_piece_count: slice_spec.remaining_unfetched_piece_count,
        })
        .expect("boundary acquisition output sample is valid"),
    )
}

pub(super) fn mk_seed_out_sample(
    form: TransportVerifiedOutputForm,
    target: SwarmObjectTarget,
    registered_locators: Vec<SwarmLocatorProduct>,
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
        .expect("boundary seed-staging output sample is valid"),
    )
}
