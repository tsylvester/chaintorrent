//! Unit tests for canonical derived `Ord` and `BTreeSet` closed-set ordering across all closed identifiers, subsets, narrowings, comparisons, mismatch descriptors, initial-window geometry, and window progress types in `transport-port::error`.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    InputFingerprintConstructorParamsOverrides, build_input_fingerprint,
};
use boundary_wrappers::secret_wrapper::{KeyedDigestOverrides, build_keyed_digest};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, PieceGeometryForm, PieceIndexConstructorParamsOverrides,
    build_piece_index,
};
use protocol_products::swarm_locators::{CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorKind};

use crate::declaration::{
    TransportCapabilityField, TransportInputSlot, TransportLocatorTranslationFormOverrides,
    TransportObjectTargetFormOverrides, TransportOperationKind, TransportSlotRelation,
    TransportTransferEnvelopeForm, TransportVerifiedOutputForm,
    build_transport_locator_translation_form, build_transport_object_target_form,
};

use super::{
    CompareInputEnvelopeFormsParamsOverrides, CompareInputFingerprintsParamsOverrides,
    CompareOutputEnvelopeFormsParamsOverrides, InitialWindowGeometry, InitialWindowProgressParams,
    InitialWindowProgressParamsOverrides, InputEnvelopeFormComparison, InputFingerprintComparison,
    OutputEnvelopeFormComparison, TransportAlreadyClaimedDisposition, TransportDisposition,
    TransportErrorDomain, TransportInterruptionReason, TransportLiveLeaseDisposition,
    TransportNetworkOperationKind, TransportOperationKindNarrowing,
    TransportPieceVerificationFailureReason, TransportReceiptBoundary,
    TransportReceiptFormMismatch, TransportReplayedFailureDisposition,
    TransportResumableWindowProgressConstructorParamsOverrides,
    TransportUnselectedIdentifierDisposition, TransportWindowProgressParams,
    TransportWindowProgressParamsOverrides, TransportWindowProgressState, VerifiedWindowPieceCount,
    build_distinct_input_envelope_forms, build_distinct_input_fingerprints,
    build_distinct_output_envelope_forms, build_initial_window_progress_params,
    build_transport_resumable_window_progress, build_transport_window_progress_params,
};

fn round_trip_reversed_btreeset<T: Copy + Ord>(items: &[T]) -> Vec<T> {
    let collected: BTreeSet<T> = items.iter().rev().copied().collect();
    collected.into_iter().collect()
}

fn assert_strictly_ascending_slice<T: Copy + Ord + std::fmt::Debug>(items: &[T], ordered: &[T]) {
    for window in items.windows(2) {
        if let [left, right] = window {
            assert!(left < right, "expected {left:?} < {right:?}");
        }
    }
    assert_eq!(ordered, items);
}

/// Covers: SW-01@v2, SW-06@v3, BRANCH-CLOSED-SET-ORDER@v3
/// Contract: derived Ord orders all ten closed error identifier and subset ALL slices strictly ascending in declaration and wire_code order and orders parameterized narrowing, comparison, mismatch, initial-window, window-progress witness/state/params, and progress types deterministically by variant then fields.
/// Arrange: ALL slices of all ten closed identifier and subset enums plus ordered sequences of TransportOperationKindNarrowing, TransportReceiptFormMismatch, DistinctInputEnvelopeForms, InputEnvelopeFormComparison, DistinctOutputEnvelopeForms, OutputEnvelopeFormComparison, DistinctInputFingerprints, InputFingerprintComparison, InitialWindowGeometry, InitialWindowProgressParams, VerifiedWindowPieceCount, TransportWindowProgressState, TransportWindowProgressParams, and TransportResumableWindowProgress.
/// Act: compare adjacent items via Ord and collect each sequence into BTreeSet.
/// Assert: every sequence is strictly ascending under Ord and BTreeSet iteration preserves exact declaration and field order.
#[test]
fn closed_sets_order_strictly_ascending_across_all_and_parameterized_variants() {
    // Arrange
    let target_form =
        build_transport_object_target_form(TransportObjectTargetFormOverrides::default());
    let input_translate = TransportTransferEnvelopeForm::TranslateRootToLocator {
        target_form,
        emitted_locator_kind: SwarmLocatorKind::BitTorrentV1,
        emitted_swarm_codec_kind: SwarmCodecKind::FieldFrame,
    };
    let input_acquire = TransportTransferEnvelopeForm::AcquireVerifiedPieces {
        target_form,
        accepted_locator_kind: SwarmLocatorKind::BitTorrentV1,
        swarm_codec_kind: SwarmCodecKind::FieldFrame,
        candidate_peer_policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
    };
    let input_stage = TransportTransferEnvelopeForm::StageVerifiedObjectForSeeding {
        target_form,
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        swarm_codec_kind: SwarmCodecKind::FieldFrame,
        candidate_peer_policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
    };
    let output_translate =
        TransportVerifiedOutputForm::LocatorTranslation(build_transport_locator_translation_form(
            TransportLocatorTranslationFormOverrides::default(),
        ));
    let output_batch = TransportVerifiedOutputForm::VerifiedPieceBatch {
        target_form,
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        swarm_codec_kind: SwarmCodecKind::FieldFrame,
    };
    let output_staged = TransportVerifiedOutputForm::StagedSeedReceipt {
        target_form,
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        swarm_codec_kind: SwarmCodecKind::FieldFrame,
    };
    let op_narrowings = [
        TransportOperationKindNarrowing::NonNetwork(TransportOperationKind::TranslateRootToLocator),
        TransportOperationKindNarrowing::Network(
            TransportNetworkOperationKind::AcquireVerifiedPieces,
        ),
        TransportOperationKindNarrowing::Network(
            TransportNetworkOperationKind::StageVerifiedObjectForSeeding,
        ),
    ];
    let distinct_inputs = [
        build_distinct_input_envelope_forms(CompareInputEnvelopeFormsParamsOverrides {
            expected_form: Some(input_translate),
            actual_form: Some(input_acquire),
        }),
        build_distinct_input_envelope_forms(CompareInputEnvelopeFormsParamsOverrides {
            expected_form: Some(input_translate),
            actual_form: Some(input_stage),
        }),
        build_distinct_input_envelope_forms(CompareInputEnvelopeFormsParamsOverrides {
            expected_form: Some(input_acquire),
            actual_form: Some(input_translate),
        }),
    ];
    let input_comparisons = [
        InputEnvelopeFormComparison::Identical {
            form: input_translate,
        },
        InputEnvelopeFormComparison::Identical {
            form: input_acquire,
        },
        InputEnvelopeFormComparison::Distinct(distinct_inputs[0]),
        InputEnvelopeFormComparison::Distinct(distinct_inputs[1]),
    ];
    let distinct_outputs = [
        build_distinct_output_envelope_forms(CompareOutputEnvelopeFormsParamsOverrides {
            expected_form: Some(output_translate),
            actual_form: Some(output_batch),
        }),
        build_distinct_output_envelope_forms(CompareOutputEnvelopeFormsParamsOverrides {
            expected_form: Some(output_translate),
            actual_form: Some(output_staged),
        }),
        build_distinct_output_envelope_forms(CompareOutputEnvelopeFormsParamsOverrides {
            expected_form: Some(output_batch),
            actual_form: Some(output_translate),
        }),
    ];
    let output_comparisons = [
        OutputEnvelopeFormComparison::Identical {
            form: output_translate,
        },
        OutputEnvelopeFormComparison::Identical { form: output_batch },
        OutputEnvelopeFormComparison::Distinct(distinct_outputs[0]),
        OutputEnvelopeFormComparison::Distinct(distinct_outputs[1]),
    ];
    let fp_low = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(build_keyed_digest(KeyedDigestOverrides {
            bytes: Some([0x11_u8; 64]),
        })),
    });
    let fp_mid = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(build_keyed_digest(KeyedDigestOverrides {
            bytes: Some([0x22_u8; 64]),
        })),
    });
    let fp_high = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(build_keyed_digest(KeyedDigestOverrides {
            bytes: Some([0x33_u8; 64]),
        })),
    });
    let distinct_fps = [
        build_distinct_input_fingerprints(CompareInputFingerprintsParamsOverrides {
            expected_fingerprint: Some(fp_low),
            actual_fingerprint: Some(fp_mid),
        }),
        build_distinct_input_fingerprints(CompareInputFingerprintsParamsOverrides {
            expected_fingerprint: Some(fp_low),
            actual_fingerprint: Some(fp_high),
        }),
        build_distinct_input_fingerprints(CompareInputFingerprintsParamsOverrides {
            expected_fingerprint: Some(fp_mid),
            actual_fingerprint: Some(fp_low),
        }),
    ];
    let fp_comparisons = [
        InputFingerprintComparison::Identical {
            fingerprint: fp_low,
        },
        InputFingerprintComparison::Identical {
            fingerprint: fp_mid,
        },
        InputFingerprintComparison::Distinct(distinct_fps[0]),
        InputFingerprintComparison::Distinct(distinct_fps[1]),
    ];
    let piece_zero = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(0) });
    let piece_one = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(1) });
    let initial_windows = [
        InitialWindowGeometry::EmptyObject,
        InitialWindowGeometry::NonEmpty {
            first_missing_piece_index: piece_zero,
            additional_pieces_after_first: 1,
        },
        InitialWindowGeometry::NonEmpty {
            first_missing_piece_index: piece_zero,
            additional_pieces_after_first: 2,
        },
        InitialWindowGeometry::NonEmpty {
            first_missing_piece_index: piece_one,
            additional_pieces_after_first: 0,
        },
    ];
    let evm_geometry = PieceGeometryForm::EvmAbi {
        counter_layout: CounterLayout::NinetySixIvThirtyTwo,
        extent_width: ExtentWireWidth::TwoFiftySix,
    };
    let initial_progress_params: [InitialWindowProgressParams; 3] = [
        build_initial_window_progress_params(InitialWindowProgressParamsOverrides {
            window: Some(initial_windows[0]),
            ..Default::default()
        }),
        build_initial_window_progress_params(InitialWindowProgressParamsOverrides {
            window: Some(initial_windows[1]),
            ..Default::default()
        }),
        build_initial_window_progress_params(InitialWindowProgressParamsOverrides {
            geometry_form: Some(evm_geometry),
            window: Some(initial_windows[0]),
        }),
    ];
    let verified_counts = [
        VerifiedWindowPieceCount::WindowCount(0),
        VerifiedWindowPieceCount::WindowCount(2),
        VerifiedWindowPieceCount::ThroughPiece(piece_zero),
        VerifiedWindowPieceCount::ThroughPiece(piece_one),
    ];
    let window_states = [
        TransportWindowProgressState::AllPiecesVerified {
            verified_piece_count: 0,
        },
        TransportWindowProgressState::AllPiecesVerified {
            verified_piece_count: 2,
        },
        TransportWindowProgressState::MissingPiecesRemain {
            verified_pieces: VerifiedWindowPieceCount::WindowCount(1),
            next_missing_piece_index: piece_zero,
            additional_pieces_beyond_floor: 0,
        },
        TransportWindowProgressState::MissingPiecesRemain {
            verified_pieces: VerifiedWindowPieceCount::WindowCount(2),
            next_missing_piece_index: piece_zero,
            additional_pieces_beyond_floor: 0,
        },
        TransportWindowProgressState::MissingPiecesRemain {
            verified_pieces: VerifiedWindowPieceCount::WindowCount(2),
            next_missing_piece_index: piece_one,
            additional_pieces_beyond_floor: 0,
        },
        TransportWindowProgressState::MissingPiecesRemain {
            verified_pieces: VerifiedWindowPieceCount::WindowCount(2),
            next_missing_piece_index: piece_one,
            additional_pieces_beyond_floor: 3,
        },
    ];
    let window_progress_params: [TransportWindowProgressParams; 3] = [
        build_transport_window_progress_params(TransportWindowProgressParamsOverrides {
            state: Some(window_states[0]),
            ..Default::default()
        }),
        build_transport_window_progress_params(TransportWindowProgressParamsOverrides {
            state: Some(window_states[2]),
            ..Default::default()
        }),
        build_transport_window_progress_params(TransportWindowProgressParamsOverrides {
            geometry_form: Some(evm_geometry),
            state: Some(window_states[0]),
        }),
    ];
    let mismatches = [
        TransportReceiptFormMismatch::InputEnvelopeForm {
            expected_form: input_translate,
            actual_form: input_acquire,
        },
        TransportReceiptFormMismatch::InputSlotCapability {
            slot: TransportInputSlot::ObjectTarget,
            capability_field: TransportCapabilityField::AllowedOperations,
        },
        TransportReceiptFormMismatch::InputSlotCapability {
            slot: TransportInputSlot::Outboard,
            capability_field: TransportCapabilityField::AllowedOperations,
        },
        TransportReceiptFormMismatch::SlotRelation {
            violated_relation: TransportSlotRelation::TargetAndOutboardShareSchemeAndRoot,
        },
        TransportReceiptFormMismatch::OutputEnvelopeForm {
            expected_form: output_translate,
            actual_form: output_batch,
        },
    ];
    let progresses = [
        build_transport_resumable_window_progress(
            TransportResumableWindowProgressConstructorParamsOverrides {
                total_piece_count: Some(4),
                verified_piece_count: Some(1),
                ..Default::default()
            },
        ),
        build_transport_resumable_window_progress(
            TransportResumableWindowProgressConstructorParamsOverrides {
                total_piece_count: Some(4),
                verified_piece_count: Some(2),
                ..Default::default()
            },
        ),
        build_transport_resumable_window_progress(
            TransportResumableWindowProgressConstructorParamsOverrides {
                total_piece_count: Some(6),
                verified_piece_count: Some(2),
                ..Default::default()
            },
        ),
    ];

    // Act
    let ordered_domains = round_trip_reversed_btreeset(&TransportErrorDomain::ALL);
    let ordered_dispositions = round_trip_reversed_btreeset(&TransportDisposition::ALL);
    let ordered_boundaries = round_trip_reversed_btreeset(&TransportReceiptBoundary::ALL);
    let ordered_piece_reasons =
        round_trip_reversed_btreeset(&TransportPieceVerificationFailureReason::ALL);
    let ordered_interruptions = round_trip_reversed_btreeset(&TransportInterruptionReason::ALL);
    let ordered_unselected_disps =
        round_trip_reversed_btreeset(&TransportUnselectedIdentifierDisposition::ALL);
    let ordered_live_lease_disps =
        round_trip_reversed_btreeset(&TransportLiveLeaseDisposition::ALL);
    let ordered_already_claimed_disps =
        round_trip_reversed_btreeset(&TransportAlreadyClaimedDisposition::ALL);
    let ordered_replayed_disps =
        round_trip_reversed_btreeset(&TransportReplayedFailureDisposition::ALL);
    let ordered_network_ops = round_trip_reversed_btreeset(&TransportNetworkOperationKind::ALL);
    let ordered_op_narrowings = round_trip_reversed_btreeset(&op_narrowings);
    let ordered_mismatches = round_trip_reversed_btreeset(&mismatches);
    let ordered_distinct_inputs = round_trip_reversed_btreeset(&distinct_inputs);
    let ordered_input_comparisons = round_trip_reversed_btreeset(&input_comparisons);
    let ordered_distinct_outputs = round_trip_reversed_btreeset(&distinct_outputs);
    let ordered_output_comparisons = round_trip_reversed_btreeset(&output_comparisons);
    let ordered_distinct_fps = round_trip_reversed_btreeset(&distinct_fps);
    let ordered_fp_comparisons = round_trip_reversed_btreeset(&fp_comparisons);
    let ordered_initial_windows = round_trip_reversed_btreeset(&initial_windows);
    let ordered_initial_params = round_trip_reversed_btreeset(&initial_progress_params);
    let ordered_verified_counts = round_trip_reversed_btreeset(&verified_counts);
    let ordered_window_states = round_trip_reversed_btreeset(&window_states);
    let ordered_window_params = round_trip_reversed_btreeset(&window_progress_params);
    let ordered_progresses = round_trip_reversed_btreeset(&progresses);

    // Assert
    assert_strictly_ascending_slice(&TransportErrorDomain::ALL, &ordered_domains);
    assert_strictly_ascending_slice(&TransportDisposition::ALL, &ordered_dispositions);
    assert_strictly_ascending_slice(&TransportReceiptBoundary::ALL, &ordered_boundaries);
    assert_strictly_ascending_slice(
        &TransportPieceVerificationFailureReason::ALL,
        &ordered_piece_reasons,
    );
    assert_strictly_ascending_slice(&TransportInterruptionReason::ALL, &ordered_interruptions);
    assert_strictly_ascending_slice(
        &TransportUnselectedIdentifierDisposition::ALL,
        &ordered_unselected_disps,
    );
    assert_strictly_ascending_slice(
        &TransportLiveLeaseDisposition::ALL,
        &ordered_live_lease_disps,
    );
    assert_strictly_ascending_slice(
        &TransportAlreadyClaimedDisposition::ALL,
        &ordered_already_claimed_disps,
    );
    assert_strictly_ascending_slice(
        &TransportReplayedFailureDisposition::ALL,
        &ordered_replayed_disps,
    );
    assert_strictly_ascending_slice(&TransportNetworkOperationKind::ALL, &ordered_network_ops);
    assert_strictly_ascending_slice(&op_narrowings, &ordered_op_narrowings);
    assert_strictly_ascending_slice(&mismatches, &ordered_mismatches);
    assert_strictly_ascending_slice(&distinct_inputs, &ordered_distinct_inputs);
    assert_strictly_ascending_slice(&input_comparisons, &ordered_input_comparisons);
    assert_strictly_ascending_slice(&distinct_outputs, &ordered_distinct_outputs);
    assert_strictly_ascending_slice(&output_comparisons, &ordered_output_comparisons);
    assert_strictly_ascending_slice(&distinct_fps, &ordered_distinct_fps);
    assert_strictly_ascending_slice(&fp_comparisons, &ordered_fp_comparisons);
    assert_strictly_ascending_slice(&initial_windows, &ordered_initial_windows);
    assert_strictly_ascending_slice(&initial_progress_params, &ordered_initial_params);
    assert_strictly_ascending_slice(&verified_counts, &ordered_verified_counts);
    assert_strictly_ascending_slice(&window_states, &ordered_window_states);
    assert_strictly_ascending_slice(&window_progress_params, &ordered_window_params);
    assert_strictly_ascending_slice(&progresses, &ordered_progresses);
} // closed_sets_order_strictly_ascending_across_all_and_parameterized_variants
