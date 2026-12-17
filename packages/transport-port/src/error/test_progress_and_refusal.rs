//! Unit tests for `TransportResumableWindowProgress`, `TransportRefusalDetail` disposition and context projections, and closed-set canonical ordering.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, InputFingerprintConstructorParamsOverrides,
    ObservedServiceSettlementConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token, build_input_fingerprint,
    build_observed_service_settlement, build_settlement_outcome_envelope,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{KeyedDigestOverrides, build_keyed_digest};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, PieceGeometryForm, PieceIndexConstructorParamsOverrides,
    build_piece_index,
};
use protocol_products::swarm_locators::{CandidatePeerPolicy, SwarmCodecKind, SwarmLocatorKind};

use crate::declaration::{
    TransportCapabilityField, TransportDeclarationError, TransportDomain, TransportIdentifier,
    TransportInputSlot, TransportLocatorTranslationFormOverrides, TransportObjectKind,
    TransportObjectTargetFormOverrides, TransportOperationKind, TransportSlotRelation,
    TransportTransferEnvelopeForm, TransportVerifiedOutputForm,
    build_transport_locator_translation_form, build_transport_object_target_form,
};

use super::{
    TransportDisposition, TransportErrorDomain, TransportErrorValidationError,
    TransportInterruptionReason, TransportPieceVerificationFailureReason, TransportReceiptBoundary,
    TransportReceiptFormMismatch, TransportRefusalDetail, TransportResumableWindowProgress,
    TransportResumableWindowProgressConstructorParamsOverrides, build_transport_object_error_scope,
    build_transport_resumable_window_progress,
    build_transport_resumable_window_progress_constructor_params,
};

/// Covers: SW-06, BRANCH-PROGRESS-VERIFIED-EXCEEDS-TOTAL, BRANCH-PROGRESS-UNEXPECTED-MISSING-WHEN-COMPLETE, BRANCH-PROGRESS-MISSING-NEXT-INDEX-OR-OUT-OF-RANGE
/// Contract: TransportResumableWindowProgress::try_new refuses verified_piece_count > total_piece_count, Some(next_missing_piece_index) when complete, and None or out-of-range next_missing_piece_index when incomplete.
/// Arrange: four boundary constructor parameter sets covering verified > total, complete window with Some(cursor), incomplete window with None cursor, and incomplete window with index >= total_piece_count.
/// Act: invoke TransportResumableWindowProgress::try_new on all four invalid parameter sets.
/// Assert: each call fails closed with VerifiedPieceCountExceedsTotal, UnexpectedMissingPieceWhenComplete, MissingNextPieceIndexForIncompleteWindow, or NextMissingPieceIndexOutOfRange.
#[test]
fn resumable_window_progress_refuses_verified_exceeding_total_and_invalid_cursors() {
    // Arrange
    let piece_zero = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(0) });
    let piece_four = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(4) });
    let exceeds_params = build_transport_resumable_window_progress_constructor_params(
        TransportResumableWindowProgressConstructorParamsOverrides {
            total_piece_count: Some(4),
            verified_piece_count: Some(5),
            next_missing_piece_index: Some(None),
            ..Default::default()
        },
    );
    let unexpected_cursor_params = build_transport_resumable_window_progress_constructor_params(
        TransportResumableWindowProgressConstructorParamsOverrides {
            total_piece_count: Some(4),
            verified_piece_count: Some(4),
            next_missing_piece_index: Some(Some(piece_zero)),
            ..Default::default()
        },
    );
    let missing_cursor_params = build_transport_resumable_window_progress_constructor_params(
        TransportResumableWindowProgressConstructorParamsOverrides {
            total_piece_count: Some(4),
            verified_piece_count: Some(2),
            next_missing_piece_index: Some(None),
            ..Default::default()
        },
    );
    let out_of_range_params = build_transport_resumable_window_progress_constructor_params(
        TransportResumableWindowProgressConstructorParamsOverrides {
            total_piece_count: Some(4),
            verified_piece_count: Some(2),
            next_missing_piece_index: Some(Some(piece_four)),
            ..Default::default()
        },
    );

    // Act
    let exceeds_result = TransportResumableWindowProgress::try_new(exceeds_params);
    let unexpected_result = TransportResumableWindowProgress::try_new(unexpected_cursor_params);
    let missing_result = TransportResumableWindowProgress::try_new(missing_cursor_params);
    let out_of_range_result = TransportResumableWindowProgress::try_new(out_of_range_params);

    // Assert
    assert_eq!(
        exceeds_result,
        Err(
            TransportErrorValidationError::VerifiedPieceCountExceedsTotal {
                verified_piece_count: 5,
                total_piece_count: 4,
            }
        )
    );
    assert_eq!(
        unexpected_result,
        Err(
            TransportErrorValidationError::UnexpectedMissingPieceWhenComplete {
                next_missing_piece_index: piece_zero,
                total_piece_count: 4,
            }
        )
    );
    assert_eq!(
        missing_result,
        Err(
            TransportErrorValidationError::MissingNextPieceIndexForIncompleteWindow {
                verified_piece_count: 2,
                total_piece_count: 4,
            }
        )
    );
    assert_eq!(
        out_of_range_result,
        Err(
            TransportErrorValidationError::NextMissingPieceIndexOutOfRange {
                next_missing_piece_index: piece_four,
                total_piece_count: 4,
            }
        )
    );
} // resumable_window_progress_refuses_verified_exceeding_total_and_invalid_cursors

/// Covers: SW-06, BRANCH-PROGRESS-VALID-AND-INSPECT
/// Contract: TransportResumableWindowProgress::try_new derives remaining_piece_count via checked subtraction for both incomplete and complete windows and exposes exact field values on inspection.
/// Arrange: an incomplete 8-piece EvmAbi window with 3 verified pieces and cursor PieceIndex(5), plus a complete 0-piece empty-object window with None cursor.
/// Act: construct both TransportResumableWindowProgress instances and inspect all five const accessors.
/// Assert: incomplete window reports evm_geometry, total_piece_count 8, verified_piece_count 3, remaining_piece_count 5, and Some(PieceIndex(5)); complete 0-piece window reports total_piece_count 0, verified_piece_count 0, remaining_piece_count 0, and None.
#[test]
fn resumable_window_progress_constructs_and_inspects_complete_and_incomplete_windows() {
    // Arrange
    let evm_geometry = PieceGeometryForm::EvmAbi {
        counter_layout: CounterLayout::NinetySixIvThirtyTwo,
        extent_width: ExtentWireWidth::TwoFiftySix,
    };
    let cursor_five = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(5) });
    let incomplete_params = build_transport_resumable_window_progress_constructor_params(
        TransportResumableWindowProgressConstructorParamsOverrides {
            geometry_form: Some(evm_geometry),
            total_piece_count: Some(8),
            verified_piece_count: Some(3),
            next_missing_piece_index: Some(Some(cursor_five)),
        },
    );
    let empty_complete_params = build_transport_resumable_window_progress_constructor_params(
        TransportResumableWindowProgressConstructorParamsOverrides {
            total_piece_count: Some(0),
            verified_piece_count: Some(0),
            next_missing_piece_index: Some(None),
            ..Default::default()
        },
    );

    // Act
    let incomplete = TransportResumableWindowProgress::try_new(incomplete_params)
        .expect("incomplete window with in-bounds cursor is valid");
    let complete = TransportResumableWindowProgress::try_new(empty_complete_params)
        .expect("empty complete window with None cursor is valid");

    // Assert
    assert_eq!(incomplete.geometry_form(), evm_geometry);
    assert_eq!(incomplete.total_piece_count(), 8);
    assert_eq!(incomplete.verified_piece_count(), 3);
    assert_eq!(incomplete.remaining_piece_count(), 5);
    assert_eq!(incomplete.next_missing_piece_index(), Some(cursor_five));

    assert_eq!(complete.total_piece_count(), 0);
    assert_eq!(complete.verified_piece_count(), 0);
    assert_eq!(complete.remaining_piece_count(), 0);
    assert_eq!(complete.next_missing_piece_index(), None);
} // resumable_window_progress_constructs_and_inspects_complete_and_incomplete_windows

/// Covers: SW-01, SW-06, BRANCH-REFUSAL-DETAIL-DISPOSITION-RULES
/// Contract: TransportRefusalDetail assigns each closed variant its canonical default_disposition and admits strictly its declared TransportDisposition subset via admits_disposition.
/// Arrange: all ten closed TransportRefusalDetail variants paired with expected default disposition and full 4-element admission bitmap over TransportDisposition::ALL.
/// Act: evaluate default_disposition() and admits_disposition(d) across all ten variants and all four TransportDisposition values.
/// Assert: every variant matches its exact default disposition and admission verdict across all four dispositions.
#[test]
fn refusal_detail_projects_default_dispositions_and_admitted_dispositions() {
    // Arrange
    let idempotency_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let observed_outcome =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            payload: Some(SettlementOutcomePayload::ObservedSettlement(
                build_observed_service_settlement(
                    ObservedServiceSettlementConstructorParamsOverrides::default(),
                ),
            )),
            ..Default::default()
        });
    let fp_a = build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default());
    let fp_b = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(build_keyed_digest(KeyedDigestOverrides {
            bytes: Some([0x9E_u8; 64]),
        })),
    });
    let cases: [(TransportRefusalDetail, TransportDisposition, [bool; 4]); 10] = [
        (
            TransportRefusalDetail::ReceiptFormRefusal {
                mismatch: TransportReceiptFormMismatch::SlotRelation {
                    violated_relation: TransportSlotRelation::TargetAndOutboardShareSchemeAndRoot,
                },
            },
            TransportDisposition::ValueRefusal,
            [true, false, false, false],
        ),
        (
            TransportRefusalDetail::HolderScopeRefusal {
                violated_field: TransportCapabilityField::AllowedOperations,
                operation_kind: TransportOperationKind::AcquireVerifiedPieces,
                object_kind: TransportObjectKind::DeploymentCiphertext,
                locator_kind: SwarmLocatorKind::BitTorrentV1,
                peer_dial_policy: Some(CandidatePeerPolicy::GlobalUnicastAdmitted),
            },
            TransportDisposition::ValueRefusal,
            [true, false, false, false],
        ),
        (
            TransportRefusalDetail::DeclarationValidation {
                boundary: TransportReceiptBoundary::InputEnvelope,
                error: TransportDeclarationError::UnknownWireCode {
                    domain: TransportDomain::ObjectKind,
                    wire_code: 0_u8,
                },
            },
            TransportDisposition::ValueRefusal,
            [true, false, false, false],
        ),
        (
            TransportRefusalDetail::PieceMerkleVerificationRefusal {
                object_scope: build_transport_object_error_scope(),
                commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                merkle_codec_kind: MerkleCodecKind::FieldFrame,
                swarm_codec_kind: SwarmCodecKind::FieldFrame,
                offending_piece_index: None,
                reason: TransportPieceVerificationFailureReason::StreamingMerklePathMismatch,
            },
            TransportDisposition::ValueRefusal,
            [true, false, false, false],
        ),
        (
            TransportRefusalDetail::ResumableTransferInterrupted {
                operation_kind: TransportOperationKind::AcquireVerifiedPieces,
                object_scope: build_transport_object_error_scope(),
                locator_kind: SwarmLocatorKind::BitTorrentV1,
                reason: TransportInterruptionReason::CallDeadlineElapsed,
                progress: build_transport_resumable_window_progress(
                    TransportResumableWindowProgressConstructorParamsOverrides::default(),
                ),
            },
            TransportDisposition::PreEffectFailure,
            [false, true, false, false],
        ),
        (
            TransportRefusalDetail::UnselectedIdentifier {
                identifier: TransportIdentifier::Rqbit,
            },
            TransportDisposition::ValueRefusal,
            [true, true, false, false],
        ),
        (
            TransportRefusalDetail::ReplayedFailure {
                idempotency_key,
                outcome: observed_outcome,
            },
            TransportDisposition::SettledPostEffectFailure,
            [true, false, true, false],
        ),
        (
            TransportRefusalDetail::LiveLeaseConflict {
                idempotency_key,
                active_fencing_token: build_fencing_token(
                    FencingTokenConstructorParamsOverrides::default(),
                ),
            },
            TransportDisposition::PreEffectFailure,
            [false, true, false, true],
        ),
        (
            TransportRefusalDetail::KeyPayloadMismatch {
                idempotency_key,
                expected_fingerprint: fp_a,
                actual_fingerprint: fp_b,
            },
            TransportDisposition::ValueRefusal,
            [true, false, false, false],
        ),
        (
            TransportRefusalDetail::AlreadyClaimedSingleUseOutput { idempotency_key },
            TransportDisposition::ValueRefusal,
            [true, false, true, false],
        ),
    ];

    // Act
    let actual_defaults = cases
        .iter()
        .map(|(detail, _, _)| detail.default_disposition())
        .collect::<Vec<TransportDisposition>>();
    let actual_admissions = cases
        .iter()
        .map(|(detail, _, _)| TransportDisposition::ALL.map(|disp| detail.admits_disposition(disp)))
        .collect::<Vec<[bool; 4]>>();

    // Assert
    for (idx, (detail, expected_default, expected_admissions)) in cases.iter().enumerate() {
        assert_eq!(actual_defaults[idx], *expected_default);
        for ((disp, &actual_admitted), &expected_admitted) in TransportDisposition::ALL
            .iter()
            .zip(actual_admissions[idx].iter())
            .zip(expected_admissions.iter())
        {
            assert_eq!(
                actual_admitted,
                expected_admitted,
                "detail {detail:?} disposition {}",
                disp.name()
            );
        }
    }
} // refusal_detail_projects_default_dispositions_and_admitted_dispositions

/// Covers: SW-01, SW-06, BRANCH-REFUSAL-DETAIL-IMPLIED-CONTEXT
/// Contract: TransportRefusalDetail projects implied_operation_kind from ReceiptFormRefusal, HolderScopeRefusal, and ResumableTransferInterrupted and implied_idempotency_key from ReplayedFailure, LiveLeaseConflict, KeyPayloadMismatch, and AlreadyClaimedSingleUseOutput.
/// Arrange: representative TransportRefusalDetail variants with and without operation kinds and idempotency keys.
/// Act: evaluate implied_operation_kind() and implied_idempotency_key() on every variant.
/// Assert: operation-bearing variants yield Some(expected_op) and None key; idempotency variants yield None op and Some(key); remaining variants yield (None, None).
#[test]
fn refusal_detail_projects_implied_operation_kind_and_idempotency_key() {
    // Arrange
    let target_form =
        build_transport_object_target_form(TransportObjectTargetFormOverrides::default());
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let observed_outcome =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            payload: Some(SettlementOutcomePayload::ObservedSettlement(
                build_observed_service_settlement(
                    ObservedServiceSettlementConstructorParamsOverrides::default(),
                ),
            )),
            ..Default::default()
        });
    let fp_a = build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default());
    let fp_b = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(build_keyed_digest(KeyedDigestOverrides {
            bytes: Some([0xAB_u8; 64]),
        })),
    });

    let receipt_input = TransportRefusalDetail::ReceiptFormRefusal {
        mismatch: TransportReceiptFormMismatch::InputEnvelopeForm {
            expected_form: TransportTransferEnvelopeForm::TranslateRootToLocator {
                target_form,
                emitted_locator_kind: SwarmLocatorKind::BitTorrentV1,
                emitted_swarm_codec_kind: SwarmCodecKind::FieldFrame,
            },
            actual_form: TransportTransferEnvelopeForm::AcquireVerifiedPieces {
                target_form,
                accepted_locator_kind: SwarmLocatorKind::BitTorrentV1,
                swarm_codec_kind: SwarmCodecKind::FieldFrame,
                candidate_peer_policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
            },
        },
    };
    let receipt_slot = TransportRefusalDetail::ReceiptFormRefusal {
        mismatch: TransportReceiptFormMismatch::InputSlotCapability {
            slot: TransportInputSlot::Outboard,
            capability_field: TransportCapabilityField::AcceptedCommitmentSchemes,
        },
    };
    let holder_scope = TransportRefusalDetail::HolderScopeRefusal {
        violated_field: TransportCapabilityField::AllowedObjectKinds,
        operation_kind: TransportOperationKind::StageVerifiedObjectForSeeding,
        object_kind: TransportObjectKind::HeaderSidecar,
        locator_kind: SwarmLocatorKind::MerkleStreamNative,
        peer_dial_policy: Some(CandidatePeerPolicy::LocalNetworkAdmitted),
    };
    let declaration_val = TransportRefusalDetail::DeclarationValidation {
        boundary: TransportReceiptBoundary::EmittedOutput,
        error: TransportDeclarationError::EmptyLocatorSet,
    };
    let piece_merkle = TransportRefusalDetail::PieceMerkleVerificationRefusal {
        object_scope: build_transport_object_error_scope(),
        commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        merkle_codec_kind: MerkleCodecKind::FieldFrame,
        swarm_codec_kind: SwarmCodecKind::FieldFrame,
        offending_piece_index: None,
        reason: TransportPieceVerificationFailureReason::FinalLeafByteLengthMismatch,
    };
    let interrupted = TransportRefusalDetail::ResumableTransferInterrupted {
        operation_kind: TransportOperationKind::AcquireVerifiedPieces,
        object_scope: build_transport_object_error_scope(),
        locator_kind: SwarmLocatorKind::BitTorrentV1,
        reason: TransportInterruptionReason::TransferCancelled,
        progress: build_transport_resumable_window_progress(
            TransportResumableWindowProgressConstructorParamsOverrides::default(),
        ),
    };
    let unselected = TransportRefusalDetail::UnselectedIdentifier {
        identifier: TransportIdentifier::Rqbit,
    };
    let replayed = TransportRefusalDetail::ReplayedFailure {
        idempotency_key: key,
        outcome: observed_outcome,
    };
    let lease_conflict = TransportRefusalDetail::LiveLeaseConflict {
        idempotency_key: key,
        active_fencing_token: build_fencing_token(FencingTokenConstructorParamsOverrides::default()),
    };
    let key_mismatch = TransportRefusalDetail::KeyPayloadMismatch {
        idempotency_key: key,
        expected_fingerprint: fp_a,
        actual_fingerprint: fp_b,
    };
    let already_claimed = TransportRefusalDetail::AlreadyClaimedSingleUseOutput {
        idempotency_key: key,
    };
    let details = [
        &receipt_input,
        &receipt_slot,
        &holder_scope,
        &declaration_val,
        &piece_merkle,
        &interrupted,
        &unselected,
        &replayed,
        &lease_conflict,
        &key_mismatch,
        &already_claimed,
    ];

    // Act
    let implied_ops = details.map(|detail| detail.implied_operation_kind());
    let implied_keys = details.map(|detail| detail.implied_idempotency_key());

    // Assert
    assert_eq!(
        implied_ops,
        [
            Some(TransportOperationKind::TranslateRootToLocator),
            None,
            Some(TransportOperationKind::StageVerifiedObjectForSeeding),
            None,
            None,
            Some(TransportOperationKind::AcquireVerifiedPieces),
            None,
            None,
            None,
            None,
            None,
        ]
    );
    assert_eq!(
        implied_keys,
        [
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(key),
            Some(key),
            Some(key),
            Some(key),
        ]
    );
} // refusal_detail_projects_implied_operation_kind_and_idempotency_key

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

/// Covers: SW-01, SW-06, BRANCH-CLOSED-SET-ORDER
/// Contract: derived Ord orders all five closed error identifier ALL slices strictly ascending in declaration and wire_code order and orders parameterized TransportReceiptFormMismatch and TransportResumableWindowProgress values deterministically by variant then fields.
/// Arrange: ALL slices of all five error identifier types plus ordered sequences of TransportReceiptFormMismatch and TransportResumableWindowProgress differing by variant and by single fields.
/// Act: compare adjacent items via Ord and collect each sequence into BTreeSet.
/// Assert: every sequence is strictly ascending under Ord and BTreeSet iteration preserves exact declaration and field order.
#[test]
fn closed_sets_order_strictly_ascending_across_all_and_parameterized_variants() {
    // Arrange
    let target_form =
        build_transport_object_target_form(TransportObjectTargetFormOverrides::default());
    let mismatches = [
        TransportReceiptFormMismatch::InputEnvelopeForm {
            expected_form: TransportTransferEnvelopeForm::TranslateRootToLocator {
                target_form,
                emitted_locator_kind: SwarmLocatorKind::BitTorrentV1,
                emitted_swarm_codec_kind: SwarmCodecKind::FieldFrame,
            },
            actual_form: TransportTransferEnvelopeForm::AcquireVerifiedPieces {
                target_form,
                accepted_locator_kind: SwarmLocatorKind::BitTorrentV1,
                swarm_codec_kind: SwarmCodecKind::FieldFrame,
                candidate_peer_policy: CandidatePeerPolicy::GlobalUnicastAdmitted,
            },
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
            expected_form: TransportVerifiedOutputForm::LocatorTranslation(
                build_transport_locator_translation_form(
                    TransportLocatorTranslationFormOverrides::default(),
                ),
            ),
            actual_form: TransportVerifiedOutputForm::VerifiedPieceBatch {
                target_form,
                locator_kind: SwarmLocatorKind::BitTorrentV1,
                swarm_codec_kind: SwarmCodecKind::FieldFrame,
            },
        },
    ];
    let progress_a = build_transport_resumable_window_progress(
        TransportResumableWindowProgressConstructorParamsOverrides {
            total_piece_count: Some(4),
            verified_piece_count: Some(1),
            ..Default::default()
        },
    );
    let progress_b = build_transport_resumable_window_progress(
        TransportResumableWindowProgressConstructorParamsOverrides {
            total_piece_count: Some(4),
            verified_piece_count: Some(2),
            ..Default::default()
        },
    );
    let progress_c = build_transport_resumable_window_progress(
        TransportResumableWindowProgressConstructorParamsOverrides {
            total_piece_count: Some(6),
            verified_piece_count: Some(2),
            ..Default::default()
        },
    );
    let progresses = [progress_a, progress_b, progress_c];

    // Act
    let ordered_domains = round_trip_reversed_btreeset(&TransportErrorDomain::ALL);
    let ordered_dispositions = round_trip_reversed_btreeset(&TransportDisposition::ALL);
    let ordered_boundaries = round_trip_reversed_btreeset(&TransportReceiptBoundary::ALL);
    let ordered_piece_reasons =
        round_trip_reversed_btreeset(&TransportPieceVerificationFailureReason::ALL);
    let ordered_interruptions = round_trip_reversed_btreeset(&TransportInterruptionReason::ALL);
    let ordered_mismatches = round_trip_reversed_btreeset(&mismatches);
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
    assert_strictly_ascending_slice(&mismatches, &ordered_mismatches);
    assert_strictly_ascending_slice(&progresses, &ordered_progresses);
} // closed_sets_order_strictly_ascending_across_all_and_parameterized_variants
