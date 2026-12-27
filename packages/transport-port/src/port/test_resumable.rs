//! Unit tests for `transport-port::port` resumable piece-window interruption reporting, direct `MissingPieces` recovery, and opaque `MemberSource` error downcasting (`SW-06@v2`).

use protocol_products::piece_geometry::{PieceIndexConstructorParamsOverrides, build_piece_index};

use crate::declaration::{
    PieceAcquisitionSelection, PieceAcquisitionTransferEnvelopeOverrides, TransportFamilyOutput,
    TransportHolderScopeOverrides, TransportIdentifier, TransportTransferEnvelope,
    VerifiedPieceAcquisitionOutputOverrides, VerifiedPieceBatchPayload,
    VerifiedTransportPieceOverrides, build_piece_acquisition_transfer_envelope,
    build_transport_holder_scope, build_verified_piece_acquisition_output,
    build_verified_transport_piece,
};
use crate::error::{
    SyntheticTransportMemberError, SyntheticTransportMemberErrorOverrides, TransportDisposition,
    TransportError, TransportInterruptionReason, TransportMemberSourceErrorParams,
    TransportNetworkOperationKind, TransportResumableTransferInterruptedParams,
    TransportResumableWindowProgress, TransportWindowProgressParams, TransportWindowProgressState,
    VerifiedWindowPieceCount, build_synthetic_transport_member_error,
};

use super::test::drive_bounded_future;
use super::test_invariants::{InvariantCheckingPort, SimulatedFailureMode, error_scope_for_target};
use super::{
    BorrowedTransportPort, TransportPortParamsOverrides, TransportPortPayloadOverrides,
    build_transport_port_params, build_transport_port_payload,
};

/// Covers: SW-06@v2
/// Contract: a peer disconnect mid-window halts cleanly at a verified piece boundary returning PreEffectFailure (ResumableTransferInterrupted with TransportResumableWindowProgress), allowing a direct MissingPieces retry without ResumeByKey custody to complete the remaining piece window.
/// Arrange: a 2-piece AcquireVerifiedPieces request for [PieceIndex(0), PieceIndex(1)], an interrupted InvariantCheckingPort disconnecting after PieceIndex(0), and a healthy InvariantCheckingPort for the resumed [PieceIndex(1)] window.
/// Act: invoke the interrupted port to observe the PreEffectFailure progress cursor, then submit a resumed TransportPortPayload selecting [PieceIndex(1)] to the healthy port.
/// Assert: the first call returns whole-equal Err(TransportError) with verified_piece_count == 1, remaining_piece_count == 1, next_missing_piece_index == Some(PieceIndex(1)), and preserves_resumable_pre_effect_state() == true, and the resumed call delivers PieceIndex(1) with remaining_unfetched_piece_count == 0.
#[test]
fn port_reports_resumable_window_interruption_and_recovers_remaining_missing_pieces() {
    // Arrange
    let piece_zero = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(0) });
    let piece_one = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(1) });
    let params = build_transport_port_params(TransportPortParamsOverrides::default());
    let initial_envelope =
        build_piece_acquisition_transfer_envelope(PieceAcquisitionTransferEnvelopeOverrides {
            selection: Some(PieceAcquisitionSelection::MissingPieces {
                piece_indices: vec![piece_zero, piece_one],
            }),
            ..Default::default()
        });
    let target = initial_envelope.target().clone();
    let locators = initial_envelope.locators().to_vec();
    let candidate_peers = initial_envelope.candidate_peers().to_vec();
    let target_scope = error_scope_for_target(&target);
    let initial_payload = build_transport_port_payload(TransportPortPayloadOverrides {
        execution_context: None,
        envelope: Some(TransportTransferEnvelope::AcquireVerifiedPieces(
            initial_envelope,
        )),
    });
    let expected_progress =
        TransportResumableWindowProgress::from_window_state(TransportWindowProgressParams {
            geometry_form: params.plan_params.target_form().geometry_form,
            state: TransportWindowProgressState::MissingPiecesRemain {
                verified_pieces: VerifiedWindowPieceCount::WindowCount(1),
                next_missing_piece_index: piece_one,
                additional_pieces_beyond_floor: 0,
            },
        });
    let expected_interruption = TransportError::resumable_transfer_interrupted(
        TransportResumableTransferInterruptedParams {
            member_identifier: Some(TransportIdentifier::Rqbit),
            idempotency_key: Some(initial_payload.execution_context.idempotency_key),
            network_operation_kind: TransportNetworkOperationKind::AcquireVerifiedPieces,
            object_scope: target_scope,
            locator_kind: params.plan_params.locator_kind(),
            reason: TransportInterruptionReason::PeerDisconnected,
            progress: expected_progress,
        },
    );
    let interrupted_adapter = InvariantCheckingPort {
        holder_scope: build_transport_holder_scope(TransportHolderScopeOverrides::default()),
        failure_mode: SimulatedFailureMode::InterruptedAfter {
            verified_count: 1,
            next_missing: piece_one,
            additional_beyond_floor: 0,
        },
    };
    let healthy_adapter = InvariantCheckingPort {
        holder_scope: build_transport_holder_scope(TransportHolderScopeOverrides::default()),
        failure_mode: SimulatedFailureMode::None,
    };
    let interrupted_port: BorrowedTransportPort<'_> = &interrupted_adapter;
    let healthy_port: BorrowedTransportPort<'_> = &healthy_adapter;

    let resumed_envelope =
        build_piece_acquisition_transfer_envelope(PieceAcquisitionTransferEnvelopeOverrides {
            target: Some(target.clone()),
            locators: Some(locators.clone()),
            selection: Some(PieceAcquisitionSelection::MissingPieces {
                piece_indices: vec![piece_one],
            }),
            candidate_peers: Some(candidate_peers),
            ..Default::default()
        });
    let resumed_payload = build_transport_port_payload(TransportPortPayloadOverrides {
        execution_context: None,
        envelope: Some(TransportTransferEnvelope::AcquireVerifiedPieces(
            resumed_envelope,
        )),
    });
    let expected_resumed_output = TransportFamilyOutput::VerifiedPiecesAcquired(
        build_verified_piece_acquisition_output(VerifiedPieceAcquisitionOutputOverrides {
            form: Some(params.plan_params.computed_output_form()),
            target: Some(target.clone()),
            active_locator: locators.first().cloned(),
            verified_payload: Some(VerifiedPieceBatchPayload::Pieces {
                pieces: vec![build_verified_transport_piece(
                    VerifiedTransportPieceOverrides {
                        expected_target_form: Some(target.form()),
                        target: Some(target),
                        piece_index: Some(piece_one),
                        verified_slices: None,
                    },
                )],
            }),
            remaining_unfetched_piece_count: Some(0),
        }),
    );

    // Act
    let first_outcome = drive_bounded_future(interrupted_port.invoke(params, initial_payload));
    let resumed_outcome = drive_bounded_future(healthy_port.invoke(params, resumed_payload));

    // Assert
    assert!(
        expected_interruption
            .disposition()
            .preserves_resumable_pre_effect_state()
    );
    assert_eq!(expected_progress.verified_piece_count(), 1);
    assert_eq!(expected_progress.remaining_piece_count(), 1);
    assert_eq!(
        expected_progress.next_missing_piece_index(),
        Some(piece_one)
    );
    assert_eq!(first_outcome, Some(Err(expected_interruption)));
    assert_eq!(resumed_outcome, Some(Ok(expected_resumed_output)));
} // port_reports_resumable_window_interruption_and_recovers_remaining_missing_pieces

/// Covers: SW-06@v2
/// Contract: an adapter failure wrapped in TransportErrorCause::MemberSource crosses ITransportPort::invoke intact with whole outer-error equality and shared-reference downcasting via downcast_member_source_ref.
/// Arrange: a SyntheticTransportMemberError with custom detail_code, an InvariantCheckingPort emitting OpaqueMemberSource under PreEffectFailure, and default AcquireVerifiedPieces TransportPortParams and payload.
/// Act: invoke the BorrowedTransportPort handle, drive the TransportPortCallFuture to completion, and downcast the opaque member error by shared reference.
/// Assert: the returned outer TransportError equals expected_outer_error, preserves resumable pre-effect state, and downcast_member_source_ref::<SyntheticTransportMemberError>() equals Some(&expected_member_error).
#[test]
fn port_preserves_opaque_member_source_error_for_shared_reference_downcasting() {
    // Arrange
    let expected_member_error =
        build_synthetic_transport_member_error(SyntheticTransportMemberErrorOverrides {
            label: Some("peer_wire_read_timeout"),
            detail_code: Some(4_096),
        });
    let params = build_transport_port_params(TransportPortParamsOverrides::default());
    let payload = build_transport_port_payload(TransportPortPayloadOverrides::default());
    let expected_outer_error =
        TransportError::from_member_source(TransportMemberSourceErrorParams {
            disposition: TransportDisposition::PreEffectFailure,
            member_identifier: TransportIdentifier::Rqbit,
            operation_kind: Some(params.plan_params.operation_kind()),
            idempotency_key: Some(payload.execution_context.idempotency_key),
            source: Box::new(expected_member_error.clone()),
        });
    let adapter = InvariantCheckingPort {
        holder_scope: build_transport_holder_scope(TransportHolderScopeOverrides::default()),
        failure_mode: SimulatedFailureMode::OpaqueMemberSource(expected_member_error.clone()),
    };
    let port: BorrowedTransportPort<'_> = &adapter;

    // Act
    let outcome = drive_bounded_future(port.invoke(params, payload));
    let actual_error = outcome.as_ref().and_then(|res| res.as_ref().err());
    let recovered_member = actual_error
        .and_then(TransportError::downcast_member_source_ref::<SyntheticTransportMemberError>);

    // Assert
    assert_eq!(actual_error, Some(&expected_outer_error));
    assert_eq!(
        actual_error.map(|err| err.disposition().preserves_resumable_pre_effect_state()),
        Some(true)
    );
    assert_eq!(recovered_member, Some(&expected_member_error));
} // port_preserves_opaque_member_source_error_for_shared_reference_downcasting
