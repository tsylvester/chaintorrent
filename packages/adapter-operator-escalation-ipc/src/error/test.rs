//! Unit tests covering closed error-classification enums, call-phase classification, clock/transport projections, and OS `std::io::ErrorKind` confinement (`XA-04`, `RO-05`).

use std::collections::BTreeSet;
use std::io::ErrorKind;

use clock_port::declaration::ClockOperationKind;
use operator_escalation_port::error::OperatorEscalationDisposition;

use super::{
    IpcEscalationCallPhase, IpcEscalationClockOperation, IpcOperatorEscalationErrorKind,
    IpcReceiptMismatchKind, IpcSettledOutcomeFaultKind, IpcTransportFailureKind, IpcTransportPhase,
};

/// Covers: XA-04@v4, RO-05@v2, BRANCH-CLOSED-ENUM-NAME-SPELLING
/// Contract: every closed error enum maps every variant in ALL to its exact distinct lowercase snake-case boundary spelling.
/// Arrange: ALL slices for all seven closed error-classification enums.
/// Act: map each enum's ALL slice through name() and collect distinct spellings into sets.
/// Assert: every enum's name array equals its documented snake-case spellings and every distinct-spelling set length equals its ALL length.
#[test]
fn closed_error_enums_render_distinct_canonical_snake_case_spellings() {
    // Arrange
    let call_phases = IpcEscalationCallPhase::ALL;
    let transport_phases = IpcTransportPhase::ALL;
    let clock_operations = IpcEscalationClockOperation::ALL;
    let transport_failures = IpcTransportFailureKind::ALL;
    let receipt_mismatches = IpcReceiptMismatchKind::ALL;
    let settled_faults = IpcSettledOutcomeFaultKind::ALL;
    let error_kinds = IpcOperatorEscalationErrorKind::ALL;

    // Act
    let call_phase_names = call_phases.map(IpcEscalationCallPhase::name);
    let transport_phase_names = transport_phases.map(IpcTransportPhase::name);
    let clock_operation_names = clock_operations.map(IpcEscalationClockOperation::name);
    let transport_failure_names = transport_failures.map(IpcTransportFailureKind::name);
    let receipt_mismatch_names = receipt_mismatches.map(IpcReceiptMismatchKind::name);
    let settled_fault_names = settled_faults.map(IpcSettledOutcomeFaultKind::name);
    let error_kind_names = error_kinds.map(IpcOperatorEscalationErrorKind::name);
    let call_phase_unique = BTreeSet::from(call_phase_names);
    let transport_phase_unique = BTreeSet::from(transport_phase_names);
    let clock_operation_unique = BTreeSet::from(clock_operation_names);
    let transport_failure_unique = BTreeSet::from(transport_failure_names);
    let receipt_mismatch_unique = BTreeSet::from(receipt_mismatch_names);
    let settled_fault_unique = BTreeSet::from(settled_fault_names);
    let error_kind_unique = BTreeSet::from(error_kind_names);

    // Assert
    assert_eq!(
        call_phase_names,
        [
            "pre_dispatch",
            "in_flight_dispatch",
            "outcome_settlement",
            "post_settlement",
            "replay_verification",
        ]
    );
    assert_eq!(
        transport_phase_names,
        ["connect_before_transmit", "active_frame_exchange"]
    );
    assert_eq!(
        clock_operation_names,
        ["wall_clock_sample", "monotonic_sample"]
    );
    assert_eq!(
        transport_failure_names,
        [
            "endpoint_missing",
            "access_denied",
            "connection_refused",
            "peer_disconnected",
            "truncated_stream",
            "channel_timeout",
            "interrupted_io",
            "platform_io_fault",
        ]
    );
    assert_eq!(
        receipt_mismatch_names,
        [
            "form_descriptor",
            "idempotency_key",
            "fencing_token",
            "alert_fingerprint",
        ]
    );
    assert_eq!(
        settled_fault_names,
        [
            "missing_receipt_slot",
            "unexpected_custody_mode",
            "empty_receipt_payload",
        ]
    );
    assert_eq!(
        error_kind_names,
        [
            "idempotency_store",
            "clock",
            "product_codec",
            "transport",
            "call_deadline_elapsed",
            "call_cancelled",
            "alert_frame_too_large",
            "receipt_frame_too_large",
            "receipt_identity_mismatch",
            "settled_outcome_corrupt",
            "superseded_reconcile_token",
            "sink_policy_rejected",
            "observed_rejection_settled",
            "notification_delivery_failed",
        ]
    );
    assert_eq!(call_phase_unique.len(), call_phases.len());
    assert_eq!(transport_phase_unique.len(), transport_phases.len());
    assert_eq!(clock_operation_unique.len(), clock_operations.len());
    assert_eq!(transport_failure_unique.len(), transport_failures.len());
    assert_eq!(receipt_mismatch_unique.len(), receipt_mismatches.len());
    assert_eq!(settled_fault_unique.len(), settled_faults.len());
    assert_eq!(error_kind_unique.len(), error_kinds.len());
} // closed_error_enums_render_distinct_canonical_snake_case_spellings

/// Covers: XA-04@v4, RO-05@v2, BRANCH-CALL-PHASE-PRE-DISPATCH, BRANCH-CALL-PHASE-IN-FLIGHT-OR-SETTLEMENT, BRANCH-CALL-PHASE-POST-SETTLEMENT, BRANCH-CALL-PHASE-REPLAY-VERIFICATION
/// Contract: IpcEscalationCallPhase classifies PreDispatch as pre-effect (PreEffectFailure), InFlightDispatch and OutcomeSettlement as AmbiguousInFlightFailure, and PostSettlement and ReplayVerification as SettledPostEffectFailure.
/// Arrange: table of all five IpcEscalationCallPhase variants with expected is_pre_effect and default_disposition outcomes.
/// Act: evaluate is_pre_effect() and default_disposition() for every phase.
/// Assert: every phase matches its exact expected pre-effect flag and OperatorEscalationDisposition.
#[test]
fn call_phase_projects_pre_effect_flag_and_default_disposition() {
    // Arrange
    let cases = [
        (
            "BRANCH-CALL-PHASE-PRE-DISPATCH",
            IpcEscalationCallPhase::PreDispatch,
            true,
            OperatorEscalationDisposition::PreEffectFailure,
        ),
        (
            "BRANCH-CALL-PHASE-IN-FLIGHT-OR-SETTLEMENT in-flight",
            IpcEscalationCallPhase::InFlightDispatch,
            false,
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
        ),
        (
            "BRANCH-CALL-PHASE-IN-FLIGHT-OR-SETTLEMENT settlement",
            IpcEscalationCallPhase::OutcomeSettlement,
            false,
            OperatorEscalationDisposition::AmbiguousInFlightFailure,
        ),
        (
            "BRANCH-CALL-PHASE-POST-SETTLEMENT",
            IpcEscalationCallPhase::PostSettlement,
            false,
            OperatorEscalationDisposition::SettledPostEffectFailure,
        ),
        (
            "BRANCH-CALL-PHASE-REPLAY-VERIFICATION",
            IpcEscalationCallPhase::ReplayVerification,
            false,
            OperatorEscalationDisposition::SettledPostEffectFailure,
        ),
    ];

    // Act
    let actual: Vec<_> = cases
        .iter()
        .map(|&(label, phase, _, _)| (label, phase.is_pre_effect(), phase.default_disposition()))
        .collect();

    // Assert
    for ((label, _, expected_pre_effect, expected_disposition), (_, is_pre, disposition)) in
        cases.iter().zip(actual)
    {
        assert_eq!(is_pre, *expected_pre_effect, "{label}");
        assert_eq!(disposition, *expected_disposition, "{label}");
    }
} // call_phase_projects_pre_effect_flag_and_default_disposition

/// Covers: XA-04@v4, BRANCH-TRANSPORT-PHASE-CONNECT-BEFORE-TRANSMIT, BRANCH-TRANSPORT-PHASE-ACTIVE-FRAME-EXCHANGE, BRANCH-CLOCK-OPERATION-WALL-CLOCK, BRANCH-CLOCK-OPERATION-MONOTONIC
/// Contract: IpcTransportPhase projects ConnectBeforeTransmit -> PreDispatch and ActiveFrameExchange -> InFlightDispatch, and IpcEscalationClockOperation projects WallClock -> WallClockSample and Monotonic -> MonotonicSample.
/// Arrange: both IpcTransportPhase variants and both IpcEscalationClockOperation variants.
/// Act: project via to_call_phase() and to_clock_operation().
/// Assert: each variant maps onto its exact target phase or ClockOperationKind.
#[test]
fn transport_phase_and_clock_operation_project_narrowed_identifiers() {
    // Arrange
    let connect = IpcTransportPhase::ConnectBeforeTransmit;
    let exchange = IpcTransportPhase::ActiveFrameExchange;
    let wall = IpcEscalationClockOperation::WallClock;
    let monotonic = IpcEscalationClockOperation::Monotonic;

    // Act
    let connect_phase = connect.to_call_phase();
    let exchange_phase = exchange.to_call_phase();
    let wall_op = wall.to_clock_operation();
    let monotonic_op = monotonic.to_clock_operation();

    // Assert
    assert_eq!(connect_phase, IpcEscalationCallPhase::PreDispatch);
    assert_eq!(exchange_phase, IpcEscalationCallPhase::InFlightDispatch);
    assert_eq!(wall_op, ClockOperationKind::WallClockSample);
    assert_eq!(monotonic_op, ClockOperationKind::MonotonicSample);
} // transport_phase_and_clock_operation_project_narrowed_identifiers

/// Covers: XA-04@v4, RO-05@v2, BRANCH-IO-KIND-ENDPOINT-MISSING, BRANCH-IO-KIND-ACCESS-DENIED, BRANCH-IO-KIND-CONNECTION-REFUSED, BRANCH-IO-KIND-PEER-DISCONNECTED, BRANCH-IO-KIND-TRUNCATED-STREAM, BRANCH-IO-KIND-CHANNEL-TIMEOUT, BRANCH-IO-KIND-INTERRUPTED-IO, BRANCH-IO-KIND-PLATFORM-IO-FAULT
/// Contract: IpcTransportFailureKind::from_io_error_kind confines every mapped std::io::ErrorKind to its closed variant and confines unmapped ErrorKind values to PlatformIoFault.
/// Arrange: table covering every explicit std::io::ErrorKind equality case plus unmapped platform kinds (AddrInUse, InvalidData, Other).
/// Act: invoke IpcTransportFailureKind::from_io_error_kind across the table.
/// Assert: every entry maps to its exact closed IpcTransportFailureKind variant.
#[test]
fn transport_failure_kind_confines_os_io_error_kinds_totally() {
    // Arrange
    let cases = [
        (
            "BRANCH-IO-KIND-ENDPOINT-MISSING",
            ErrorKind::NotFound,
            IpcTransportFailureKind::EndpointMissing,
        ),
        (
            "BRANCH-IO-KIND-ACCESS-DENIED",
            ErrorKind::PermissionDenied,
            IpcTransportFailureKind::AccessDenied,
        ),
        (
            "BRANCH-IO-KIND-CONNECTION-REFUSED",
            ErrorKind::ConnectionRefused,
            IpcTransportFailureKind::ConnectionRefused,
        ),
        (
            "BRANCH-IO-KIND-PEER-DISCONNECTED reset",
            ErrorKind::ConnectionReset,
            IpcTransportFailureKind::PeerDisconnected,
        ),
        (
            "BRANCH-IO-KIND-PEER-DISCONNECTED broken pipe",
            ErrorKind::BrokenPipe,
            IpcTransportFailureKind::PeerDisconnected,
        ),
        (
            "BRANCH-IO-KIND-PEER-DISCONNECTED aborted",
            ErrorKind::ConnectionAborted,
            IpcTransportFailureKind::PeerDisconnected,
        ),
        (
            "BRANCH-IO-KIND-PEER-DISCONNECTED not connected",
            ErrorKind::NotConnected,
            IpcTransportFailureKind::PeerDisconnected,
        ),
        (
            "BRANCH-IO-KIND-TRUNCATED-STREAM",
            ErrorKind::UnexpectedEof,
            IpcTransportFailureKind::TruncatedStream,
        ),
        (
            "BRANCH-IO-KIND-CHANNEL-TIMEOUT",
            ErrorKind::TimedOut,
            IpcTransportFailureKind::ChannelTimeout,
        ),
        (
            "BRANCH-IO-KIND-INTERRUPTED-IO interrupted",
            ErrorKind::Interrupted,
            IpcTransportFailureKind::InterruptedIo,
        ),
        (
            "BRANCH-IO-KIND-INTERRUPTED-IO would block",
            ErrorKind::WouldBlock,
            IpcTransportFailureKind::InterruptedIo,
        ),
        (
            "BRANCH-IO-KIND-PLATFORM-IO-FAULT addr in use",
            ErrorKind::AddrInUse,
            IpcTransportFailureKind::PlatformIoFault,
        ),
        (
            "BRANCH-IO-KIND-PLATFORM-IO-FAULT invalid data",
            ErrorKind::InvalidData,
            IpcTransportFailureKind::PlatformIoFault,
        ),
        (
            "BRANCH-IO-KIND-PLATFORM-IO-FAULT other",
            ErrorKind::Other,
            IpcTransportFailureKind::PlatformIoFault,
        ),
    ];

    // Act
    let actual: Vec<_> = cases
        .iter()
        .map(|&(label, io_kind, _)| (label, IpcTransportFailureKind::from_io_error_kind(io_kind)))
        .collect();

    // Assert
    for ((label, _, expected), (_, confined)) in cases.iter().zip(actual) {
        assert_eq!(confined, *expected, "{label}");
    }
} // transport_failure_kind_confines_os_io_error_kinds_totally
