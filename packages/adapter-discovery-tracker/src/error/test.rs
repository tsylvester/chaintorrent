//! Unit tests covering closed identifier enums, `TrackerDiscoveryError` constructors, disposition
//! projection, and inspection accessors for [`super`].

use std::collections::BTreeSet;

use clock_port::declaration::ClockOperationKind;
use clock_port::error::{
    ClockDisposition, ClockErrorCause, ClockErrorConstructorParamsOverrides,
    SyntheticClockMemberErrorOverrides, build_clock_error, build_synthetic_clock_member_error,
};
use discovery_port::error::DiscoveryDisposition;

use super::{
    TrackerCallDeadlineErrorParamsOverrides, TrackerDiscoveryError, TrackerDiscoveryErrorKind,
    TrackerInnerClockErrorParamsOverrides, TrackerProtocolRefusalReason,
    TrackerProtocolResponseErrorParamsOverrides, TrackerProtocolScheme, TrackerSocketStage,
    TrackerSocketTransportErrorParamsOverrides, TrackerTargetRefusalErrorParamsOverrides,
    TrackerTargetRefusalReason, build_tracker_call_deadline_error,
    build_tracker_call_deadline_error_params, build_tracker_inner_clock_error,
    build_tracker_inner_clock_error_params, build_tracker_protocol_response_error,
    build_tracker_protocol_response_error_params, build_tracker_socket_transport_error,
    build_tracker_socket_transport_error_params, build_tracker_target_refusal_error,
    build_tracker_target_refusal_error_params,
};

/// Covers: SW-02@v2, XA-04@v4, BRANCH-CLOSED-SET-ORDER
/// Contract: ALL arrays on TrackerDiscoveryErrorKind, TrackerProtocolScheme, TrackerSocketStage, TrackerProtocolRefusalReason, and TrackerTargetRefusalReason are strictly ascending under derived Ord and collecting reversed ALL into BTreeSet reproduces ALL.
/// Arrange: ALL arrays for all five closed identifier enums.
/// Act: check pairwise `<` across each ALL array and collect reversed ALL into BTreeSet.
/// Assert: every ALL array has the exact declared length, is strictly ascending, and matches BTreeSet iteration order.
#[test]
fn closed_set_identifier_all_arrays_follow_strictly_ascending_ord() {
    // Arrange
    let kind_all = TrackerDiscoveryErrorKind::ALL;
    let scheme_all = TrackerProtocolScheme::ALL;
    let stage_all = TrackerSocketStage::ALL;
    let protocol_all = TrackerProtocolRefusalReason::ALL;
    let target_all = TrackerTargetRefusalReason::ALL;

    // Act
    let kind_reordered: Vec<_> = kind_all
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let scheme_reordered: Vec<_> = scheme_all
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let stage_reordered: Vec<_> = stage_all
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let protocol_reordered: Vec<_> = protocol_all
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let target_reordered: Vec<_> = target_all
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(kind_all.len(), 5);
    assert!(kind_all.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(kind_reordered, kind_all);

    assert_eq!(scheme_all.len(), 2);
    assert!(scheme_all.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(scheme_reordered, scheme_all);

    assert_eq!(stage_all.len(), 4);
    assert!(stage_all.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(stage_reordered, stage_all);

    assert_eq!(protocol_all.len(), 8);
    assert!(protocol_all.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(protocol_reordered, protocol_all);

    assert_eq!(target_all.len(), 4);
    assert!(target_all.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(target_reordered, target_all);
} // closed_set_identifier_all_arrays_follow_strictly_ascending_ord

/// Covers: SW-02@v2, XA-04@v4, BRANCH-IDENTIFIER-SPELLING
/// Contract: name(self) maps every closed variant of all five owned identifier enums to its distinct static lowercase snake-case &'static str spelling.
/// Arrange: ALL arrays across all five owned identifier enums and their declared canonical spellings.
/// Act: map each ALL array through name() and collect spellings into BTreeSet per enum.
/// Assert: every variant spelling matches its declared lowercase snake-case string and all spellings within each enum are distinct.
#[test]
fn closed_set_identifiers_render_distinct_canonical_snake_case_names() {
    // Arrange
    let expected_kinds = [
        "socket_transport",
        "protocol_response",
        "target_refusal",
        "call_deadline_exceeded",
        "inner_clock_failure",
    ];
    let expected_schemes = ["http", "udp"];
    let expected_stages = ["bind", "connect", "send", "receive"];
    let expected_protocol_reasons = [
        "http_status_rejected",
        "malformed_bencode",
        "tracker_failure_reason",
        "truncated_frame",
        "oversized_response",
        "transaction_id_mismatch",
        "unexpected_action",
        "malformed_peer_list",
    ];
    let expected_target_reasons = [
        "unaccepted_query_form",
        "unsupported_output_codec",
        "missing_bittorrent_v1_infohash",
        "no_admitted_tracker_endpoints",
    ];

    // Act
    let kind_names: Vec<&'static str> = TrackerDiscoveryErrorKind::ALL
        .into_iter()
        .map(TrackerDiscoveryErrorKind::name)
        .collect();
    let scheme_names: Vec<&'static str> = TrackerProtocolScheme::ALL
        .into_iter()
        .map(TrackerProtocolScheme::name)
        .collect();
    let stage_names: Vec<&'static str> = TrackerSocketStage::ALL
        .into_iter()
        .map(TrackerSocketStage::name)
        .collect();
    let protocol_names: Vec<&'static str> = TrackerProtocolRefusalReason::ALL
        .into_iter()
        .map(TrackerProtocolRefusalReason::name)
        .collect();
    let target_names: Vec<&'static str> = TrackerTargetRefusalReason::ALL
        .into_iter()
        .map(TrackerTargetRefusalReason::name)
        .collect();

    // Assert
    assert_eq!(kind_names, expected_kinds);
    assert_eq!(
        kind_names.iter().copied().collect::<BTreeSet<_>>().len(),
        expected_kinds.len()
    );
    assert_eq!(scheme_names, expected_schemes);
    assert_eq!(
        scheme_names.iter().copied().collect::<BTreeSet<_>>().len(),
        expected_schemes.len()
    );
    assert_eq!(stage_names, expected_stages);
    assert_eq!(
        stage_names.iter().copied().collect::<BTreeSet<_>>().len(),
        expected_stages.len()
    );
    assert_eq!(protocol_names, expected_protocol_reasons);
    assert_eq!(
        protocol_names
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .len(),
        expected_protocol_reasons.len()
    );
    assert_eq!(target_names, expected_target_reasons);
    assert_eq!(
        target_names.iter().copied().collect::<BTreeSet<_>>().len(),
        expected_target_reasons.len()
    );
} // closed_set_identifiers_render_distinct_canonical_snake_case_names

/// Covers: SW-02@v2, XA-04@v4, BRANCH-KIND-DEFAULT-DISPOSITION-VALUE-REFUSAL, BRANCH-KIND-DEFAULT-DISPOSITION-PRE-EFFECT
/// Contract: TrackerDiscoveryErrorKind::default_disposition maps ProtocolResponse and TargetRefusal to ValueRefusal, and SocketTransport, CallDeadlineExceeded, and InnerClockFailure to PreEffectFailure.
/// Arrange: all five variants of TrackerDiscoveryErrorKind::ALL.
/// Act: evaluate default_disposition() on every variant.
/// Assert: ProtocolResponse and TargetRefusal yield DiscoveryDisposition::ValueRefusal while SocketTransport, CallDeadlineExceeded, and InnerClockFailure yield DiscoveryDisposition::PreEffectFailure.
#[test]
fn error_kind_default_disposition_classifies_value_refusal_and_pre_effect() {
    // Arrange
    let value_refusal_kinds = [
        TrackerDiscoveryErrorKind::ProtocolResponse,
        TrackerDiscoveryErrorKind::TargetRefusal,
    ];
    let pre_effect_kinds = [
        TrackerDiscoveryErrorKind::SocketTransport,
        TrackerDiscoveryErrorKind::CallDeadlineExceeded,
        TrackerDiscoveryErrorKind::InnerClockFailure,
    ];

    // Act
    let value_refusal_dispositions: Vec<DiscoveryDisposition> = value_refusal_kinds
        .into_iter()
        .map(TrackerDiscoveryErrorKind::default_disposition)
        .collect();
    let pre_effect_dispositions: Vec<DiscoveryDisposition> = pre_effect_kinds
        .into_iter()
        .map(TrackerDiscoveryErrorKind::default_disposition)
        .collect();

    // Assert
    assert_eq!(
        value_refusal_dispositions,
        [
            DiscoveryDisposition::ValueRefusal,
            DiscoveryDisposition::ValueRefusal
        ]
    );
    assert_eq!(
        pre_effect_dispositions,
        [
            DiscoveryDisposition::PreEffectFailure,
            DiscoveryDisposition::PreEffectFailure,
            DiscoveryDisposition::PreEffectFailure,
        ]
    );
} // error_kind_default_disposition_classifies_value_refusal_and_pre_effect

/// Covers: SW-02@v2, XA-04@v4, BRANCH-TRACKER-ERROR-SOCKET-TRANSPORT, BRANCH-TRACKER-ERROR-INSPECT-PRESENT, BRANCH-TRACKER-ERROR-INSPECT-ABSENT
/// Contract: TrackerDiscoveryError::socket_transport constructs a pointer-sized SocketTransport error exposing scheme, socket_stage, and endpoint_index while returning None on all other optional accessors.
/// Arrange: TrackerSocketTransportErrorParams with Udp, Receive, and endpoint_index 3.
/// Act: construct TrackerDiscoveryError::socket_transport and query every inspection accessor.
/// Assert: kind is SocketTransport, disposition is PreEffectFailure, present accessors match inputs, and absent accessors return None.
#[test]
fn socket_transport_constructor_populates_present_and_absent_accessors() {
    // Arrange
    let params =
        build_tracker_socket_transport_error_params(TrackerSocketTransportErrorParamsOverrides {
            scheme: Some(TrackerProtocolScheme::Udp),
            stage: Some(TrackerSocketStage::Receive),
            endpoint_index: Some(3),
        });

    // Act
    let err = TrackerDiscoveryError::socket_transport(params);

    // Assert
    assert_eq!(err.kind(), TrackerDiscoveryErrorKind::SocketTransport);
    assert_eq!(err.disposition(), DiscoveryDisposition::PreEffectFailure);
    assert_eq!(err.scheme(), Some(TrackerProtocolScheme::Udp));
    assert_eq!(err.socket_stage(), Some(TrackerSocketStage::Receive));
    assert_eq!(err.endpoint_index(), Some(3));
    assert_eq!(err.protocol_refusal_reason(), None);
    assert_eq!(err.target_refusal_reason(), None);
    assert_eq!(err.status_code(), None);
    assert_eq!(err.deadline_millis(), None);
    assert_eq!(err.clock_operation(), None);
    assert_eq!(err.inner_clock_error(), None);
} // socket_transport_constructor_populates_present_and_absent_accessors

/// Covers: SW-02@v2, XA-04@v4, BRANCH-TRACKER-ERROR-PROTOCOL-RESPONSE, BRANCH-TRACKER-ERROR-INSPECT-PRESENT, BRANCH-TRACKER-ERROR-INSPECT-ABSENT
/// Contract: TrackerDiscoveryError::protocol_response constructs a ValueRefusal error exposing scheme, protocol_refusal_reason, endpoint_index, and status_code (Some or None) while returning None on non-protocol accessors.
/// Arrange: one HTTP ProtocolResponse with Some(429) status_code and one UDP ProtocolResponse with None status_code.
/// Act: construct both errors via TrackerDiscoveryError::protocol_response and query all inspection accessors.
/// Assert: both report ProtocolResponse and ValueRefusal, carry exact present fields (including None status_code on UDP), and return None for absent fields.
#[test]
fn protocol_response_constructor_populates_present_and_absent_accessors() {
    // Arrange
    let http_params =
        build_tracker_protocol_response_error_params(TrackerProtocolResponseErrorParamsOverrides {
            scheme: Some(TrackerProtocolScheme::Http),
            reason: Some(TrackerProtocolRefusalReason::HttpStatusRejected),
            endpoint_index: Some(1),
            status_code: Some(Some(429)),
        });
    let udp_params =
        build_tracker_protocol_response_error_params(TrackerProtocolResponseErrorParamsOverrides {
            scheme: Some(TrackerProtocolScheme::Udp),
            reason: Some(TrackerProtocolRefusalReason::TransactionIdMismatch),
            endpoint_index: Some(2),
            status_code: Some(None),
        });

    // Act
    let http_err = TrackerDiscoveryError::protocol_response(http_params);
    let udp_err = TrackerDiscoveryError::protocol_response(udp_params);

    // Assert
    assert_eq!(http_err.kind(), TrackerDiscoveryErrorKind::ProtocolResponse);
    assert_eq!(http_err.disposition(), DiscoveryDisposition::ValueRefusal);
    assert_eq!(http_err.scheme(), Some(TrackerProtocolScheme::Http));
    assert_eq!(
        http_err.protocol_refusal_reason(),
        Some(TrackerProtocolRefusalReason::HttpStatusRejected)
    );
    assert_eq!(http_err.endpoint_index(), Some(1));
    assert_eq!(http_err.status_code(), Some(429));
    assert_eq!(http_err.socket_stage(), None);
    assert_eq!(http_err.target_refusal_reason(), None);
    assert_eq!(http_err.deadline_millis(), None);
    assert_eq!(http_err.clock_operation(), None);
    assert_eq!(http_err.inner_clock_error(), None);

    assert_eq!(udp_err.kind(), TrackerDiscoveryErrorKind::ProtocolResponse);
    assert_eq!(udp_err.disposition(), DiscoveryDisposition::ValueRefusal);
    assert_eq!(udp_err.scheme(), Some(TrackerProtocolScheme::Udp));
    assert_eq!(
        udp_err.protocol_refusal_reason(),
        Some(TrackerProtocolRefusalReason::TransactionIdMismatch)
    );
    assert_eq!(udp_err.endpoint_index(), Some(2));
    assert_eq!(udp_err.status_code(), None);
} // protocol_response_constructor_populates_present_and_absent_accessors

/// Covers: SW-02@v2, XA-04@v4, BRANCH-TRACKER-ERROR-TARGET-REFUSAL, BRANCH-TRACKER-ERROR-CALL-DEADLINE, BRANCH-TRACKER-ERROR-INNER-CLOCK, BRANCH-TRACKER-ERROR-INSPECT-PRESENT, BRANCH-TRACKER-ERROR-INSPECT-ABSENT
/// Contract: target_refusal, call_deadline_exceeded, and inner_clock_failure populate only their declared fields and return None for all absent accessors.
/// Arrange: TargetRefusal params (MissingBitTorrentV1Infohash), CallDeadlineExceeded params (Http, endpoint 4, 7_500 ms), and InnerClockFailure params (MonotonicSample + PreEffectFailure ClockError).
/// Act: construct all three TrackerDiscoveryError variants and query every accessor on each.
/// Assert: each variant reports its exact kind, present fields, and None for all non-applicable fields.
#[test]
fn target_deadline_and_inner_clock_constructors_populate_exact_accessors() {
    // Arrange
    let target_params =
        build_tracker_target_refusal_error_params(TrackerTargetRefusalErrorParamsOverrides {
            reason: Some(TrackerTargetRefusalReason::MissingBitTorrentV1Infohash),
        });
    let deadline_params =
        build_tracker_call_deadline_error_params(TrackerCallDeadlineErrorParamsOverrides {
            scheme: Some(TrackerProtocolScheme::Http),
            endpoint_index: Some(4),
            deadline_millis: Some(7_500),
        });
    let clock_err = build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::PreEffectFailure),
        cause: Some(ClockErrorCause::from_member_error(
            build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides {
                operation: Some(ClockOperationKind::MonotonicSample),
                diagnostic_code: Some(404),
            }),
        )),
    });
    let expected_clock_outer = build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::PreEffectFailure),
        cause: Some(ClockErrorCause::from_member_error(
            build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides::default()),
        )),
    });
    let inner_clock_params =
        build_tracker_inner_clock_error_params(TrackerInnerClockErrorParamsOverrides {
            operation: Some(ClockOperationKind::MonotonicSample),
            source: Some(clock_err),
        });

    // Act
    let target_err = TrackerDiscoveryError::target_refusal(target_params);
    let deadline_err = TrackerDiscoveryError::call_deadline_exceeded(deadline_params);
    let clock_failure = TrackerDiscoveryError::inner_clock_failure(inner_clock_params);

    // Assert
    assert_eq!(target_err.kind(), TrackerDiscoveryErrorKind::TargetRefusal);
    assert_eq!(target_err.disposition(), DiscoveryDisposition::ValueRefusal);
    assert_eq!(
        target_err.target_refusal_reason(),
        Some(TrackerTargetRefusalReason::MissingBitTorrentV1Infohash)
    );
    assert_eq!(target_err.scheme(), None);
    assert_eq!(target_err.socket_stage(), None);
    assert_eq!(target_err.protocol_refusal_reason(), None);
    assert_eq!(target_err.endpoint_index(), None);
    assert_eq!(target_err.status_code(), None);
    assert_eq!(target_err.deadline_millis(), None);
    assert_eq!(target_err.clock_operation(), None);
    assert_eq!(target_err.inner_clock_error(), None);

    assert_eq!(
        deadline_err.kind(),
        TrackerDiscoveryErrorKind::CallDeadlineExceeded
    );
    assert_eq!(
        deadline_err.disposition(),
        DiscoveryDisposition::PreEffectFailure
    );
    assert_eq!(deadline_err.scheme(), Some(TrackerProtocolScheme::Http));
    assert_eq!(deadline_err.endpoint_index(), Some(4));
    assert_eq!(deadline_err.deadline_millis(), Some(7_500));
    assert_eq!(deadline_err.socket_stage(), None);
    assert_eq!(deadline_err.protocol_refusal_reason(), None);
    assert_eq!(deadline_err.target_refusal_reason(), None);
    assert_eq!(deadline_err.status_code(), None);
    assert_eq!(deadline_err.clock_operation(), None);
    assert_eq!(deadline_err.inner_clock_error(), None);

    assert_eq!(
        clock_failure.kind(),
        TrackerDiscoveryErrorKind::InnerClockFailure
    );
    assert_eq!(
        clock_failure.disposition(),
        DiscoveryDisposition::PreEffectFailure
    );
    assert_eq!(
        clock_failure.clock_operation(),
        Some(ClockOperationKind::MonotonicSample)
    );
    assert_eq!(
        clock_failure.inner_clock_error(),
        Some(&expected_clock_outer)
    );
    assert_eq!(clock_failure.scheme(), None);
    assert_eq!(clock_failure.socket_stage(), None);
    assert_eq!(clock_failure.protocol_refusal_reason(), None);
    assert_eq!(clock_failure.target_refusal_reason(), None);
    assert_eq!(clock_failure.endpoint_index(), None);
    assert_eq!(clock_failure.status_code(), None);
    assert_eq!(clock_failure.deadline_millis(), None);
} // target_deadline_and_inner_clock_constructors_populate_exact_accessors

/// Covers: SW-02@v2, XA-04@v4, BRANCH-TRACKER-ERROR-DISPOSITION-VALUE-REFUSAL, BRANCH-TRACKER-ERROR-DISPOSITION-PRE-EFFECT
/// Contract: TrackerDiscoveryError::disposition projects ProtocolResponse, TargetRefusal, and ValueRefusal InnerClockFailure onto DiscoveryDisposition::ValueRefusal, and projects SocketTransport, CallDeadlineExceeded, and PreEffectFailure/SettledPostEffectFailure/AmbiguousInFlightFailure InnerClockFailure onto DiscoveryDisposition::PreEffectFailure.
/// Arrange: all five TrackerDiscoveryError variants including InnerClockFailure across all four ClockDisposition values.
/// Act: evaluate disposition() on every constructed TrackerDiscoveryError.
/// Assert: ValueRefusal variants yield DiscoveryDisposition::ValueRefusal and all operational and non-value-refusal inner-clock variants yield DiscoveryDisposition::PreEffectFailure.
#[test]
fn disposition_projects_all_variants_and_all_four_clock_dispositions() {
    // Arrange
    let protocol_err = build_tracker_protocol_response_error(
        TrackerProtocolResponseErrorParamsOverrides::default(),
    );
    let target_err =
        build_tracker_target_refusal_error(TrackerTargetRefusalErrorParamsOverrides::default());
    let clock_value_refusal =
        build_tracker_inner_clock_error(TrackerInnerClockErrorParamsOverrides {
            source: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::ValueRefusal),
                ..Default::default()
            })),
            ..Default::default()
        });
    let socket_err =
        build_tracker_socket_transport_error(TrackerSocketTransportErrorParamsOverrides::default());
    let deadline_err =
        build_tracker_call_deadline_error(TrackerCallDeadlineErrorParamsOverrides::default());
    let clock_pre_effect = build_tracker_inner_clock_error(TrackerInnerClockErrorParamsOverrides {
        source: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
            disposition: Some(ClockDisposition::PreEffectFailure),
            ..Default::default()
        })),
        ..Default::default()
    });
    let clock_settled_post =
        build_tracker_inner_clock_error(TrackerInnerClockErrorParamsOverrides {
            source: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::SettledPostEffectFailure),
                ..Default::default()
            })),
            ..Default::default()
        });
    let clock_ambiguous = build_tracker_inner_clock_error(TrackerInnerClockErrorParamsOverrides {
        source: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
            disposition: Some(ClockDisposition::AmbiguousInFlightFailure),
            ..Default::default()
        })),
        ..Default::default()
    });

    // Act
    let value_dispositions = [
        protocol_err.disposition(),
        target_err.disposition(),
        clock_value_refusal.disposition(),
    ];
    let pre_effect_dispositions = [
        socket_err.disposition(),
        deadline_err.disposition(),
        clock_pre_effect.disposition(),
        clock_settled_post.disposition(),
        clock_ambiguous.disposition(),
    ];

    // Assert
    assert_eq!(
        value_dispositions,
        [
            DiscoveryDisposition::ValueRefusal,
            DiscoveryDisposition::ValueRefusal,
            DiscoveryDisposition::ValueRefusal,
        ]
    );
    assert_eq!(
        pre_effect_dispositions,
        [
            DiscoveryDisposition::PreEffectFailure,
            DiscoveryDisposition::PreEffectFailure,
            DiscoveryDisposition::PreEffectFailure,
            DiscoveryDisposition::PreEffectFailure,
            DiscoveryDisposition::PreEffectFailure,
        ]
    );
} // disposition_projects_all_variants_and_all_four_clock_dispositions
