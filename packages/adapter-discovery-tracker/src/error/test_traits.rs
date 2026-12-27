//! Unit tests covering `into_discovery_error`, `PartialEq`/`Eq`, secret-free `Display`,
//! `std::error::Error::source`, pointer-size/thread-safety invariants, and `test-support` builders
//! for [`super`].

use std::error::Error;

use clock_port::declaration::ClockOperationKind;
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParamsOverrides,
    SyntheticClockMemberError, SyntheticClockMemberErrorOverrides, build_clock_error,
    build_synthetic_clock_member_error,
};
use discovery_port::declaration::DiscoveryIdentifier;
use discovery_port::error::{
    DiscoveryDisposition, DiscoveryError, DiscoveryMemberSourceErrorParams,
};

use super::{
    TrackerCallDeadlineErrorParamsOverrides, TrackerDiscoveryError,
    TrackerInnerClockErrorParamsOverrides, TrackerProtocolRefusalReason,
    TrackerProtocolResponseErrorParamsOverrides, TrackerProtocolScheme, TrackerSocketStage,
    TrackerSocketTransportErrorParamsOverrides, TrackerTargetRefusalErrorParamsOverrides,
    TrackerTargetRefusalReason, build_tracker_call_deadline_error, build_tracker_discovery_error,
    build_tracker_inner_clock_error, build_tracker_inner_clock_member_error,
    build_tracker_protocol_response_error, build_tracker_socket_transport_error,
    build_tracker_target_refusal_error,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: SW-02@v2, XA-04@v4, BRANCH-TRACKER-ERROR-INTO-DISCOVERY-VALUE-REFUSAL
/// Contract: into_discovery_error maps ValueRefusal variants (ProtocolResponse, TargetRefusal, and ValueRefusal InnerClockFailure) into pointer-sized DiscoveryError attributed to DiscoveryIdentifier::Tracker with ValueRefusal disposition and typed TrackerDiscoveryError downcasting.
/// Arrange: ProtocolResponse, TargetRefusal, and ValueRefusal InnerClockFailure errors built via test-support builders, plus expected whole outer DiscoveryError and inner TrackerDiscoveryError/ClockError values.
/// Act: convert each into DiscoveryError via into_discovery_error and downcast back to TrackerDiscoveryError (and ClockError on InnerClockFailure).
/// Assert: TrackerDiscoveryError is Send + Sync + 'static, TrackerDiscoveryError and DiscoveryError are pointer-sized, every DiscoveryError equals its expected whole outer error, every downcasted TrackerDiscoveryError equals its expected whole member error, and InnerClockFailure recovers its expected whole ClockError via Error::source.
#[test]
fn into_discovery_error_maps_value_refusal_variants_with_tracker_attribution() {
    // Arrange
    let protocol_overrides = TrackerProtocolResponseErrorParamsOverrides {
        scheme: Some(TrackerProtocolScheme::Http),
        reason: Some(TrackerProtocolRefusalReason::MalformedBencode),
        endpoint_index: Some(2),
        status_code: Some(None),
    };
    let protocol_err = build_tracker_protocol_response_error(protocol_overrides);
    let expected_protocol_err = build_tracker_protocol_response_error(protocol_overrides);
    let expected_protocol_discovery =
        DiscoveryError::from_member_source(DiscoveryMemberSourceErrorParams {
            disposition: DiscoveryDisposition::ValueRefusal,
            member: DiscoveryIdentifier::Tracker,
            source: Box::new(build_tracker_protocol_response_error(protocol_overrides)),
        });

    let target_overrides = TrackerTargetRefusalErrorParamsOverrides {
        reason: Some(TrackerTargetRefusalReason::NoAdmittedTrackerEndpoints),
    };
    let target_err = build_tracker_target_refusal_error(target_overrides);
    let expected_target_err = build_tracker_target_refusal_error(target_overrides);
    let expected_target_discovery =
        DiscoveryError::from_member_source(DiscoveryMemberSourceErrorParams {
            disposition: DiscoveryDisposition::ValueRefusal,
            member: DiscoveryIdentifier::Tracker,
            source: Box::new(build_tracker_target_refusal_error(target_overrides)),
        });

    let make_value_refusal_clock = || {
        build_clock_error(ClockErrorConstructorParamsOverrides {
            disposition: Some(ClockDisposition::ValueRefusal),
            ..Default::default()
        })
    };
    let make_inner_clock_refusal = || {
        build_tracker_inner_clock_error(TrackerInnerClockErrorParamsOverrides {
            operation: Some(ClockOperationKind::WallClockSample),
            source: Some(make_value_refusal_clock()),
        })
    };
    let inner_clock_refusal = make_inner_clock_refusal();
    let expected_inner_clock_refusal = make_inner_clock_refusal();
    let expected_clock_err = make_value_refusal_clock();
    let expected_clock_discovery =
        DiscoveryError::from_member_source(DiscoveryMemberSourceErrorParams {
            disposition: DiscoveryDisposition::ValueRefusal,
            member: DiscoveryIdentifier::Tracker,
            source: Box::new(make_inner_clock_refusal()),
        });

    // Act
    let protocol_discovery = protocol_err.into_discovery_error();
    let target_discovery = target_err.into_discovery_error();
    let clock_discovery = inner_clock_refusal.into_discovery_error();

    // Assert
    assert_send_sync_static::<TrackerDiscoveryError>();
    assert_eq!(
        std::mem::size_of::<TrackerDiscoveryError>(),
        std::mem::size_of::<usize>()
    );
    assert_eq!(
        std::mem::size_of::<DiscoveryError>(),
        std::mem::size_of::<usize>()
    );

    assert_eq!(protocol_discovery, expected_protocol_discovery);
    assert_eq!(
        protocol_discovery.downcast_member_source::<TrackerDiscoveryError>(),
        Some(&expected_protocol_err)
    );

    assert_eq!(target_discovery, expected_target_discovery);
    assert_eq!(
        target_discovery.downcast_member_source::<TrackerDiscoveryError>(),
        Some(&expected_target_err)
    );

    assert_eq!(clock_discovery, expected_clock_discovery);
    let recovered_clock_wrapper = clock_discovery
        .downcast_member_source::<TrackerDiscoveryError>()
        .expect("inner clock refusal must downcast to TrackerDiscoveryError");
    assert_eq!(recovered_clock_wrapper, &expected_inner_clock_refusal);
    let recovered_clock = recovered_clock_wrapper
        .source()
        .and_then(|source| source.downcast_ref::<ClockError>());
    assert_eq!(recovered_clock, Some(&expected_clock_err));
} // into_discovery_error_maps_value_refusal_variants_with_tracker_attribution

/// Covers: SW-02@v2, XA-04@v4, BRANCH-TRACKER-ERROR-INTO-DISCOVERY-PRE-EFFECT
/// Contract: into_discovery_error maps PreEffectFailure variants (SocketTransport, CallDeadlineExceeded, and non-value-refusal InnerClockFailure) into DiscoveryError attributed to DiscoveryIdentifier::Tracker with PreEffectFailure disposition and multi-hop ClockError + SyntheticClockMemberError downcasting.
/// Arrange: default TrackerDiscoveryError (SocketTransport), CallDeadlineExceeded, and build_tracker_inner_clock_member_error carrying SyntheticClockMemberError (RetryBackoffWait, code 909), plus expected whole outer and inner error values.
/// Act: convert all three via into_discovery_error and traverse DiscoveryError -> TrackerDiscoveryError -> ClockError -> SyntheticClockMemberError.
/// Assert: all three equal their expected whole outer DiscoveryError and downcast to their expected whole TrackerDiscoveryError, and the inner clock error recovers its expected whole ClockError and SyntheticClockMemberError (code 909).
#[test]
fn into_discovery_error_maps_pre_effect_variants_and_preserves_multi_hop_clock_cause() {
    // Arrange
    let socket_overrides = TrackerSocketTransportErrorParamsOverrides {
        scheme: Some(TrackerProtocolScheme::Udp),
        stage: Some(TrackerSocketStage::Send),
        endpoint_index: Some(0),
    };
    let socket_err = build_tracker_discovery_error(socket_overrides);
    let expected_socket_err = build_tracker_discovery_error(socket_overrides);
    let expected_socket_discovery =
        DiscoveryError::from_member_source(DiscoveryMemberSourceErrorParams {
            disposition: DiscoveryDisposition::PreEffectFailure,
            member: DiscoveryIdentifier::Tracker,
            source: Box::new(build_tracker_discovery_error(socket_overrides)),
        });

    let deadline_overrides = TrackerCallDeadlineErrorParamsOverrides {
        scheme: Some(TrackerProtocolScheme::Http),
        endpoint_index: Some(5),
        deadline_millis: Some(12_000),
    };
    let deadline_err = build_tracker_call_deadline_error(deadline_overrides);
    let expected_deadline_err = build_tracker_call_deadline_error(deadline_overrides);
    let expected_deadline_discovery =
        DiscoveryError::from_member_source(DiscoveryMemberSourceErrorParams {
            disposition: DiscoveryDisposition::PreEffectFailure,
            member: DiscoveryIdentifier::Tracker,
            source: Box::new(build_tracker_call_deadline_error(deadline_overrides)),
        });

    let synthetic_overrides = SyntheticClockMemberErrorOverrides {
        operation: Some(ClockOperationKind::RetryBackoffWait),
        diagnostic_code: Some(909_u32),
    };
    let member_clock_err = build_tracker_inner_clock_member_error(synthetic_overrides);
    let expected_member_clock_err = build_tracker_inner_clock_member_error(synthetic_overrides);
    let expected_synthetic = build_synthetic_clock_member_error(synthetic_overrides);
    let expected_clock_err = build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::PreEffectFailure),
        cause: Some(ClockErrorCause::from_member_error(expected_synthetic)),
    });
    let expected_clock_discovery =
        DiscoveryError::from_member_source(DiscoveryMemberSourceErrorParams {
            disposition: DiscoveryDisposition::PreEffectFailure,
            member: DiscoveryIdentifier::Tracker,
            source: Box::new(build_tracker_inner_clock_member_error(synthetic_overrides)),
        });

    // Act
    let socket_discovery = socket_err.into_discovery_error();
    let deadline_discovery = deadline_err.into_discovery_error();
    let clock_discovery = member_clock_err.into_discovery_error();

    // Assert
    assert_eq!(socket_discovery, expected_socket_discovery);
    assert_eq!(
        socket_discovery.downcast_member_source::<TrackerDiscoveryError>(),
        Some(&expected_socket_err)
    );

    assert_eq!(deadline_discovery, expected_deadline_discovery);
    assert_eq!(
        deadline_discovery.downcast_member_source::<TrackerDiscoveryError>(),
        Some(&expected_deadline_err)
    );

    assert_eq!(clock_discovery, expected_clock_discovery);
    let tracker_err = clock_discovery
        .downcast_member_source::<TrackerDiscoveryError>()
        .expect("DiscoveryError must downcast to TrackerDiscoveryError");
    assert_eq!(tracker_err, &expected_member_clock_err);
    let clock_err = tracker_err
        .source()
        .and_then(|source| source.downcast_ref::<ClockError>())
        .expect("TrackerDiscoveryError::source must downcast to ClockError");
    assert_eq!(clock_err, &expected_clock_err);
    let synthetic = clock_err.downcast_member_source::<SyntheticClockMemberError>();
    assert_eq!(synthetic, Some(&expected_synthetic));
} // into_discovery_error_maps_pre_effect_variants_and_preserves_multi_hop_clock_cause

/// Covers: SW-02@v2, XA-04@v4, BRANCH-TRACKER-ERROR-EQ-MATCHING-VARIANT, BRANCH-TRACKER-ERROR-EQ-MISMATCHED-VARIANT
/// Contract: PartialEq/Eq compares matching variants structurally (delegating InnerClockFailure to ClockError::eq which stops at the opaque member-source boundary) and rejects cross-variant equality.
/// Arrange: matching and field-differing pairs for every variant, two InnerClockFailure errors with distinct SyntheticClockMemberError diagnostic codes under the same outer ClockDisposition, and cross-variant pairs.
/// Act: evaluate `==` and `!=` across matching, field-differing, opaque-clock-equal, and cross-variant pairs.
/// Assert: identical fields (and matching outer ClockError) compare equal; differing fields, differing clock operations/dispositions, and differing variants compare unequal.
#[test]
fn partial_eq_compares_matching_variants_and_rejects_mismatched_variants() {
    // Arrange
    let socket_a =
        build_tracker_socket_transport_error(TrackerSocketTransportErrorParamsOverrides::default());
    let socket_b =
        build_tracker_socket_transport_error(TrackerSocketTransportErrorParamsOverrides::default());
    let socket_diff =
        build_tracker_socket_transport_error(TrackerSocketTransportErrorParamsOverrides {
            stage: Some(TrackerSocketStage::Bind),
            ..Default::default()
        });

    let protocol_a = build_tracker_protocol_response_error(
        TrackerProtocolResponseErrorParamsOverrides::default(),
    );
    let protocol_b = build_tracker_protocol_response_error(
        TrackerProtocolResponseErrorParamsOverrides::default(),
    );
    let protocol_diff =
        build_tracker_protocol_response_error(TrackerProtocolResponseErrorParamsOverrides {
            status_code: Some(Some(502)),
            ..Default::default()
        });

    let target_a =
        build_tracker_target_refusal_error(TrackerTargetRefusalErrorParamsOverrides::default());
    let target_b =
        build_tracker_target_refusal_error(TrackerTargetRefusalErrorParamsOverrides::default());
    let target_diff =
        build_tracker_target_refusal_error(TrackerTargetRefusalErrorParamsOverrides {
            reason: Some(TrackerTargetRefusalReason::UnsupportedOutputCodec),
        });

    let deadline_a =
        build_tracker_call_deadline_error(TrackerCallDeadlineErrorParamsOverrides::default());
    let deadline_b =
        build_tracker_call_deadline_error(TrackerCallDeadlineErrorParamsOverrides::default());
    let deadline_diff =
        build_tracker_call_deadline_error(TrackerCallDeadlineErrorParamsOverrides {
            deadline_millis: Some(9_999),
            ..Default::default()
        });

    let clock_member_a =
        build_tracker_inner_clock_member_error(SyntheticClockMemberErrorOverrides {
            operation: Some(ClockOperationKind::RetryBackoffWait),
            diagnostic_code: Some(111),
        });
    let clock_member_b =
        build_tracker_inner_clock_member_error(SyntheticClockMemberErrorOverrides {
            operation: Some(ClockOperationKind::RetryBackoffWait),
            diagnostic_code: Some(222),
        });
    let clock_diff_op =
        build_tracker_inner_clock_member_error(SyntheticClockMemberErrorOverrides {
            operation: Some(ClockOperationKind::WallClockSample),
            diagnostic_code: Some(111),
        });
    let clock_diff_disp = build_tracker_inner_clock_error(TrackerInnerClockErrorParamsOverrides {
        operation: Some(ClockOperationKind::RetryBackoffWait),
        source: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
            disposition: Some(ClockDisposition::ValueRefusal),
            cause: Some(ClockErrorCause::from_member_error(
                build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides::default()),
            )),
        })),
    });

    // Act
    let matching_equal = socket_a == socket_b
        && protocol_a == protocol_b
        && target_a == target_b
        && deadline_a == deadline_b
        && clock_member_a == clock_member_b;
    let field_diffs_unequal = socket_a != socket_diff
        && protocol_a != protocol_diff
        && target_a != target_diff
        && deadline_a != deadline_diff
        && clock_member_a != clock_diff_op
        && clock_member_a != clock_diff_disp;
    let cross_variants_unequal = socket_a != protocol_a
        && socket_a != target_a
        && socket_a != deadline_a
        && socket_a != clock_member_a
        && protocol_a != target_a
        && protocol_a != deadline_a
        && protocol_a != clock_member_a
        && target_a != deadline_a
        && target_a != clock_member_a
        && deadline_a != clock_member_a;

    // Assert
    assert!(matching_equal);
    assert!(field_diffs_unequal);
    assert!(cross_variants_unequal);
} // partial_eq_compares_matching_variants_and_rejects_mismatched_variants

/// Covers: SW-02@v2, XA-04@v4, BRANCH-TRACKER-ERROR-DISPLAY-NON-CLOCK, BRANCH-TRACKER-ERROR-DISPLAY-INNER-CLOCK
/// Contract: Display::fmt renders secret-free canonical .name() spellings and numeric metadata on all non-clock variants, and renders kind().name(), operation.name(), and inner ClockError Display on InnerClockFailure with zero Debug output.
/// Arrange: SocketTransport, ProtocolResponse (with and without status_code), TargetRefusal, CallDeadlineExceeded, and InnerClockFailure errors.
/// Act: format every error via Display (`to_string()`).
/// Assert: every rendered string contains canonical snake-case names and numeric metadata, and InnerClockFailure includes inner ClockError Display text.
#[test]
fn display_renders_canonical_secret_free_diagnostics_for_all_variants() {
    // Arrange
    let socket_err =
        build_tracker_socket_transport_error(TrackerSocketTransportErrorParamsOverrides {
            scheme: Some(TrackerProtocolScheme::Udp),
            stage: Some(TrackerSocketStage::Connect),
            endpoint_index: Some(2),
        });
    let protocol_with_status =
        build_tracker_protocol_response_error(TrackerProtocolResponseErrorParamsOverrides {
            scheme: Some(TrackerProtocolScheme::Http),
            reason: Some(TrackerProtocolRefusalReason::HttpStatusRejected),
            endpoint_index: Some(1),
            status_code: Some(Some(503)),
        });
    let protocol_no_status =
        build_tracker_protocol_response_error(TrackerProtocolResponseErrorParamsOverrides {
            scheme: Some(TrackerProtocolScheme::Udp),
            reason: Some(TrackerProtocolRefusalReason::OversizedResponse),
            endpoint_index: Some(0),
            status_code: Some(None),
        });
    let target_err = build_tracker_target_refusal_error(TrackerTargetRefusalErrorParamsOverrides {
        reason: Some(TrackerTargetRefusalReason::UnacceptedQueryForm),
    });
    let deadline_err = build_tracker_call_deadline_error(TrackerCallDeadlineErrorParamsOverrides {
        scheme: Some(TrackerProtocolScheme::Http),
        endpoint_index: Some(3),
        deadline_millis: Some(4_500),
    });
    let clock_err = build_tracker_inner_clock_member_error(SyntheticClockMemberErrorOverrides {
        operation: Some(ClockOperationKind::RetryBackoffWait),
        diagnostic_code: Some(777),
    });

    // Act
    let socket_text = socket_err.to_string();
    let protocol_status_text = protocol_with_status.to_string();
    let protocol_no_status_text = protocol_no_status.to_string();
    let target_text = target_err.to_string();
    let deadline_text = deadline_err.to_string();
    let clock_text = clock_err.to_string();

    // Assert
    assert!(socket_text.contains("socket_transport"));
    assert!(socket_text.contains("udp"));
    assert!(socket_text.contains("connect"));
    assert!(socket_text.contains("endpoint_index=2"));

    assert!(protocol_status_text.contains("protocol_response"));
    assert!(protocol_status_text.contains("http"));
    assert!(protocol_status_text.contains("http_status_rejected"));
    assert!(protocol_status_text.contains("endpoint_index=1"));
    assert!(protocol_status_text.contains("status_code=503"));

    assert!(protocol_no_status_text.contains("protocol_response"));
    assert!(protocol_no_status_text.contains("oversized_response"));
    assert!(!protocol_no_status_text.contains("status_code="));

    assert!(target_text.contains("target_refusal"));
    assert!(target_text.contains("unaccepted_query_form"));

    assert!(deadline_text.contains("call_deadline_exceeded"));
    assert!(deadline_text.contains("http"));
    assert!(deadline_text.contains("endpoint_index=3"));
    assert!(deadline_text.contains("deadline_millis=4500"));

    assert!(clock_text.contains("inner_clock_failure"));
    assert!(clock_text.contains("retry_backoff_wait"));
    assert!(clock_text.contains("pre_effect_failure"));
    assert!(clock_text.contains("777"));
} // display_renders_canonical_secret_free_diagnostics_for_all_variants

/// Covers: SW-02@v2, XA-04@v4, BRANCH-TRACKER-ERROR-SOURCE-INNER-CLOCK, BRANCH-TRACKER-ERROR-SOURCE-NONE
/// Contract: std::error::Error::source returns Some(source) downcastable to &ClockError on InnerClockFailure and returns None on SocketTransport, ProtocolResponse, TargetRefusal, and CallDeadlineExceeded.
/// Arrange: all five TrackerDiscoveryError variants.
/// Act: call std::error::Error::source on each variant and downcast InnerClockFailure's source to ClockError.
/// Assert: all four non-clock variants return None, and InnerClockFailure returns Some(source) downcasting to &ClockError equal to inner_clock_error().
#[test]
fn error_source_exposes_clock_error_only_on_inner_clock_failure() {
    // Arrange
    let socket_err =
        build_tracker_socket_transport_error(TrackerSocketTransportErrorParamsOverrides::default());
    let protocol_err = build_tracker_protocol_response_error(
        TrackerProtocolResponseErrorParamsOverrides::default(),
    );
    let target_err =
        build_tracker_target_refusal_error(TrackerTargetRefusalErrorParamsOverrides::default());
    let deadline_err =
        build_tracker_call_deadline_error(TrackerCallDeadlineErrorParamsOverrides::default());
    let clock_err =
        build_tracker_inner_clock_error(TrackerInnerClockErrorParamsOverrides::default());

    // Act
    let socket_source = socket_err.source();
    let protocol_source = protocol_err.source();
    let target_source = target_err.source();
    let deadline_source = deadline_err.source();
    let clock_source = clock_err
        .source()
        .and_then(|source| source.downcast_ref::<ClockError>());

    // Assert
    assert!(socket_source.is_none());
    assert!(protocol_source.is_none());
    assert!(target_source.is_none());
    assert!(deadline_source.is_none());
    assert!(clock_source.is_some());
    assert_eq!(clock_source, clock_err.inner_clock_error());
} // error_source_exposes_clock_error_only_on_inner_clock_failure
