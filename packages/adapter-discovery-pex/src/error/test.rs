//! Unit tests covering closed error identifiers, canonical ascending `Ord` ordering,
//! pointer-sized `PexDiscoveryError` constructors, `member`/`kind` inspection, and
//! variant-specific accessors for [`super`].

use std::collections::BTreeSet;

use clock_port::declaration::ClockOperationKind;
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParamsOverrides,
    SyntheticClockMemberError, SyntheticClockMemberErrorOverrides, build_clock_error,
    build_synthetic_clock_member_error,
};
use discovery_port::declaration::DiscoveryIdentifier;

use super::{
    PexCallDeadlineExceededErrorParams, PexCallDeadlineExceededErrorParamsOverrides,
    PexDiscoveryError, PexDiscoveryErrorKind, PexInnerClockErrorParams,
    PexInnerClockErrorParamsOverrides, PexProtocolFramingErrorParams,
    PexProtocolFramingErrorParamsOverrides, PexProtocolRefusalReason, PexRecoveryAction,
    PexSocketFailureClass, PexSocketOperationKind, PexSocketTransportErrorParams,
    PexSocketTransportErrorParamsOverrides, PexTargetRefusalReason,
    PexUnsupportedTargetErrorParams, PexUnsupportedTargetErrorParamsOverrides,
    build_pex_call_deadline_exceeded_error, build_pex_call_deadline_exceeded_error_params,
    build_pex_discovery_error, build_pex_inner_clock_error, build_pex_inner_clock_error_params,
    build_pex_protocol_framing_error, build_pex_protocol_framing_error_params,
    build_pex_socket_transport_error, build_pex_socket_transport_error_params,
    build_pex_unsupported_target_error, build_pex_unsupported_target_error_params,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: SW-02@v2, XA-04@v4, BRANCH-PEX-ERROR-IDENTIFIER-SPELLING
/// Contract: every closed identifier enum in adapter_discovery_pex::error maps all variants in ALL to distinct canonical lowercase snake-case spellings.
/// Arrange: ALL slices for all six closed PEX error identifier enums.
/// Act: project name() across each ALL slice and collect distinct spellings into a BTreeSet.
/// Assert: every enum's spellings match the exact specification table with zero duplicates.
#[test]
fn closed_identifiers_project_canonical_spellings() {
    // Arrange
    let error_kinds = PexDiscoveryErrorKind::ALL;
    let socket_ops = PexSocketOperationKind::ALL;
    let socket_classes = PexSocketFailureClass::ALL;
    let protocol_reasons = PexProtocolRefusalReason::ALL;
    let target_reasons = PexTargetRefusalReason::ALL;
    let recovery_actions = PexRecoveryAction::ALL;

    // Act
    let error_kind_names: Vec<&'static str> = error_kinds
        .into_iter()
        .map(PexDiscoveryErrorKind::name)
        .collect();
    let socket_op_names: Vec<&'static str> = socket_ops
        .into_iter()
        .map(PexSocketOperationKind::name)
        .collect();
    let socket_class_names: Vec<&'static str> = socket_classes
        .into_iter()
        .map(PexSocketFailureClass::name)
        .collect();
    let protocol_reason_names: Vec<&'static str> = protocol_reasons
        .into_iter()
        .map(PexProtocolRefusalReason::name)
        .collect();
    let target_reason_names: Vec<&'static str> = target_reasons
        .into_iter()
        .map(PexTargetRefusalReason::name)
        .collect();
    let recovery_names: Vec<&'static str> = recovery_actions
        .into_iter()
        .map(PexRecoveryAction::name)
        .collect();

    // Assert
    assert_eq!(
        error_kind_names,
        vec![
            "socket_transport",
            "protocol_framing",
            "unsupported_target",
            "call_deadline_exceeded",
            "inner_clock",
        ]
    );
    assert_eq!(
        socket_op_names,
        vec!["bind", "connect", "send", "receive", "set_socket_option"]
    );
    assert_eq!(
        socket_class_names,
        vec![
            "permission_denied",
            "address_in_use",
            "address_unavailable",
            "network_unreachable",
            "connection_refused_or_reset",
            "timed_out",
            "runtime_unavailable",
            "other_io",
        ]
    );
    assert_eq!(
        protocol_reason_names,
        vec![
            "frame_exceeds_max_byte_length",
            "malformed_bencode",
            "invalid_extension_header",
            "malformed_compact_peer_list",
            "candidate_batch_exceeds_limit",
        ]
    );
    assert_eq!(
        target_reason_names,
        vec![
            "unsupported_locator_kind",
            "missing_infohash",
            "no_admitted_seed_peers",
        ]
    );
    assert_eq!(
        recovery_names,
        vec![
            "retry_within_backoff_ceiling",
            "isolate_peer_and_continue_discovery",
            "check_locator_compatibility_and_settings",
            "inspect_clock_service_and_retry",
        ]
    );
    for names in [
        &error_kind_names,
        &socket_op_names,
        &socket_class_names,
        &protocol_reason_names,
        &target_reason_names,
        &recovery_names,
    ] {
        assert_eq!(
            names.iter().copied().collect::<BTreeSet<_>>().len(),
            names.len()
        );
        assert!(names.iter().all(|name| !name.is_empty()));
    }
} // closed_identifiers_project_canonical_spellings

/// Covers: SW-02@v2, XA-04@v4, BRANCH-PEX-ERROR-CLOSED-SET-ORDER
/// Contract: derived Ord ranks every closed PEX error identifier enum strictly ascending in declaration order matching its ALL constant.
/// Arrange: ALL slices for all six closed PEX error identifier enums.
/// Act: collect each reversed ALL slice into a BTreeSet and back into a Vec.
/// Assert: adjacent pairs in every ALL slice are strictly ascending and each BTreeSet reproduces ALL identically.
#[test]
fn closed_identifiers_maintain_strict_ascending_order() {
    // Arrange
    let error_kinds = PexDiscoveryErrorKind::ALL;
    let socket_ops = PexSocketOperationKind::ALL;
    let socket_classes = PexSocketFailureClass::ALL;
    let protocol_reasons = PexProtocolRefusalReason::ALL;
    let target_reasons = PexTargetRefusalReason::ALL;
    let recovery_actions = PexRecoveryAction::ALL;

    // Act
    let ordered_kinds: Vec<_> = error_kinds
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_ops: Vec<_> = socket_ops
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_classes: Vec<_> = socket_classes
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_protocol: Vec<_> = protocol_reasons
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_target: Vec<_> = target_reasons
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_recovery: Vec<_> = recovery_actions
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert!(error_kinds.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(socket_ops.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(socket_classes.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(protocol_reasons.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(target_reasons.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(recovery_actions.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(ordered_kinds, error_kinds);
    assert_eq!(ordered_ops, socket_ops);
    assert_eq!(ordered_classes, socket_classes);
    assert_eq!(ordered_protocol, protocol_reasons);
    assert_eq!(ordered_target, target_reasons);
    assert_eq!(ordered_recovery, recovery_actions);
} // closed_identifiers_maintain_strict_ascending_order

/// Covers: SW-02@v2, XA-04@v4, BRANCH-PEX-ERROR-CONSTRUCT-SOCKET-TRANSPORT, BRANCH-PEX-ERROR-INSPECT-MEMBER-AND-KIND, BRANCH-PEX-ERROR-VARIANT-ACCESSOR-PRESENT, BRANCH-PEX-ERROR-VARIANT-ACCESSOR-ABSENT
/// Contract: PexDiscoveryError::socket_transport constructs a pointer-sized Send+Sync+'static error exposing operation and failure_class while all unrelated accessors return None.
/// Arrange: PexSocketTransportErrorParams for Bind + AddressInUse via build_pex_socket_transport_error_params.
/// Act: construct via PexDiscoveryError::socket_transport and build_pex_discovery_error, then inspect size and every accessor.
/// Assert: size equals usize (<= 128), member is Pex, kind is SocketTransport, socket accessors return Some, and all unrelated accessors return None.
#[test]
fn socket_transport_constructor_boxes_and_exposes_typed_accessors() {
    // Arrange
    assert_send_sync_static::<PexDiscoveryError>();
    assert_send_sync_static::<PexSocketTransportErrorParams>();
    assert_send_sync_static::<PexProtocolFramingErrorParams>();
    assert_send_sync_static::<PexUnsupportedTargetErrorParams>();
    assert_send_sync_static::<PexCallDeadlineExceededErrorParams>();
    assert_send_sync_static::<PexInnerClockErrorParams>();

    let params = build_pex_socket_transport_error_params(PexSocketTransportErrorParamsOverrides {
        operation: Some(PexSocketOperationKind::Bind),
        failure_class: Some(PexSocketFailureClass::AddressInUse),
    });

    // Act
    let error = PexDiscoveryError::socket_transport(params);
    let default_error = build_pex_discovery_error();

    // Assert
    assert_eq!(
        std::mem::size_of::<PexDiscoveryError>(),
        std::mem::size_of::<usize>()
    );
    assert!(std::mem::size_of::<PexDiscoveryError>() <= 128);
    assert_eq!(error.member(), DiscoveryIdentifier::Pex);
    assert_eq!(error.kind(), PexDiscoveryErrorKind::SocketTransport);
    assert_eq!(error.socket_operation(), Some(PexSocketOperationKind::Bind));
    assert_eq!(
        error.socket_failure_class(),
        Some(PexSocketFailureClass::AddressInUse)
    );
    assert_eq!(error.protocol_refusal_reason(), None);
    assert_eq!(error.observed_byte_length(), None);
    assert_eq!(error.target_refusal_reason(), None);
    assert_eq!(error.deadline_millis(), None);
    assert_eq!(error.inner_clock_operation(), None);
    assert_eq!(error.inner_clock_error(), None);
    assert_eq!(default_error.kind(), PexDiscoveryErrorKind::SocketTransport);
    assert_eq!(
        default_error.socket_operation(),
        Some(PexSocketOperationKind::Connect)
    );
    assert_eq!(
        default_error.socket_failure_class(),
        Some(PexSocketFailureClass::TimedOut)
    );
} // socket_transport_constructor_boxes_and_exposes_typed_accessors

/// Covers: SW-02@v2, XA-04@v4, BRANCH-PEX-ERROR-CONSTRUCT-PROTOCOL-FRAMING, BRANCH-PEX-ERROR-INSPECT-MEMBER-AND-KIND, BRANCH-PEX-ERROR-VARIANT-ACCESSOR-PRESENT, BRANCH-PEX-ERROR-VARIANT-ACCESSOR-ABSENT
/// Contract: PexDiscoveryError::protocol_framing stores reason and optional observed_byte_length while returning None from all unrelated accessors.
/// Arrange: ProtocolFraming params with Some(8192) byte length and with None byte length.
/// Act: construct both errors via protocol_framing and build_pex_protocol_framing_error and inspect all accessors.
/// Assert: member is Pex, kind is ProtocolFraming, protocol_refusal_reason and observed_byte_length match inputs, and unrelated accessors return None.
#[test]
fn protocol_framing_constructor_stores_reason_and_optional_byte_length() {
    // Arrange
    let with_len_params =
        build_pex_protocol_framing_error_params(PexProtocolFramingErrorParamsOverrides {
            reason: Some(PexProtocolRefusalReason::FrameExceedsMaxByteLength),
            observed_byte_length: Some(Some(8_192_usize)),
        });

    // Act
    let with_len = PexDiscoveryError::protocol_framing(with_len_params);
    let without_len = build_pex_protocol_framing_error(PexProtocolFramingErrorParamsOverrides {
        reason: Some(PexProtocolRefusalReason::InvalidExtensionHeader),
        observed_byte_length: Some(None),
    });

    // Assert
    assert_eq!(with_len.member(), DiscoveryIdentifier::Pex);
    assert_eq!(with_len.kind(), PexDiscoveryErrorKind::ProtocolFraming);
    assert_eq!(
        with_len.protocol_refusal_reason(),
        Some(PexProtocolRefusalReason::FrameExceedsMaxByteLength)
    );
    assert_eq!(with_len.observed_byte_length(), Some(8_192_usize));
    assert_eq!(with_len.socket_operation(), None);
    assert_eq!(with_len.socket_failure_class(), None);
    assert_eq!(with_len.target_refusal_reason(), None);
    assert_eq!(with_len.deadline_millis(), None);
    assert_eq!(with_len.inner_clock_operation(), None);
    assert_eq!(with_len.inner_clock_error(), None);
    assert_eq!(
        without_len.protocol_refusal_reason(),
        Some(PexProtocolRefusalReason::InvalidExtensionHeader)
    );
    assert_eq!(without_len.observed_byte_length(), None);
} // protocol_framing_constructor_stores_reason_and_optional_byte_length

/// Covers: SW-02@v2, XA-04@v4, BRANCH-PEX-ERROR-CONSTRUCT-UNSUPPORTED-TARGET, BRANCH-PEX-ERROR-INSPECT-MEMBER-AND-KIND, BRANCH-PEX-ERROR-VARIANT-ACCESSOR-PRESENT, BRANCH-PEX-ERROR-VARIANT-ACCESSOR-ABSENT
/// Contract: PexDiscoveryError::unsupported_target stores target refusal reason while returning None from all unrelated accessors.
/// Arrange: PexUnsupportedTargetErrorParams with MissingInfohash via build_pex_unsupported_target_error_params.
/// Act: construct via PexDiscoveryError::unsupported_target and build_pex_unsupported_target_error and inspect all accessors.
/// Assert: member is Pex, kind is UnsupportedTarget, target_refusal_reason matches input, and all unrelated accessors return None.
#[test]
fn unsupported_target_constructor_stores_target_refusal_reason() {
    // Arrange
    let params =
        build_pex_unsupported_target_error_params(PexUnsupportedTargetErrorParamsOverrides {
            reason: Some(PexTargetRefusalReason::MissingInfohash),
        });

    // Act
    let error = PexDiscoveryError::unsupported_target(params);
    let default_target =
        build_pex_unsupported_target_error(PexUnsupportedTargetErrorParamsOverrides::default());

    // Assert
    assert_eq!(error.member(), DiscoveryIdentifier::Pex);
    assert_eq!(error.kind(), PexDiscoveryErrorKind::UnsupportedTarget);
    assert_eq!(
        error.target_refusal_reason(),
        Some(PexTargetRefusalReason::MissingInfohash)
    );
    assert_eq!(error.socket_operation(), None);
    assert_eq!(error.socket_failure_class(), None);
    assert_eq!(error.protocol_refusal_reason(), None);
    assert_eq!(error.observed_byte_length(), None);
    assert_eq!(error.deadline_millis(), None);
    assert_eq!(error.inner_clock_operation(), None);
    assert_eq!(error.inner_clock_error(), None);
    assert_eq!(
        default_target.target_refusal_reason(),
        Some(PexTargetRefusalReason::UnsupportedLocatorKind)
    );
} // unsupported_target_constructor_stores_target_refusal_reason

/// Covers: SW-02@v2, XA-04@v4, BRANCH-PEX-ERROR-CONSTRUCT-CALL-DEADLINE-EXCEEDED, BRANCH-PEX-ERROR-INSPECT-MEMBER-AND-KIND, BRANCH-PEX-ERROR-VARIANT-ACCESSOR-PRESENT, BRANCH-PEX-ERROR-VARIANT-ACCESSOR-ABSENT
/// Contract: PexDiscoveryError::call_deadline_exceeded stores configured deadline_millis while returning None from all unrelated accessors.
/// Arrange: PexCallDeadlineExceededErrorParams with deadline_millis 2_500 via build_pex_call_deadline_exceeded_error_params.
/// Act: construct via PexDiscoveryError::call_deadline_exceeded and build_pex_call_deadline_exceeded_error and inspect all accessors.
/// Assert: member is Pex, kind is CallDeadlineExceeded, deadline_millis matches input, and all unrelated accessors return None.
#[test]
fn call_deadline_exceeded_constructor_stores_deadline_millis() {
    // Arrange
    let params = build_pex_call_deadline_exceeded_error_params(
        PexCallDeadlineExceededErrorParamsOverrides {
            deadline_millis: Some(2_500_u64),
        },
    );

    // Act
    let error = PexDiscoveryError::call_deadline_exceeded(params);
    let default_deadline = build_pex_call_deadline_exceeded_error(
        PexCallDeadlineExceededErrorParamsOverrides::default(),
    );

    // Assert
    assert_eq!(error.member(), DiscoveryIdentifier::Pex);
    assert_eq!(error.kind(), PexDiscoveryErrorKind::CallDeadlineExceeded);
    assert_eq!(error.deadline_millis(), Some(2_500_u64));
    assert_eq!(error.socket_operation(), None);
    assert_eq!(error.socket_failure_class(), None);
    assert_eq!(error.protocol_refusal_reason(), None);
    assert_eq!(error.observed_byte_length(), None);
    assert_eq!(error.target_refusal_reason(), None);
    assert_eq!(error.inner_clock_operation(), None);
    assert_eq!(error.inner_clock_error(), None);
    assert_eq!(default_deadline.deadline_millis(), Some(5_000_u64));
} // call_deadline_exceeded_constructor_stores_deadline_millis

/// Covers: SW-02@v2, XA-04@v4, BRANCH-PEX-ERROR-CONSTRUCT-INNER-CLOCK, BRANCH-PEX-ERROR-INSPECT-MEMBER-AND-KIND, BRANCH-PEX-ERROR-VARIANT-ACCESSOR-PRESENT, BRANCH-PEX-ERROR-VARIANT-ACCESSOR-ABSENT
/// Contract: PexDiscoveryError::inner_clock moves ClockOperationKind and uniquely owned ClockError unchanged while returning None from all unrelated accessors.
/// Arrange: PexInnerClockErrorParams with MonotonicSample and a PreEffectFailure ClockError wrapping SyntheticClockMemberError (code 404).
/// Act: construct via PexDiscoveryError::inner_clock and build_pex_inner_clock_error and inspect all accessors and typed downcasting.
/// Assert: member is Pex, kind is InnerClock, inner_clock_operation and inner_clock_error match and downcast to SyntheticClockMemberError, and unrelated accessors return None.
#[test]
fn inner_clock_constructor_preserves_clock_operation_and_clock_error_unchanged() {
    // Arrange
    let synthetic = build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides {
        operation: Some(ClockOperationKind::MonotonicSample),
        diagnostic_code: Some(404_u32),
    });
    let inner_clock = build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::PreEffectFailure),
        cause: Some(ClockErrorCause::from_member_error(synthetic)),
    });
    let expected_clock = build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::PreEffectFailure),
        cause: Some(ClockErrorCause::from_member_error(synthetic)),
    });
    let params = build_pex_inner_clock_error_params(PexInnerClockErrorParamsOverrides {
        operation: Some(ClockOperationKind::MonotonicSample),
        source: Some(inner_clock),
    });

    // Act
    let error = PexDiscoveryError::inner_clock(params);
    let default_clock = build_pex_inner_clock_error(PexInnerClockErrorParamsOverrides::default());
    let default_socket =
        build_pex_socket_transport_error(PexSocketTransportErrorParamsOverrides::default());

    // Assert
    assert_eq!(error.member(), DiscoveryIdentifier::Pex);
    assert_eq!(error.kind(), PexDiscoveryErrorKind::InnerClock);
    assert_eq!(
        error.inner_clock_operation(),
        Some(ClockOperationKind::MonotonicSample)
    );
    assert_eq!(error.inner_clock_error(), Some(&expected_clock));
    assert_eq!(
        error
            .inner_clock_error()
            .and_then(ClockError::downcast_member_source::<SyntheticClockMemberError>),
        Some(&synthetic)
    );
    assert_eq!(error.socket_operation(), None);
    assert_eq!(error.socket_failure_class(), None);
    assert_eq!(error.protocol_refusal_reason(), None);
    assert_eq!(error.observed_byte_length(), None);
    assert_eq!(error.target_refusal_reason(), None);
    assert_eq!(error.deadline_millis(), None);
    assert_eq!(
        default_clock.inner_clock_operation(),
        Some(ClockOperationKind::RetryBackoffWait)
    );
    assert_eq!(
        default_socket.kind(),
        PexDiscoveryErrorKind::SocketTransport
    );
} // inner_clock_constructor_preserves_clock_operation_and_clock_error_unchanged
