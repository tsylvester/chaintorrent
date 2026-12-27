//! Unit tests covering `PexDiscoveryError` disposition classification, safe recovery actions,
//! `into_discovery_error` conversion with typed downcasting, structural `PartialEq`/`Eq`,
//! secret-free `Display`, and `std::error::Error::source` chaining for [`super`].

use std::error::Error;

use clock_port::declaration::ClockOperationKind;
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParamsOverrides,
    SyntheticClockMemberError, SyntheticClockMemberErrorOverrides, build_clock_error,
    build_synthetic_clock_member_error,
};
use discovery_port::declaration::DiscoveryIdentifier;
use discovery_port::error::{
    DiscoveryDisposition, DiscoveryErrorCauseKind, DiscoveryErrorOverrides, build_discovery_error,
};

use super::{
    PexCallDeadlineExceededErrorParamsOverrides, PexDiscoveryError,
    PexInnerClockErrorParamsOverrides, PexProtocolFramingErrorParamsOverrides,
    PexProtocolRefusalReason, PexRecoveryAction, PexSocketFailureClass, PexSocketOperationKind,
    PexSocketTransportErrorParamsOverrides, PexTargetRefusalReason,
    PexUnsupportedTargetErrorParamsOverrides, build_pex_call_deadline_exceeded_error,
    build_pex_inner_clock_error, build_pex_protocol_framing_error,
    build_pex_socket_transport_error, build_pex_unsupported_target_error,
};

/// Covers: SW-02@v2, XA-04@v4, BRANCH-PEX-ERROR-DISPOSITION-VALUE-REFUSAL
/// Contract: discovery_disposition classifies ProtocolFraming, UnsupportedTarget, and InnerClock with ClockDisposition::ValueRefusal as DiscoveryDisposition::ValueRefusal.
/// Arrange: ProtocolFraming, UnsupportedTarget, and ValueRefusal InnerClock PexDiscoveryError instances.
/// Act: invoke discovery_disposition() on all three errors.
/// Assert: all three return DiscoveryDisposition::ValueRefusal.
#[test]
fn discovery_disposition_classifies_value_refusal_variants() {
    // Arrange
    let protocol_err =
        build_pex_protocol_framing_error(PexProtocolFramingErrorParamsOverrides::default());
    let target_err =
        build_pex_unsupported_target_error(PexUnsupportedTargetErrorParamsOverrides::default());
    let inner_clock_refusal = build_pex_inner_clock_error(PexInnerClockErrorParamsOverrides {
        operation: Some(ClockOperationKind::WallClockSample),
        source: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
            disposition: Some(ClockDisposition::ValueRefusal),
            cause: None,
        })),
    });

    // Act
    let dispositions = [
        protocol_err.discovery_disposition(),
        target_err.discovery_disposition(),
        inner_clock_refusal.discovery_disposition(),
    ];

    // Assert
    assert_eq!(
        dispositions,
        [
            DiscoveryDisposition::ValueRefusal,
            DiscoveryDisposition::ValueRefusal,
            DiscoveryDisposition::ValueRefusal,
        ]
    );
} // discovery_disposition_classifies_value_refusal_variants

/// Covers: SW-02@v2, XA-04@v4, BRANCH-PEX-ERROR-DISPOSITION-PRE-EFFECT-FAILURE
/// Contract: discovery_disposition classifies SocketTransport, CallDeadlineExceeded, and non-ValueRefusal InnerClock faults as DiscoveryDisposition::PreEffectFailure.
/// Arrange: SocketTransport, CallDeadlineExceeded, and InnerClock errors spanning PreEffectFailure, SettledPostEffectFailure, and AmbiguousInFlightFailure ClockDispositions.
/// Act: invoke discovery_disposition() across all five errors.
/// Assert: all five return DiscoveryDisposition::PreEffectFailure.
#[test]
fn discovery_disposition_classifies_pre_effect_failure_variants() {
    // Arrange
    let errors = [
        build_pex_socket_transport_error(PexSocketTransportErrorParamsOverrides::default()),
        build_pex_call_deadline_exceeded_error(
            PexCallDeadlineExceededErrorParamsOverrides::default(),
        ),
        build_pex_inner_clock_error(PexInnerClockErrorParamsOverrides {
            operation: Some(ClockOperationKind::RetryBackoffWait),
            source: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::PreEffectFailure),
                cause: None,
            })),
        }),
        build_pex_inner_clock_error(PexInnerClockErrorParamsOverrides {
            operation: Some(ClockOperationKind::RetryBackoffWait),
            source: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::SettledPostEffectFailure),
                cause: None,
            })),
        }),
        build_pex_inner_clock_error(PexInnerClockErrorParamsOverrides {
            operation: Some(ClockOperationKind::RetryBackoffWait),
            source: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::AmbiguousInFlightFailure),
                cause: None,
            })),
        }),
    ];

    // Act
    let dispositions: Vec<DiscoveryDisposition> = errors
        .iter()
        .map(PexDiscoveryError::discovery_disposition)
        .collect();

    // Assert
    assert!(
        dispositions
            .into_iter()
            .all(|disposition| disposition == DiscoveryDisposition::PreEffectFailure)
    );
} // discovery_disposition_classifies_pre_effect_failure_variants

/// Covers: SW-02@v2, XA-04@v4, BRANCH-PEX-ERROR-RECOVERY-RETRY-BACKOFF, BRANCH-PEX-ERROR-RECOVERY-ISOLATE-PEER, BRANCH-PEX-ERROR-RECOVERY-CHECK-LOCATOR, BRANCH-PEX-ERROR-RECOVERY-INSPECT-CLOCK
/// Contract: recovery_action maps SocketTransport and CallDeadlineExceeded to RetryWithinBackoffCeiling, ProtocolFraming to IsolatePeerAndContinueDiscovery, UnsupportedTarget to CheckLocatorCompatibilityAndSettings, and InnerClock to InspectClockServiceAndRetry.
/// Arrange: one PexDiscoveryError instance for each of the five variants.
/// Act: invoke recovery_action() on all five variants.
/// Assert: each variant returns its exact closed PexRecoveryAction.
#[test]
fn recovery_action_maps_all_five_variants_to_safe_closed_actions() {
    // Arrange
    let socket_err =
        build_pex_socket_transport_error(PexSocketTransportErrorParamsOverrides::default());
    let deadline_err = build_pex_call_deadline_exceeded_error(
        PexCallDeadlineExceededErrorParamsOverrides::default(),
    );
    let protocol_err =
        build_pex_protocol_framing_error(PexProtocolFramingErrorParamsOverrides::default());
    let target_err =
        build_pex_unsupported_target_error(PexUnsupportedTargetErrorParamsOverrides::default());
    let clock_err = build_pex_inner_clock_error(PexInnerClockErrorParamsOverrides::default());

    // Act
    let actions = [
        socket_err.recovery_action(),
        deadline_err.recovery_action(),
        protocol_err.recovery_action(),
        target_err.recovery_action(),
        clock_err.recovery_action(),
    ];

    // Assert
    assert_eq!(
        actions,
        [
            PexRecoveryAction::RetryWithinBackoffCeiling,
            PexRecoveryAction::RetryWithinBackoffCeiling,
            PexRecoveryAction::IsolatePeerAndContinueDiscovery,
            PexRecoveryAction::CheckLocatorCompatibilityAndSettings,
            PexRecoveryAction::InspectClockServiceAndRetry,
        ]
    );
} // recovery_action_maps_all_five_variants_to_safe_closed_actions

/// Covers: SW-02@v2, XA-04@v4, BRANCH-PEX-ERROR-INTO-DISCOVERY-ERROR-VALUE-REFUSAL
/// Contract: into_discovery_error wraps ValueRefusal PexDiscoveryError variants into DiscoveryError attributed to DiscoveryIdentifier::Pex preserving &PexDiscoveryError and any inner &ClockError via downcasting.
/// Arrange: a ProtocolFraming error, an UnsupportedTarget error, a ValueRefusal InnerClock error wrapping SyntheticClockMemberError (code 303), and an expected outer DiscoveryError.
/// Act: convert all three via into_discovery_error and downcast to PexDiscoveryError and inner ClockError.
/// Assert: outer DiscoveryError matches ValueRefusal + Pex + OpaqueMemberSource, downcast_member_source recovers exact PexDiscoveryError, and inner ClockError remains intact via Error::source.
#[test]
fn into_discovery_error_preserves_value_refusal_and_downcast_chain() {
    // Arrange
    let synthetic = build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides {
        operation: Some(ClockOperationKind::WallClockSample),
        diagnostic_code: Some(303_u32),
    });
    let protocol_err =
        build_pex_protocol_framing_error(PexProtocolFramingErrorParamsOverrides::default());
    let expected_protocol =
        build_pex_protocol_framing_error(PexProtocolFramingErrorParamsOverrides::default());
    let target_err =
        build_pex_unsupported_target_error(PexUnsupportedTargetErrorParamsOverrides::default());
    let expected_target =
        build_pex_unsupported_target_error(PexUnsupportedTargetErrorParamsOverrides::default());
    let clock_err = build_pex_inner_clock_error(PexInnerClockErrorParamsOverrides {
        operation: Some(ClockOperationKind::WallClockSample),
        source: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
            disposition: Some(ClockDisposition::ValueRefusal),
            cause: Some(ClockErrorCause::from_member_error(synthetic)),
        })),
    });
    let expected_clock = build_pex_inner_clock_error(PexInnerClockErrorParamsOverrides {
        operation: Some(ClockOperationKind::WallClockSample),
        source: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
            disposition: Some(ClockDisposition::ValueRefusal),
            cause: Some(ClockErrorCause::from_member_error(synthetic)),
        })),
    });
    let expected_outer = build_discovery_error(DiscoveryErrorOverrides {
        disposition: Some(DiscoveryDisposition::ValueRefusal),
        member: Some(DiscoveryIdentifier::Pex),
        source: None,
    });

    // Act
    let protocol_discovery = protocol_err.into_discovery_error();
    let target_discovery = target_err.into_discovery_error();
    let clock_discovery = clock_err.into_discovery_error();
    let recovered_clock_pex = clock_discovery.downcast_member_source::<PexDiscoveryError>();
    let recovered_synthetic = recovered_clock_pex
        .and_then(Error::source)
        .and_then(|source| source.downcast_ref::<ClockError>())
        .and_then(ClockError::downcast_member_source::<SyntheticClockMemberError>);

    // Assert
    assert_eq!(protocol_discovery, expected_outer);
    assert_eq!(target_discovery, expected_outer);
    assert_eq!(clock_discovery, expected_outer);
    assert_eq!(
        protocol_discovery.cause_kind(),
        DiscoveryErrorCauseKind::OpaqueMemberSource
    );
    assert_eq!(
        protocol_discovery.downcast_member_source::<PexDiscoveryError>(),
        Some(&expected_protocol)
    );
    assert_eq!(
        target_discovery.downcast_member_source::<PexDiscoveryError>(),
        Some(&expected_target)
    );
    assert_eq!(recovered_clock_pex, Some(&expected_clock));
    assert_eq!(recovered_synthetic, Some(&synthetic));
} // into_discovery_error_preserves_value_refusal_and_downcast_chain

/// Covers: SW-02@v2, XA-04@v4, BRANCH-PEX-ERROR-INTO-DISCOVERY-ERROR-PRE-EFFECT-FAILURE
/// Contract: into_discovery_error wraps PreEffectFailure PexDiscoveryError variants into DiscoveryError attributed to DiscoveryIdentifier::Pex preserving &PexDiscoveryError and any inner &ClockError via downcasting.
/// Arrange: a SocketTransport error, a CallDeadlineExceeded error, a PreEffectFailure InnerClock error wrapping SyntheticClockMemberError (code 505), and an expected outer DiscoveryError.
/// Act: convert all three via into_discovery_error and downcast to PexDiscoveryError and inner ClockError.
/// Assert: outer DiscoveryError matches PreEffectFailure + Pex + OpaqueMemberSource, downcast_member_source recovers exact PexDiscoveryError, and inner ClockError remains intact via Error::source.
#[test]
fn into_discovery_error_preserves_pre_effect_failure_and_downcast_chain() {
    // Arrange
    let synthetic = build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides {
        operation: Some(ClockOperationKind::RetryBackoffWait),
        diagnostic_code: Some(505_u32),
    });
    let socket_err =
        build_pex_socket_transport_error(PexSocketTransportErrorParamsOverrides::default());
    let expected_socket =
        build_pex_socket_transport_error(PexSocketTransportErrorParamsOverrides::default());
    let deadline_err = build_pex_call_deadline_exceeded_error(
        PexCallDeadlineExceededErrorParamsOverrides::default(),
    );
    let expected_deadline = build_pex_call_deadline_exceeded_error(
        PexCallDeadlineExceededErrorParamsOverrides::default(),
    );
    let clock_err = build_pex_inner_clock_error(PexInnerClockErrorParamsOverrides {
        operation: Some(ClockOperationKind::RetryBackoffWait),
        source: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
            disposition: Some(ClockDisposition::PreEffectFailure),
            cause: Some(ClockErrorCause::from_member_error(synthetic)),
        })),
    });
    let expected_clock = build_pex_inner_clock_error(PexInnerClockErrorParamsOverrides {
        operation: Some(ClockOperationKind::RetryBackoffWait),
        source: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
            disposition: Some(ClockDisposition::PreEffectFailure),
            cause: Some(ClockErrorCause::from_member_error(synthetic)),
        })),
    });
    let expected_outer = build_discovery_error(DiscoveryErrorOverrides {
        disposition: Some(DiscoveryDisposition::PreEffectFailure),
        member: Some(DiscoveryIdentifier::Pex),
        source: None,
    });

    // Act
    let socket_discovery = socket_err.into_discovery_error();
    let deadline_discovery = deadline_err.into_discovery_error();
    let clock_discovery = clock_err.into_discovery_error();
    let recovered_clock_pex = clock_discovery.downcast_member_source::<PexDiscoveryError>();
    let recovered_synthetic = recovered_clock_pex
        .and_then(Error::source)
        .and_then(|source| source.downcast_ref::<ClockError>())
        .and_then(ClockError::downcast_member_source::<SyntheticClockMemberError>);

    // Assert
    assert_eq!(socket_discovery, expected_outer);
    assert_eq!(deadline_discovery, expected_outer);
    assert_eq!(clock_discovery, expected_outer);
    assert_eq!(
        socket_discovery.cause_kind(),
        DiscoveryErrorCauseKind::OpaqueMemberSource
    );
    assert_eq!(
        socket_discovery.downcast_member_source::<PexDiscoveryError>(),
        Some(&expected_socket)
    );
    assert_eq!(
        deadline_discovery.downcast_member_source::<PexDiscoveryError>(),
        Some(&expected_deadline)
    );
    assert_eq!(recovered_clock_pex, Some(&expected_clock));
    assert_eq!(recovered_synthetic, Some(&synthetic));
} // into_discovery_error_preserves_pre_effect_failure_and_downcast_chain

/// Covers: SW-02@v2, XA-04@v4, BRANCH-PEX-ERROR-PARTIAL-EQ-MATCH, BRANCH-PEX-ERROR-PARTIAL-EQ-MISMATCH
/// Contract: PartialEq and Eq compare boxed PexDiscoveryErrorRepr structurally, including outer ClockError equality on InnerClock, returning true on identical values and false on differing fields or variants.
/// Arrange: matching and mismatching pairs across SocketTransport, ProtocolFraming, and InnerClock.
/// Act: evaluate == and != across matching, field-differing, and cross-variant pairs.
/// Assert: matching pairs compare equal and differing fields or variants compare unequal.
#[test]
fn partial_eq_matches_identical_variants_and_rejects_differences() {
    // Arrange
    let socket_a =
        build_pex_socket_transport_error(PexSocketTransportErrorParamsOverrides::default());
    let socket_b =
        build_pex_socket_transport_error(PexSocketTransportErrorParamsOverrides::default());
    let socket_diff = build_pex_socket_transport_error(PexSocketTransportErrorParamsOverrides {
        operation: Some(PexSocketOperationKind::Receive),
        failure_class: Some(PexSocketFailureClass::ConnectionRefusedOrReset),
    });
    let framing_a =
        build_pex_protocol_framing_error(PexProtocolFramingErrorParamsOverrides::default());
    let framing_diff = build_pex_protocol_framing_error(PexProtocolFramingErrorParamsOverrides {
        reason: Some(PexProtocolRefusalReason::MalformedBencode),
        observed_byte_length: Some(None),
    });
    let clock_a = build_pex_inner_clock_error(PexInnerClockErrorParamsOverrides::default());
    let clock_b = build_pex_inner_clock_error(PexInnerClockErrorParamsOverrides::default());
    let clock_diff_op = build_pex_inner_clock_error(PexInnerClockErrorParamsOverrides {
        operation: Some(ClockOperationKind::WallClockSample),
        source: None,
    });
    let clock_diff_disp = build_pex_inner_clock_error(PexInnerClockErrorParamsOverrides {
        operation: None,
        source: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
            disposition: Some(ClockDisposition::PreEffectFailure),
            cause: None,
        })),
    });

    // Act
    let socket_eq = socket_a == socket_b;
    let socket_ne = socket_a != socket_diff;
    let framing_ne = framing_a != framing_diff;
    let clock_eq = clock_a == clock_b;
    let clock_op_ne = clock_a != clock_diff_op;
    let clock_disp_ne = clock_a != clock_diff_disp;
    let cross_variant_ne = socket_a != clock_a;

    // Assert
    assert!(socket_eq);
    assert!(socket_ne);
    assert!(framing_ne);
    assert!(clock_eq);
    assert!(clock_op_ne);
    assert!(clock_disp_ne);
    assert!(cross_variant_ne);
} // partial_eq_matches_identical_variants_and_rejects_differences

/// Covers: SW-02@v2, XA-04@v4, BRANCH-PEX-ERROR-DISPLAY-LOCAL-VARIANT
/// Contract: Display renders secret-free diagnostics for all local PEX variants naming member, kind, disposition, recovery action, and closed variant spellings or numeric bounds with zero Debug formatting.
/// Arrange: SocketTransport, ProtocolFraming (with Some and None observed_byte_length), UnsupportedTarget, and CallDeadlineExceeded errors.
/// Act: render each error via to_string().
/// Assert: every rendered string contains "pex", zero '{' Debug braces, and the expected canonical spellings and numeric fields.
#[test]
fn display_renders_secret_free_diagnostics_for_local_variants() {
    // Arrange
    let socket_err = build_pex_socket_transport_error(PexSocketTransportErrorParamsOverrides {
        operation: Some(PexSocketOperationKind::SetSocketOption),
        failure_class: Some(PexSocketFailureClass::RuntimeUnavailable),
    });
    let framing_with_len =
        build_pex_protocol_framing_error(PexProtocolFramingErrorParamsOverrides {
            reason: Some(PexProtocolRefusalReason::CandidateBatchExceedsLimit),
            observed_byte_length: Some(Some(4_096_usize)),
        });
    let framing_no_len = build_pex_protocol_framing_error(PexProtocolFramingErrorParamsOverrides {
        reason: Some(PexProtocolRefusalReason::MalformedCompactPeerList),
        observed_byte_length: Some(None),
    });
    let target_err = build_pex_unsupported_target_error(PexUnsupportedTargetErrorParamsOverrides {
        reason: Some(PexTargetRefusalReason::NoAdmittedSeedPeers),
    });
    let deadline_err =
        build_pex_call_deadline_exceeded_error(PexCallDeadlineExceededErrorParamsOverrides {
            deadline_millis: Some(7_500_u64),
        });

    // Act
    let socket_msg = socket_err.to_string();
    let framing_len_msg = framing_with_len.to_string();
    let framing_none_msg = framing_no_len.to_string();
    let target_msg = target_err.to_string();
    let deadline_msg = deadline_err.to_string();

    // Assert
    for rendered in [
        &socket_msg,
        &framing_len_msg,
        &framing_none_msg,
        &target_msg,
        &deadline_msg,
    ] {
        assert!(rendered.contains("pex"));
        assert!(!rendered.contains('{'));
    }
    assert!(socket_msg.contains("socket_transport"));
    assert!(socket_msg.contains("pre_effect_failure"));
    assert!(socket_msg.contains("retry_within_backoff_ceiling"));
    assert!(socket_msg.contains("set_socket_option"));
    assert!(socket_msg.contains("runtime_unavailable"));

    assert!(framing_len_msg.contains("protocol_framing"));
    assert!(framing_len_msg.contains("value_refusal"));
    assert!(framing_len_msg.contains("isolate_peer_and_continue_discovery"));
    assert!(framing_len_msg.contains("candidate_batch_exceeds_limit"));
    assert!(framing_len_msg.contains("4096"));

    assert!(framing_none_msg.contains("malformed_compact_peer_list"));

    assert!(target_msg.contains("unsupported_target"));
    assert!(target_msg.contains("value_refusal"));
    assert!(target_msg.contains("check_locator_compatibility_and_settings"));
    assert!(target_msg.contains("no_admitted_seed_peers"));

    assert!(deadline_msg.contains("call_deadline_exceeded"));
    assert!(deadline_msg.contains("pre_effect_failure"));
    assert!(deadline_msg.contains("retry_within_backoff_ceiling"));
    assert!(deadline_msg.contains("7500"));
} // display_renders_secret_free_diagnostics_for_local_variants

/// Covers: SW-02@v2, XA-04@v4, BRANCH-PEX-ERROR-DISPLAY-INNER-CLOCK
/// Contract: Display renders secret-free diagnostics for InnerClock naming member, kind, disposition, recovery action, ClockOperationKind::name(), and inner ClockError Display output with zero Debug formatting.
/// Arrange: an InnerClock PexDiscoveryError for MonotonicSample with a PreEffectFailure ClockError.
/// Act: render the error via to_string().
/// Assert: output contains "pex", "inner_clock", "pre_effect_failure", "inspect_clock_service_and_retry", "monotonic_sample", the inner ClockError Display text, and zero '{' Debug braces.
#[test]
fn display_renders_secret_free_diagnostics_for_inner_clock() {
    // Arrange
    let inner_clock = build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::PreEffectFailure),
        cause: None,
    });
    let expected_inner_display = inner_clock.to_string();
    let error = build_pex_inner_clock_error(PexInnerClockErrorParamsOverrides {
        operation: Some(ClockOperationKind::MonotonicSample),
        source: Some(inner_clock),
    });

    // Act
    let rendered = error.to_string();

    // Assert
    assert!(rendered.contains("pex"));
    assert!(rendered.contains("inner_clock"));
    assert!(rendered.contains("pre_effect_failure"));
    assert!(rendered.contains("inspect_clock_service_and_retry"));
    assert!(rendered.contains("monotonic_sample"));
    assert!(rendered.contains(&expected_inner_display));
    assert!(!rendered.contains('{'));
} // display_renders_secret_free_diagnostics_for_inner_clock

/// Covers: XA-04@v4, BRANCH-PEX-ERROR-SOURCE-INNER-CLOCK, BRANCH-PEX-ERROR-SOURCE-LOCAL-NONE
/// Contract: std::error::Error::source exposes inner ClockError unchanged on InnerClock for downcast_ref::<ClockError> and returns None on all four local PEX variants.
/// Arrange: all five PexDiscoveryError variants.
/// Act: inspect std::error::Error::source() on each variant and downcast InnerClock's source to ClockError.
/// Assert: InnerClock downcasts to the equal ClockError and all four local variants return None.
#[test]
fn error_source_exposes_inner_clock_unchanged_and_none_for_local_variants() {
    // Arrange
    let clock_err = build_pex_inner_clock_error(PexInnerClockErrorParamsOverrides::default());
    let expected_clock = build_clock_error(ClockErrorConstructorParamsOverrides::default());
    let socket_err =
        build_pex_socket_transport_error(PexSocketTransportErrorParamsOverrides::default());
    let framing_err =
        build_pex_protocol_framing_error(PexProtocolFramingErrorParamsOverrides::default());
    let target_err =
        build_pex_unsupported_target_error(PexUnsupportedTargetErrorParamsOverrides::default());
    let deadline_err = build_pex_call_deadline_exceeded_error(
        PexCallDeadlineExceededErrorParamsOverrides::default(),
    );

    // Act
    let recovered_clock = clock_err
        .source()
        .and_then(|source| source.downcast_ref::<ClockError>());
    let local_none = [
        socket_err.source().is_none(),
        framing_err.source().is_none(),
        target_err.source().is_none(),
        deadline_err.source().is_none(),
    ];

    // Assert
    assert_eq!(recovered_clock, Some(&expected_clock));
    assert_eq!(local_none, [true, true, true, true]);
} // error_source_exposes_inner_clock_unchanged_and_none_for_local_variants
