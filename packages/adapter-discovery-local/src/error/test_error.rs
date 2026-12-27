//! Unit tests covering `LocalDiscoveryError` disposition mapping, recovery actions,
//! `DiscoveryError` conversion with typed downcasting, outer equality, secret-free `Display`,
//! and `std::error::Error::source` chaining for [`super`].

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

use crate::declaration::LocalDiscoveryDeclarationError;

use super::{
    CallDeadlineExpiredErrorParamsOverrides, ClockDependencyErrorParamsOverrides,
    DeclarationInvariantErrorParamsOverrides, LocalDiscoveryError, LocalDiscoveryErrorOverrides,
    LocalDiscoveryRecoveryAction, LocalDiscoverySocketErrorKind, LocalDiscoverySocketPhase,
    MalformedPeerDatagramErrorParamsOverrides, RetryBudgetExhaustedErrorParamsOverrides,
    SocketIoErrorParamsOverrides, build_call_deadline_expired_error_params,
    build_clock_local_discovery_error, build_declaration_invariant_error_params,
    build_local_discovery_error, build_malformed_peer_datagram_error_params,
    build_retry_budget_exhausted_error_params, build_socket_io_local_discovery_error,
};

/// Covers: SW-02@v2, XA-04@v4, BRANCH-DISPOSITION-FROM-CLOCK-ERROR
/// Contract: LocalDiscoveryError::disposition preserves all four ClockDisposition variants unchanged onto their matching DiscoveryDisposition variants.
/// Arrange: four ClockDependency LocalDiscoveryError instances spanning ValueRefusal, PreEffectFailure, SettledPostEffectFailure, and AmbiguousInFlightFailure.
/// Act: invoke disposition() on each ClockDependency error.
/// Assert: each ClockDisposition maps 1:1 to its matching DiscoveryDisposition.
#[test]
fn disposition_from_clock_error_preserves_all_four_clock_dispositions() {
    // Arrange
    let cases = [
        (
            ClockDisposition::ValueRefusal,
            DiscoveryDisposition::ValueRefusal,
        ),
        (
            ClockDisposition::PreEffectFailure,
            DiscoveryDisposition::PreEffectFailure,
        ),
        (
            ClockDisposition::SettledPostEffectFailure,
            DiscoveryDisposition::SettledPostEffectFailure,
        ),
        (
            ClockDisposition::AmbiguousInFlightFailure,
            DiscoveryDisposition::AmbiguousInFlightFailure,
        ),
    ];

    // Act
    let actual: Vec<DiscoveryDisposition> = cases
        .iter()
        .map(|(clock_disposition, _)| {
            let error = build_clock_local_discovery_error(ClockDependencyErrorParamsOverrides {
                operation: Some(ClockOperationKind::RetryBackoffWait),
                source: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
                    disposition: Some(*clock_disposition),
                    cause: None,
                })),
            });
            error.disposition()
        })
        .collect();

    // Assert
    let expected: Vec<DiscoveryDisposition> = cases.iter().map(|(_, expected)| *expected).collect();
    assert_eq!(actual, expected);
} // disposition_from_clock_error_preserves_all_four_clock_dispositions

/// Covers: SW-02@v2, BRANCH-DISPOSITION-VALUE-REFUSAL
/// Contract: DeclarationInvariant and MalformedPeerDatagram failures classify as DiscoveryDisposition::ValueRefusal.
/// Arrange: DeclarationInvariant and MalformedPeerDatagram LocalDiscoveryError instances.
/// Act: query disposition() on both errors.
/// Assert: both return DiscoveryDisposition::ValueRefusal.
#[test]
fn disposition_classifies_declaration_and_malformed_datagram_as_value_refusal() {
    // Arrange
    let declaration_err =
        LocalDiscoveryError::from_declaration_error(build_declaration_invariant_error_params(
            DeclarationInvariantErrorParamsOverrides::default(),
        ));
    let datagram_err = LocalDiscoveryError::from_malformed_peer_datagram(
        build_malformed_peer_datagram_error_params(
            MalformedPeerDatagramErrorParamsOverrides::default(),
        ),
    );

    // Act
    let declaration_disposition = declaration_err.disposition();
    let datagram_disposition = datagram_err.disposition();

    // Assert
    assert_eq!(declaration_disposition, DiscoveryDisposition::ValueRefusal);
    assert_eq!(datagram_disposition, DiscoveryDisposition::ValueRefusal);
} // disposition_classifies_declaration_and_malformed_datagram_as_value_refusal

/// Covers: SW-02@v2, BRANCH-DISPOSITION-PRE-EFFECT-FAILURE
/// Contract: SocketIo, CallDeadlineExpired, and RetryBudgetExhausted failures classify as DiscoveryDisposition::PreEffectFailure.
/// Arrange: SocketIo, CallDeadlineExpired, and RetryBudgetExhausted LocalDiscoveryError instances.
/// Act: query disposition() on all three errors.
/// Assert: all three return DiscoveryDisposition::PreEffectFailure.
#[test]
fn disposition_classifies_socket_deadline_and_retry_as_pre_effect_failure() {
    // Arrange
    let socket_err = build_socket_io_local_discovery_error(SocketIoErrorParamsOverrides::default());
    let deadline_err = LocalDiscoveryError::from_call_deadline_expired(
        build_call_deadline_expired_error_params(CallDeadlineExpiredErrorParamsOverrides::default()),
    );
    let retry_err = LocalDiscoveryError::from_retry_budget_exhausted(
        build_retry_budget_exhausted_error_params(
            RetryBudgetExhaustedErrorParamsOverrides::default(),
        ),
    );

    // Act
    let dispositions = [
        socket_err.disposition(),
        deadline_err.disposition(),
        retry_err.disposition(),
    ];

    // Assert
    assert_eq!(
        dispositions,
        [
            DiscoveryDisposition::PreEffectFailure,
            DiscoveryDisposition::PreEffectFailure,
            DiscoveryDisposition::PreEffectFailure,
        ]
    );
} // disposition_classifies_socket_deadline_and_retry_as_pre_effect_failure

/// Covers: XA-04@v4, BRANCH-RECOVERY-CLOCK-OR-DECLARATION
/// Contract: DeclarationInvariant and ValueRefusal ClockDependency errors direct callers to CheckClockOrDeclarationConfig.
/// Arrange: a DeclarationInvariant error and a ClockDependency error carrying ClockDisposition::ValueRefusal.
/// Act: invoke recovery_action() on both errors.
/// Assert: both return LocalDiscoveryRecoveryAction::CheckClockOrDeclarationConfig.
#[test]
fn recovery_action_selects_check_clock_or_declaration_config() {
    // Arrange
    let declaration_err =
        LocalDiscoveryError::from_declaration_error(build_declaration_invariant_error_params(
            DeclarationInvariantErrorParamsOverrides::default(),
        ));
    let clock_value_refusal =
        build_clock_local_discovery_error(ClockDependencyErrorParamsOverrides {
            operation: Some(ClockOperationKind::WallClockSample),
            source: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::ValueRefusal),
                cause: None,
            })),
        });

    // Act
    let declaration_action = declaration_err.recovery_action();
    let clock_action = clock_value_refusal.recovery_action();

    // Assert
    assert_eq!(
        declaration_action,
        LocalDiscoveryRecoveryAction::CheckClockOrDeclarationConfig
    );
    assert_eq!(
        clock_action,
        LocalDiscoveryRecoveryAction::CheckClockOrDeclarationConfig
    );
} // recovery_action_selects_check_clock_or_declaration_config

/// Covers: XA-04@v4, BRANCH-RECOVERY-INSPECT-INTERFACE
/// Contract: SocketIo failures in Bind and MulticastJoin phases direct callers to InspectLocalNetworkInterface.
/// Arrange: SocketIo errors for Bind and MulticastJoin phases.
/// Act: invoke recovery_action() on both errors.
/// Assert: both return LocalDiscoveryRecoveryAction::InspectLocalNetworkInterface.
#[test]
fn recovery_action_selects_inspect_local_network_interface_for_bind_and_multicast() {
    // Arrange
    let bind_err = build_socket_io_local_discovery_error(SocketIoErrorParamsOverrides {
        phase: Some(LocalDiscoverySocketPhase::Bind),
        ..Default::default()
    });
    let multicast_err = build_socket_io_local_discovery_error(SocketIoErrorParamsOverrides {
        phase: Some(LocalDiscoverySocketPhase::MulticastJoin),
        ..Default::default()
    });

    // Act
    let bind_action = bind_err.recovery_action();
    let multicast_action = multicast_err.recovery_action();

    // Assert
    assert_eq!(
        bind_action,
        LocalDiscoveryRecoveryAction::InspectLocalNetworkInterface
    );
    assert_eq!(
        multicast_action,
        LocalDiscoveryRecoveryAction::InspectLocalNetworkInterface
    );
} // recovery_action_selects_inspect_local_network_interface_for_bind_and_multicast

/// Covers: SW-02@v2, XA-04@v4, BRANCH-RECOVERY-ISOLATE-MALFORMED-SOURCE
/// Contract: MalformedPeerDatagram errors direct callers to IsolateMalformedLanSource.
/// Arrange: a MalformedPeerDatagram LocalDiscoveryError.
/// Act: invoke recovery_action().
/// Assert: returns LocalDiscoveryRecoveryAction::IsolateMalformedLanSource.
#[test]
fn recovery_action_selects_isolate_malformed_lan_source() {
    // Arrange
    let datagram_err = LocalDiscoveryError::from_malformed_peer_datagram(
        build_malformed_peer_datagram_error_params(
            MalformedPeerDatagramErrorParamsOverrides::default(),
        ),
    );

    // Act
    let action = datagram_err.recovery_action();

    // Assert
    assert_eq!(
        action,
        LocalDiscoveryRecoveryAction::IsolateMalformedLanSource
    );
} // recovery_action_selects_isolate_malformed_lan_source

/// Covers: SW-02@v2, XA-04@v4, BRANCH-RECOVERY-RETRY-BOUNDED-BACKOFF
/// Contract: CallDeadlineExpired, RetryBudgetExhausted, BroadcastSend/DatagramReceive SocketIo, and non-ValueRefusal ClockDependency errors direct callers to RetryWithBoundedBackoff.
/// Arrange: errors covering CallDeadlineExpired, RetryBudgetExhausted, BroadcastSend, DatagramReceive, and PreEffectFailure/SettledPostEffectFailure/AmbiguousInFlightFailure ClockDependency.
/// Act: collect recovery_action() across all seven errors.
/// Assert: every error returns LocalDiscoveryRecoveryAction::RetryWithBoundedBackoff.
#[test]
fn recovery_action_selects_retry_with_bounded_backoff() {
    // Arrange
    let errors = [
        LocalDiscoveryError::from_call_deadline_expired(build_call_deadline_expired_error_params(
            CallDeadlineExpiredErrorParamsOverrides::default(),
        )),
        LocalDiscoveryError::from_retry_budget_exhausted(
            build_retry_budget_exhausted_error_params(
                RetryBudgetExhaustedErrorParamsOverrides::default(),
            ),
        ),
        build_socket_io_local_discovery_error(SocketIoErrorParamsOverrides {
            phase: Some(LocalDiscoverySocketPhase::BroadcastSend),
            ..Default::default()
        }),
        build_socket_io_local_discovery_error(SocketIoErrorParamsOverrides {
            phase: Some(LocalDiscoverySocketPhase::DatagramReceive),
            ..Default::default()
        }),
        build_clock_local_discovery_error(ClockDependencyErrorParamsOverrides {
            source: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::PreEffectFailure),
                cause: None,
            })),
            ..Default::default()
        }),
        build_clock_local_discovery_error(ClockDependencyErrorParamsOverrides {
            source: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::SettledPostEffectFailure),
                cause: None,
            })),
            ..Default::default()
        }),
        build_clock_local_discovery_error(ClockDependencyErrorParamsOverrides {
            source: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::AmbiguousInFlightFailure),
                cause: None,
            })),
            ..Default::default()
        }),
    ];

    // Act
    let actions: Vec<LocalDiscoveryRecoveryAction> = errors
        .iter()
        .map(LocalDiscoveryError::recovery_action)
        .collect();

    // Assert
    assert!(
        actions
            .into_iter()
            .all(|action| action == LocalDiscoveryRecoveryAction::RetryWithBoundedBackoff)
    );
} // recovery_action_selects_retry_with_bounded_backoff

/// Covers: SW-02@v2, XA-04@v4, BRANCH-INTO-DISCOVERY-ERROR
/// Contract: into_discovery_error moves LocalDiscoveryError unchanged into DiscoveryError attributed to DiscoveryIdentifier::Local so callers recover &LocalDiscoveryError and inner ClockError or LocalDiscoveryDeclarationError via downcasting and Error::source.
/// Arrange: a ClockDependency error wrapping SyntheticClockMemberError (code 909), a DeclarationInvariant error, and an expected outer DiscoveryError from build_discovery_error.
/// Act: convert both errors via into_discovery_error and downcast to LocalDiscoveryError, inner ClockError, SyntheticClockMemberError, and LocalDiscoveryDeclarationError.
/// Assert: outer DiscoveryError matches build_discovery_error attribution/disposition/cause_kind, downcast_member_source recovers the exact LocalDiscoveryError, and inner causes remain intact through accessors and Error::source.
#[test]
fn into_discovery_error_preserves_local_error_and_inner_causes_for_downcast() {
    // Arrange
    let synthetic = build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides {
        operation: Some(ClockOperationKind::RetryBackoffWait),
        diagnostic_code: Some(909_u32),
    });
    let clock_err = build_clock_local_discovery_error(ClockDependencyErrorParamsOverrides {
        operation: Some(ClockOperationKind::RetryBackoffWait),
        source: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
            disposition: Some(ClockDisposition::PreEffectFailure),
            cause: Some(ClockErrorCause::from_member_error(synthetic)),
        })),
    });
    let expected_clock_local =
        build_clock_local_discovery_error(ClockDependencyErrorParamsOverrides {
            operation: Some(ClockOperationKind::RetryBackoffWait),
            source: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::PreEffectFailure),
                cause: Some(ClockErrorCause::from_member_error(synthetic)),
            })),
        });
    let expected_outer_clock = build_discovery_error(DiscoveryErrorOverrides {
        disposition: Some(DiscoveryDisposition::PreEffectFailure),
        member: Some(DiscoveryIdentifier::Local),
        source: None,
    });
    let declaration_err =
        LocalDiscoveryError::from_declaration_error(build_declaration_invariant_error_params(
            DeclarationInvariantErrorParamsOverrides::default(),
        ));
    let expected_declaration_local =
        LocalDiscoveryError::from_declaration_error(build_declaration_invariant_error_params(
            DeclarationInvariantErrorParamsOverrides::default(),
        ));

    // Act
    let clock_discovery = clock_err.into_discovery_error();
    let recovered_clock_local = clock_discovery.downcast_member_source::<LocalDiscoveryError>();
    let recovered_synthetic = recovered_clock_local
        .and_then(LocalDiscoveryError::clock_error)
        .and_then(ClockError::downcast_member_source::<SyntheticClockMemberError>);
    let recovered_via_source = recovered_clock_local
        .and_then(Error::source)
        .and_then(|source| source.downcast_ref::<ClockError>())
        .and_then(ClockError::downcast_member_source::<SyntheticClockMemberError>);

    let decl_discovery = declaration_err.into_discovery_error();
    let recovered_decl_local = decl_discovery.downcast_member_source::<LocalDiscoveryError>();
    let recovered_decl_cause = recovered_decl_local
        .and_then(Error::source)
        .and_then(|source| source.downcast_ref::<LocalDiscoveryDeclarationError>());

    // Assert
    assert_eq!(clock_discovery, expected_outer_clock);
    assert_eq!(
        clock_discovery.cause_kind(),
        DiscoveryErrorCauseKind::OpaqueMemberSource
    );
    assert_eq!(clock_discovery.member(), Some(DiscoveryIdentifier::Local));
    assert_eq!(
        clock_discovery.disposition(),
        DiscoveryDisposition::PreEffectFailure
    );
    assert_eq!(recovered_clock_local, Some(&expected_clock_local));
    assert_eq!(recovered_synthetic, Some(&synthetic));
    assert_eq!(recovered_via_source, Some(&synthetic));

    assert_eq!(decl_discovery.member(), Some(DiscoveryIdentifier::Local));
    assert_eq!(
        decl_discovery.disposition(),
        DiscoveryDisposition::ValueRefusal
    );
    assert_eq!(recovered_decl_local, Some(&expected_declaration_local));
    assert_eq!(
        recovered_decl_cause,
        Some(&LocalDiscoveryDeclarationError::PlanExcludesLocalSource)
    );
} // into_discovery_error_preserves_local_error_and_inner_causes_for_downcast

/// Covers: SW-02@v2, XA-04@v4, BRANCH-ERROR-OUTER-EQUALITY
/// Contract: LocalDiscoveryError PartialEq and Eq compare boxed variants structurally and delegate ClockDependency to (operation, ClockError::eq) and DeclarationInvariant to LocalDiscoveryDeclarationError::eq.
/// Arrange: equal and unequal LocalDiscoveryError pairs across ClockDependency, DeclarationInvariant, and SocketIo.
/// Act: evaluate == and != across matching, field-differing, and cross-variant pairs.
/// Assert: matching variants compare equal, differing fields or dependency errors compare unequal, and distinct variants compare unequal.
#[test]
fn error_outer_equality_compares_variants_and_delegates_to_dependency_eq() {
    // Arrange
    let clock_a = build_clock_local_discovery_error(ClockDependencyErrorParamsOverrides::default());
    let clock_b = build_clock_local_discovery_error(ClockDependencyErrorParamsOverrides::default());
    let clock_diff_op = build_clock_local_discovery_error(ClockDependencyErrorParamsOverrides {
        operation: Some(ClockOperationKind::WallClockSample),
        source: None,
    });
    let clock_diff_disp = build_clock_local_discovery_error(ClockDependencyErrorParamsOverrides {
        operation: None,
        source: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
            disposition: Some(ClockDisposition::PreEffectFailure),
            cause: None,
        })),
    });
    let decl_a =
        LocalDiscoveryError::from_declaration_error(build_declaration_invariant_error_params(
            DeclarationInvariantErrorParamsOverrides::default(),
        ));
    let decl_b =
        LocalDiscoveryError::from_declaration_error(build_declaration_invariant_error_params(
            DeclarationInvariantErrorParamsOverrides::default(),
        ));
    let decl_diff = LocalDiscoveryError::from_declaration_error(
        build_declaration_invariant_error_params(DeclarationInvariantErrorParamsOverrides {
            source: Some(LocalDiscoveryDeclarationError::UnexpectedInnerServiceExpectation),
        }),
    );
    let socket_a = build_socket_io_local_discovery_error(SocketIoErrorParamsOverrides::default());
    let socket_b = build_socket_io_local_discovery_error(SocketIoErrorParamsOverrides::default());
    let socket_diff = build_socket_io_local_discovery_error(SocketIoErrorParamsOverrides {
        raw_os_code: Some(Some(101_i32)),
        ..Default::default()
    });

    // Act
    let clock_eq = clock_a == clock_b;
    let clock_op_ne = clock_a != clock_diff_op;
    let clock_disp_ne = clock_a != clock_diff_disp;
    let decl_eq = decl_a == decl_b;
    let decl_ne = decl_a != decl_diff;
    let socket_eq = socket_a == socket_b;
    let socket_ne = socket_a != socket_diff;
    let cross_variant_ne = clock_a != socket_a;

    // Assert
    assert!(clock_eq);
    assert!(clock_op_ne);
    assert!(clock_disp_ne);
    assert!(decl_eq);
    assert!(decl_ne);
    assert!(socket_eq);
    assert!(socket_ne);
    assert!(cross_variant_ne);
} // error_outer_equality_compares_variants_and_delegates_to_dependency_eq

/// Covers: SW-02@v2, XA-04@v4, BRANCH-ERROR-DISPLAY
/// Contract: LocalDiscoveryError::fmt renders secret-free diagnostics naming member, failure kind, disposition, recovery action, and variant-specific closed identifiers, numeric bounds, or inner Display text with zero Debug formatting.
/// Arrange: all six LocalDiscoveryError variants including SocketIo with raw_os_code Some(98) and None.
/// Act: format each variant via to_string().
/// Assert: every rendered string contains local member and zero Debug struct braces, and each variant's output includes its checked failure kind, disposition, recovery action, and variant-specific identifiers or bounds.
#[test]
fn error_display_renders_canonical_secret_free_diagnostics() {
    // Arrange
    let clock_err =
        build_clock_local_discovery_error(ClockDependencyErrorParamsOverrides::default());
    let decl_err =
        LocalDiscoveryError::from_declaration_error(build_declaration_invariant_error_params(
            DeclarationInvariantErrorParamsOverrides::default(),
        ));
    let socket_with_code = build_socket_io_local_discovery_error(SocketIoErrorParamsOverrides {
        phase: Some(LocalDiscoverySocketPhase::Bind),
        io_kind: Some(LocalDiscoverySocketErrorKind::AddressInUse),
        raw_os_code: Some(Some(98_i32)),
    });
    let socket_no_code = build_socket_io_local_discovery_error(SocketIoErrorParamsOverrides {
        phase: Some(LocalDiscoverySocketPhase::DatagramReceive),
        io_kind: Some(LocalDiscoverySocketErrorKind::TimedOut),
        raw_os_code: Some(None),
    });
    let deadline_err = build_local_discovery_error(LocalDiscoveryErrorOverrides {
        call_deadline_expired: Some(build_call_deadline_expired_error_params(
            CallDeadlineExpiredErrorParamsOverrides {
                deadline_millis: Some(4_500_u64),
                attempts_completed: Some(3_u8),
            },
        )),
        ..Default::default()
    });
    let datagram_err = build_local_discovery_error(LocalDiscoveryErrorOverrides {
        malformed_peer_datagram: Some(build_malformed_peer_datagram_error_params(
            MalformedPeerDatagramErrorParamsOverrides {
                datagram_byte_length: Some(256_usize),
            },
        )),
        ..Default::default()
    });
    let retry_err = build_local_discovery_error(LocalDiscoveryErrorOverrides {
        retry_budget_exhausted: Some(build_retry_budget_exhausted_error_params(
            RetryBudgetExhaustedErrorParamsOverrides {
                max_retry_attempts: Some(5_u8),
                deadline_millis: Some(9_000_u64),
            },
        )),
        ..Default::default()
    });

    // Act
    let clock_msg = clock_err.to_string();
    let decl_msg = decl_err.to_string();
    let socket_code_msg = socket_with_code.to_string();
    let socket_none_msg = socket_no_code.to_string();
    let deadline_msg = deadline_err.to_string();
    let datagram_msg = datagram_err.to_string();
    let retry_msg = retry_err.to_string();

    // Assert
    for rendered in [
        &clock_msg,
        &decl_msg,
        &socket_code_msg,
        &socket_none_msg,
        &deadline_msg,
        &datagram_msg,
        &retry_msg,
    ] {
        assert!(rendered.contains("local"));
        assert!(!rendered.contains('{'));
    }
    assert!(clock_msg.contains("clock_dependency"));
    assert!(clock_msg.contains("value_refusal"));
    assert!(clock_msg.contains("check_clock_or_declaration_config"));
    assert!(clock_msg.contains("retry_backoff_wait"));

    assert!(decl_msg.contains("declaration_invariant"));
    assert!(decl_msg.contains("value_refusal"));
    assert!(decl_msg.contains("check_clock_or_declaration_config"));

    assert!(socket_code_msg.contains("socket_io"));
    assert!(socket_code_msg.contains("pre_effect_failure"));
    assert!(socket_code_msg.contains("inspect_local_network_interface"));
    assert!(socket_code_msg.contains("bind"));
    assert!(socket_code_msg.contains("address_in_use"));
    assert!(socket_code_msg.contains("98"));

    assert!(socket_none_msg.contains("datagram_receive"));
    assert!(socket_none_msg.contains("timed_out"));
    assert!(socket_none_msg.contains("retry_with_bounded_backoff"));

    assert!(deadline_msg.contains("call_deadline_expired"));
    assert!(deadline_msg.contains("4500"));
    assert!(deadline_msg.contains("3"));

    assert!(datagram_msg.contains("malformed_peer_datagram"));
    assert!(datagram_msg.contains("isolate_malformed_lan_source"));
    assert!(datagram_msg.contains("256"));

    assert!(retry_msg.contains("retry_budget_exhausted"));
    assert!(retry_msg.contains("5"));
    assert!(retry_msg.contains("9000"));
} // error_display_renders_canonical_secret_free_diagnostics

/// Covers: XA-04@v4, BRANCH-ERROR-SOURCE-DEPENDENCY, BRANCH-ERROR-SOURCE-LEAF-NONE
/// Contract: std::error::Error::source exposes inner ClockError or LocalDiscoveryDeclarationError unchanged on dependency variants and returns None on all four leaf variants.
/// Arrange: all six LocalDiscoveryError variants.
/// Act: inspect std::error::Error::source() on each variant and downcast dependency sources.
/// Assert: ClockDependency downcasts to ClockError, DeclarationInvariant downcasts to LocalDiscoveryDeclarationError, and SocketIo, CallDeadlineExpired, MalformedPeerDatagram, and RetryBudgetExhausted return None.
#[test]
fn error_source_exposes_dependency_causes_and_none_on_leaf_variants() {
    // Arrange
    let clock_err =
        build_clock_local_discovery_error(ClockDependencyErrorParamsOverrides::default());
    let expected_clock = build_clock_error(ClockErrorConstructorParamsOverrides::default());
    let decl_err =
        LocalDiscoveryError::from_declaration_error(build_declaration_invariant_error_params(
            DeclarationInvariantErrorParamsOverrides::default(),
        ));
    let socket_err = build_socket_io_local_discovery_error(SocketIoErrorParamsOverrides::default());
    let deadline_err = LocalDiscoveryError::from_call_deadline_expired(
        build_call_deadline_expired_error_params(CallDeadlineExpiredErrorParamsOverrides::default()),
    );
    let datagram_err = LocalDiscoveryError::from_malformed_peer_datagram(
        build_malformed_peer_datagram_error_params(
            MalformedPeerDatagramErrorParamsOverrides::default(),
        ),
    );
    let retry_err = LocalDiscoveryError::from_retry_budget_exhausted(
        build_retry_budget_exhausted_error_params(
            RetryBudgetExhaustedErrorParamsOverrides::default(),
        ),
    );

    // Act
    let clock_source = clock_err
        .source()
        .and_then(|source| source.downcast_ref::<ClockError>());
    let decl_source = decl_err
        .source()
        .and_then(|source| source.downcast_ref::<LocalDiscoveryDeclarationError>());
    let leaf_sources = [
        socket_err.source().is_none(),
        deadline_err.source().is_none(),
        datagram_err.source().is_none(),
        retry_err.source().is_none(),
    ];

    // Assert
    assert_eq!(clock_source, Some(&expected_clock));
    assert_eq!(
        decl_source,
        Some(&LocalDiscoveryDeclarationError::PlanExcludesLocalSource)
    );
    assert_eq!(leaf_sources, [true, true, true, true]);
} // error_source_exposes_dependency_causes_and_none_on_leaf_variants
