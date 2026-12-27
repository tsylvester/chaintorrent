//! Unit tests covering `DhtDiscoveryError::recovery_action`, `into_discovery_error`,
//! structural outer `PartialEq`/`Eq`, and secret-free `Display` for [`super`].

use std::error::Error;

use clock_port::declaration::ClockOperationKind;
use clock_port::error::{
    ClockDisposition, ClockErrorCause, ClockErrorConstructorParamsOverrides,
    SyntheticClockMemberError, SyntheticClockMemberErrorOverrides, build_clock_error,
    build_synthetic_clock_member_error,
};
use discovery_port::declaration::DiscoveryIdentifier;
use discovery_port::error::{DiscoveryDisposition, DiscoveryErrorOverrides, build_discovery_error};

use crate::declaration::DhtDiscoveryDeclarationError;

use super::{
    DhtBootstrapUnreachableErrorParamsOverrides, DhtCallDeadlineExpiredErrorParamsOverrides,
    DhtClockDependencyErrorParamsOverrides, DhtDeclarationInvariantErrorParamsOverrides,
    DhtDiscoveryError, DhtDiscoveryFailureKind, DhtDiscoveryRecoveryAction,
    DhtKrpcProtocolRefusalErrorParamsOverrides, DhtKrpcRefusalReason,
    DhtRetryBudgetExhaustedErrorParamsOverrides, DhtSocketErrorKind, DhtSocketPhase,
    DhtUdpSocketIoErrorParamsOverrides, build_clock_dht_discovery_error,
    build_dht_bootstrap_unreachable_error_params, build_dht_call_deadline_expired_error_params,
    build_dht_declaration_invariant_error_params, build_dht_krpc_protocol_refusal_error_params,
    build_dht_retry_budget_exhausted_error_params, build_udp_socket_io_dht_discovery_error,
};

/// Covers: XA-04@v4, BRANCH-RECOVERY-CLOCK-OR-DECLARATION
/// Contract: DeclarationInvariant and ClockDependency with ClockDisposition::ValueRefusal map to CheckClockOrDeclarationConfig.
/// Arrange: one DeclarationInvariant error and one ValueRefusal ClockDependency error.
/// Act: evaluate recovery_action() on both errors.
/// Assert: both return DhtDiscoveryRecoveryAction::CheckClockOrDeclarationConfig.
#[test]
fn recovery_action_maps_clock_and_declaration_config_cases() {
    // Arrange
    let declaration_err =
        DhtDiscoveryError::from_declaration_error(build_dht_declaration_invariant_error_params(
            DhtDeclarationInvariantErrorParamsOverrides::default(),
        ));
    let clock_refusal_err =
        build_clock_dht_discovery_error(DhtClockDependencyErrorParamsOverrides {
            operation: Some(ClockOperationKind::WallClockSample),
            source: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::ValueRefusal),
                cause: None,
            })),
        });

    // Act
    let decl_action = declaration_err.recovery_action();
    let clock_action = clock_refusal_err.recovery_action();

    // Assert
    assert_eq!(
        decl_action,
        DhtDiscoveryRecoveryAction::CheckClockOrDeclarationConfig
    );
    assert_eq!(
        clock_action,
        DhtDiscoveryRecoveryAction::CheckClockOrDeclarationConfig
    );
} // recovery_action_maps_clock_and_declaration_config_cases

/// Covers: SW-02@v2, XA-04@v4, BRANCH-RECOVERY-INSPECT-UDP-BIND, BRANCH-RECOVERY-VERIFY-BOOTSTRAP, BRANCH-RECOVERY-ISOLATE-MALFORMED-PEER
/// Contract: UdpSocketIo on Bind maps to InspectUdpBindScope, BootstrapUnreachable maps to VerifyBootstrapEndpoints, and KrpcProtocolRefusal maps to IsolateMalformedDhtPeer.
/// Arrange: UdpSocketIo(Bind), BootstrapUnreachable, and KrpcProtocolRefusal errors built via mock builders.
/// Act: evaluate recovery_action() on all three errors.
/// Assert: actions equal InspectUdpBindScope, VerifyBootstrapEndpoints, and IsolateMalformedDhtPeer respectively.
#[test]
fn recovery_action_maps_udp_bind_bootstrap_and_malformed_peer() {
    // Arrange
    let udp_bind = build_udp_socket_io_dht_discovery_error(DhtUdpSocketIoErrorParamsOverrides {
        phase: Some(DhtSocketPhase::Bind),
        io_kind: Some(DhtSocketErrorKind::PermissionDenied),
        raw_os_code: None,
    });
    let bootstrap = DhtDiscoveryError::from_bootstrap_unreachable(
        build_dht_bootstrap_unreachable_error_params(
            DhtBootstrapUnreachableErrorParamsOverrides::default(),
        ),
    );
    let krpc = DhtDiscoveryError::from_krpc_protocol_refusal(
        build_dht_krpc_protocol_refusal_error_params(
            DhtKrpcProtocolRefusalErrorParamsOverrides::default(),
        ),
    );

    // Act
    let actions = [
        udp_bind.recovery_action(),
        bootstrap.recovery_action(),
        krpc.recovery_action(),
    ];

    // Assert
    assert_eq!(
        actions,
        [
            DhtDiscoveryRecoveryAction::InspectUdpBindScope,
            DhtDiscoveryRecoveryAction::VerifyBootstrapEndpoints,
            DhtDiscoveryRecoveryAction::IsolateMalformedDhtPeer,
        ]
    );
} // recovery_action_maps_udp_bind_bootstrap_and_malformed_peer

/// Covers: SW-02@v2, XA-04@v4, BRANCH-RECOVERY-RETRY-BOUNDED-BACKOFF
/// Contract: CallDeadlineExpired, RetryBudgetExhausted, UdpSocketIo on QuerySend/ResponseReceive, and ClockDependency with non-ValueRefusal dispositions map to RetryWithBoundedBackoff.
/// Arrange: seven errors covering CallDeadlineExpired, RetryBudgetExhausted, UdpSocketIo(QuerySend), UdpSocketIo(ResponseReceive), and ClockDependency with PreEffectFailure, SettledPostEffectFailure, and AmbiguousInFlightFailure.
/// Act: evaluate recovery_action() on each error.
/// Assert: all seven return DhtDiscoveryRecoveryAction::RetryWithBoundedBackoff.
#[test]
fn recovery_action_maps_bounded_backoff_cases() {
    // Arrange
    let errors = [
        DhtDiscoveryError::from_call_deadline_expired(
            build_dht_call_deadline_expired_error_params(
                DhtCallDeadlineExpiredErrorParamsOverrides::default(),
            ),
        ),
        DhtDiscoveryError::from_retry_budget_exhausted(
            build_dht_retry_budget_exhausted_error_params(
                DhtRetryBudgetExhaustedErrorParamsOverrides::default(),
            ),
        ),
        build_udp_socket_io_dht_discovery_error(DhtUdpSocketIoErrorParamsOverrides {
            phase: Some(DhtSocketPhase::QuerySend),
            io_kind: None,
            raw_os_code: None,
        }),
        build_udp_socket_io_dht_discovery_error(DhtUdpSocketIoErrorParamsOverrides {
            phase: Some(DhtSocketPhase::ResponseReceive),
            io_kind: None,
            raw_os_code: None,
        }),
        build_clock_dht_discovery_error(DhtClockDependencyErrorParamsOverrides {
            operation: None,
            source: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::PreEffectFailure),
                cause: None,
            })),
        }),
        build_clock_dht_discovery_error(DhtClockDependencyErrorParamsOverrides {
            operation: None,
            source: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::SettledPostEffectFailure),
                cause: None,
            })),
        }),
        build_clock_dht_discovery_error(DhtClockDependencyErrorParamsOverrides {
            operation: None,
            source: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::AmbiguousInFlightFailure),
                cause: None,
            })),
        }),
    ];

    // Act
    let actions: Vec<DhtDiscoveryRecoveryAction> = errors
        .iter()
        .map(DhtDiscoveryError::recovery_action)
        .collect();

    // Assert
    assert_eq!(
        actions,
        vec![DhtDiscoveryRecoveryAction::RetryWithBoundedBackoff; 7]
    );
} // recovery_action_maps_bounded_backoff_cases

/// Covers: SW-02@v2, XA-04@v4, BRANCH-INTO-DISCOVERY-ERROR, BRANCH-ERROR-SOURCE-DEPENDENCY, BRANCH-ERROR-SOURCE-LEAF-NONE
/// Contract: into_discovery_error attributes DiscoveryError to DiscoveryIdentifier::Dht with matching disposition, matches outer DiscoveryError equality, and preserves &DhtDiscoveryError plus inner ClockError and DhtDiscoveryDeclarationError downcasting.
/// Arrange: a ClockDependency error carrying SyntheticClockMemberError(RetryBackoffWait, 909), a DeclarationInvariant error, and a leaf UdpSocketIo error, plus expected outer DiscoveryError fixtures from discovery_port::error.
/// Act: convert each DhtDiscoveryError via into_discovery_error and downcast member and nested sources.
/// Assert: every outer DiscoveryError equals its expected DiscoveryError, downcasts to &DhtDiscoveryError, preserves nested ClockError/SyntheticClockMemberError and DhtDiscoveryDeclarationError causes, and reports None source on the leaf UDP error.
#[test]
fn into_discovery_error_preserves_member_attribution_and_nested_causes() {
    // Arrange
    let synthetic_clock_member =
        build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides {
            operation: Some(ClockOperationKind::RetryBackoffWait),
            diagnostic_code: Some(909_u32),
        });
    let clock_err = build_clock_dht_discovery_error(DhtClockDependencyErrorParamsOverrides {
        operation: Some(ClockOperationKind::RetryBackoffWait),
        source: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
            disposition: Some(ClockDisposition::PreEffectFailure),
            cause: Some(ClockErrorCause::from_member_error(synthetic_clock_member)),
        })),
    });
    let expected_clock_family = build_discovery_error(DiscoveryErrorOverrides {
        disposition: Some(DiscoveryDisposition::PreEffectFailure),
        member: Some(DiscoveryIdentifier::Dht),
        source: None,
    });

    let decl_inner = DhtDiscoveryDeclarationError::PlanExcludesDhtSource;
    let decl_err = DhtDiscoveryError::from_declaration_error(
        build_dht_declaration_invariant_error_params(DhtDeclarationInvariantErrorParamsOverrides {
            source: Some(decl_inner.clone()),
        }),
    );
    let expected_decl_family = build_discovery_error(DiscoveryErrorOverrides {
        disposition: Some(DiscoveryDisposition::ValueRefusal),
        member: Some(DiscoveryIdentifier::Dht),
        source: None,
    });

    let udp_err = build_udp_socket_io_dht_discovery_error(DhtUdpSocketIoErrorParamsOverrides {
        phase: Some(DhtSocketPhase::QuerySend),
        io_kind: Some(DhtSocketErrorKind::Interrupted),
        raw_os_code: Some(Some(4)),
    });
    let expected_udp_family = build_discovery_error(DiscoveryErrorOverrides {
        disposition: Some(DiscoveryDisposition::PreEffectFailure),
        member: Some(DiscoveryIdentifier::Dht),
        source: None,
    });

    // Act
    let clock_family = clock_err.into_discovery_error();
    let decl_family = decl_err.into_discovery_error();
    let udp_family = udp_err.into_discovery_error();

    let recovered_clock_dht = clock_family.downcast_member_source::<DhtDiscoveryError>();
    let recovered_clock_leaf = recovered_clock_dht
        .and_then(DhtDiscoveryError::clock_error)
        .and_then(|err| err.downcast_member_source::<SyntheticClockMemberError>());
    let recovered_decl_dht = decl_family.downcast_member_source::<DhtDiscoveryError>();
    let recovered_udp_dht = udp_family.downcast_member_source::<DhtDiscoveryError>();

    // Assert
    assert_eq!(clock_family, expected_clock_family);
    assert_eq!(clock_family.member(), Some(DiscoveryIdentifier::Dht));
    assert_eq!(
        recovered_clock_dht.map(DhtDiscoveryError::kind),
        Some(DhtDiscoveryFailureKind::ClockDependency)
    );
    assert_eq!(recovered_clock_leaf, Some(&synthetic_clock_member));
    assert!(
        recovered_clock_dht
            .and_then(Error::source)
            .and_then(|src| src.downcast_ref::<clock_port::error::ClockError>())
            .is_some()
    );

    assert_eq!(decl_family, expected_decl_family);
    assert_eq!(
        recovered_decl_dht.and_then(DhtDiscoveryError::declaration_error),
        Some(&decl_inner)
    );

    assert_eq!(udp_family, expected_udp_family);
    assert_eq!(
        recovered_udp_dht.and_then(DhtDiscoveryError::raw_os_code),
        Some(4)
    );
    assert!(recovered_udp_dht.and_then(Error::source).is_none());
} // into_discovery_error_preserves_member_attribution_and_nested_causes

/// Covers: SW-02@v2, XA-04@v4, BRANCH-ERROR-OUTER-EQUALITY
/// Contract: PartialEq/Eq on DhtDiscoveryError compares boxed representations structurally, delegating ClockDependency to ClockError::eq and DeclarationInvariant to DhtDiscoveryDeclarationError::eq.
/// Arrange: matching and field-divergent pairs across ClockDependency, DeclarationInvariant, UdpSocketIo, KrpcProtocolRefusal, BootstrapUnreachable, CallDeadlineExpired, and RetryBudgetExhausted.
/// Act: compare equal pairs, divergent same-variant pairs, and cross-variant pairs with == and !=.
/// Assert: matching pairs compare equal while every field-divergent and cross-variant pair compares unequal.
#[test]
fn outer_equality_compares_all_variants_structurally() {
    // Arrange
    let clock_a =
        build_clock_dht_discovery_error(DhtClockDependencyErrorParamsOverrides::default());
    let clock_b =
        build_clock_dht_discovery_error(DhtClockDependencyErrorParamsOverrides::default());
    let clock_diff_op = build_clock_dht_discovery_error(DhtClockDependencyErrorParamsOverrides {
        operation: Some(ClockOperationKind::MonotonicSample),
        source: None,
    });
    let clock_diff_source =
        build_clock_dht_discovery_error(DhtClockDependencyErrorParamsOverrides {
            operation: None,
            source: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::PreEffectFailure),
                cause: None,
            })),
        });

    let decl_a =
        DhtDiscoveryError::from_declaration_error(build_dht_declaration_invariant_error_params(
            DhtDeclarationInvariantErrorParamsOverrides::default(),
        ));
    let decl_b =
        DhtDiscoveryError::from_declaration_error(build_dht_declaration_invariant_error_params(
            DhtDeclarationInvariantErrorParamsOverrides::default(),
        ));
    let decl_diff = DhtDiscoveryError::from_declaration_error(
        build_dht_declaration_invariant_error_params(DhtDeclarationInvariantErrorParamsOverrides {
            source: Some(DhtDiscoveryDeclarationError::UnexpectedInnerServiceExpectation),
        }),
    );

    let udp_a =
        build_udp_socket_io_dht_discovery_error(DhtUdpSocketIoErrorParamsOverrides::default());
    let udp_b =
        build_udp_socket_io_dht_discovery_error(DhtUdpSocketIoErrorParamsOverrides::default());
    let udp_diff = build_udp_socket_io_dht_discovery_error(DhtUdpSocketIoErrorParamsOverrides {
        phase: None,
        io_kind: None,
        raw_os_code: Some(Some(13)),
    });

    let krpc_a = DhtDiscoveryError::from_krpc_protocol_refusal(
        build_dht_krpc_protocol_refusal_error_params(
            DhtKrpcProtocolRefusalErrorParamsOverrides::default(),
        ),
    );
    let krpc_b = DhtDiscoveryError::from_krpc_protocol_refusal(
        build_dht_krpc_protocol_refusal_error_params(
            DhtKrpcProtocolRefusalErrorParamsOverrides::default(),
        ),
    );
    let krpc_diff = DhtDiscoveryError::from_krpc_protocol_refusal(
        build_dht_krpc_protocol_refusal_error_params(DhtKrpcProtocolRefusalErrorParamsOverrides {
            reason: Some(DhtKrpcRefusalReason::OversizedDatagram),
            datagram_byte_length: None,
        }),
    );

    let boot_a = DhtDiscoveryError::from_bootstrap_unreachable(
        build_dht_bootstrap_unreachable_error_params(
            DhtBootstrapUnreachableErrorParamsOverrides::default(),
        ),
    );
    let boot_b = DhtDiscoveryError::from_bootstrap_unreachable(
        build_dht_bootstrap_unreachable_error_params(
            DhtBootstrapUnreachableErrorParamsOverrides::default(),
        ),
    );
    let boot_diff = DhtDiscoveryError::from_bootstrap_unreachable(
        build_dht_bootstrap_unreachable_error_params(DhtBootstrapUnreachableErrorParamsOverrides {
            attempted_bootstrap_nodes: Some(9),
            deadline_millis: None,
        }),
    );

    let deadline_a = DhtDiscoveryError::from_call_deadline_expired(
        build_dht_call_deadline_expired_error_params(
            DhtCallDeadlineExpiredErrorParamsOverrides::default(),
        ),
    );
    let deadline_b = DhtDiscoveryError::from_call_deadline_expired(
        build_dht_call_deadline_expired_error_params(
            DhtCallDeadlineExpiredErrorParamsOverrides::default(),
        ),
    );
    let deadline_diff = DhtDiscoveryError::from_call_deadline_expired(
        build_dht_call_deadline_expired_error_params(DhtCallDeadlineExpiredErrorParamsOverrides {
            deadline_millis: None,
            attempts_completed: Some(7),
        }),
    );

    let retry_a = DhtDiscoveryError::from_retry_budget_exhausted(
        build_dht_retry_budget_exhausted_error_params(
            DhtRetryBudgetExhaustedErrorParamsOverrides::default(),
        ),
    );
    let retry_b = DhtDiscoveryError::from_retry_budget_exhausted(
        build_dht_retry_budget_exhausted_error_params(
            DhtRetryBudgetExhaustedErrorParamsOverrides::default(),
        ),
    );
    let retry_diff = DhtDiscoveryError::from_retry_budget_exhausted(
        build_dht_retry_budget_exhausted_error_params(
            DhtRetryBudgetExhaustedErrorParamsOverrides {
                max_retry_attempts: Some(8),
                deadline_millis: None,
            },
        ),
    );

    // Act
    let same_checks = [
        clock_a == clock_b,
        decl_a == decl_b,
        udp_a == udp_b,
        krpc_a == krpc_b,
        boot_a == boot_b,
        deadline_a == deadline_b,
        retry_a == retry_b,
    ];
    let diff_checks = [
        clock_a != clock_diff_op,
        clock_a != clock_diff_source,
        decl_a != decl_diff,
        udp_a != udp_diff,
        krpc_a != krpc_diff,
        boot_a != boot_diff,
        deadline_a != deadline_diff,
        retry_a != retry_diff,
        clock_a != decl_a,
        udp_a != krpc_a,
        boot_a != deadline_a,
        deadline_a != retry_a,
    ];

    // Assert
    assert!(same_checks.into_iter().all(|equal| equal));
    assert!(diff_checks.into_iter().all(|not_equal| not_equal));
} // outer_equality_compares_all_variants_structurally

/// Covers: XA-04@v4, BRANCH-ERROR-DISPLAY
/// Contract: Display on every DhtDiscoveryError variant renders dht, kind().name(), disposition().name(), recovery_action().name(), and variant-specific closed names or numeric bounds without Debug braces.
/// Arrange: all seven DhtDiscoveryError variants including UdpSocketIo with Some(raw_os_code) and None raw_os_code.
/// Act: format each variant via Display::fmt (to_string).
/// Assert: every formatted message contains dht, its kind, disposition, recovery_action, and variant-specific metadata, and contains no Debug braces.
#[test]
fn display_renders_secret_free_canonical_diagnostics_for_all_variants() {
    // Arrange
    let cases = [
        (
            build_clock_dht_discovery_error(DhtClockDependencyErrorParamsOverrides {
                operation: Some(ClockOperationKind::RetryBackoffWait),
                source: None,
            }),
            vec!["retry_backoff_wait", "clock error"],
        ),
        (
            DhtDiscoveryError::from_declaration_error(
                build_dht_declaration_invariant_error_params(
                    DhtDeclarationInvariantErrorParamsOverrides::default(),
                ),
            ),
            vec!["Dht"],
        ),
        (
            build_udp_socket_io_dht_discovery_error(DhtUdpSocketIoErrorParamsOverrides {
                phase: Some(DhtSocketPhase::Bind),
                io_kind: Some(DhtSocketErrorKind::AddressInUse),
                raw_os_code: Some(Some(98)),
            }),
            vec!["bind", "address_in_use", "98"],
        ),
        (
            build_udp_socket_io_dht_discovery_error(DhtUdpSocketIoErrorParamsOverrides {
                phase: Some(DhtSocketPhase::QuerySend),
                io_kind: Some(DhtSocketErrorKind::TimedOut),
                raw_os_code: Some(None),
            }),
            vec!["query_send", "timed_out"],
        ),
        (
            DhtDiscoveryError::from_krpc_protocol_refusal(
                build_dht_krpc_protocol_refusal_error_params(
                    DhtKrpcProtocolRefusalErrorParamsOverrides {
                        reason: Some(DhtKrpcRefusalReason::InvalidCompactPeerPayload),
                        datagram_byte_length: Some(256),
                    },
                ),
            ),
            vec!["invalid_compact_peer_payload", "256"],
        ),
        (
            DhtDiscoveryError::from_bootstrap_unreachable(
                build_dht_bootstrap_unreachable_error_params(
                    DhtBootstrapUnreachableErrorParamsOverrides {
                        attempted_bootstrap_nodes: Some(6),
                        deadline_millis: Some(4_000),
                    },
                ),
            ),
            vec!["6", "4000"],
        ),
        (
            DhtDiscoveryError::from_call_deadline_expired(
                build_dht_call_deadline_expired_error_params(
                    DhtCallDeadlineExpiredErrorParamsOverrides {
                        deadline_millis: Some(8_000),
                        attempts_completed: Some(4),
                    },
                ),
            ),
            vec!["8000", "4"],
        ),
        (
            DhtDiscoveryError::from_retry_budget_exhausted(
                build_dht_retry_budget_exhausted_error_params(
                    DhtRetryBudgetExhaustedErrorParamsOverrides {
                        max_retry_attempts: Some(5),
                        deadline_millis: Some(12_000),
                    },
                ),
            ),
            vec!["5", "12000"],
        ),
    ];

    // Act
    let rendered_cases: Vec<_> = cases
        .into_iter()
        .map(|(err, extra_tokens)| {
            let text = err.to_string();
            (
                text,
                err.kind().name(),
                err.disposition().name(),
                err.recovery_action().name(),
                extra_tokens,
            )
        })
        .collect();

    // Assert
    for (text, kind_name, disp_name, recovery_name, extra_tokens) in rendered_cases {
        assert!(text.contains(DiscoveryIdentifier::Dht.name()));
        assert!(text.contains(kind_name));
        assert!(text.contains(disp_name));
        assert!(text.contains(recovery_name));
        assert!(!text.contains('{'));
        assert!(!text.contains('}'));
        for token in extra_tokens {
            assert!(text.contains(token));
        }
    }
} // display_renders_secret_free_canonical_diagnostics_for_all_variants
