//! Unit tests covering closed error identifiers, canonical ordering, `std::io::ErrorKind`
//! classification, total constructors, read-only accessors, `Error::source`, and
//! `DiscoveryDisposition` projection for [`super`].

use std::collections::BTreeSet;
use std::error::Error;
use std::io::ErrorKind;

use clock_port::declaration::ClockOperationKind;
use clock_port::error::{
    ClockDisposition, ClockErrorCause, ClockErrorConstructorParamsOverrides,
    SyntheticClockMemberError, SyntheticClockMemberErrorOverrides, build_clock_error,
    build_synthetic_clock_member_error,
};
use discovery_port::declaration::DiscoveryIdentifier;
use discovery_port::error::DiscoveryDisposition;

use crate::declaration::DhtDiscoveryDeclarationError;

use super::{
    DhtBootstrapUnreachableErrorParamsOverrides, DhtCallDeadlineExpiredErrorParamsOverrides,
    DhtClockDependencyErrorParamsOverrides, DhtDeclarationInvariantErrorParamsOverrides,
    DhtDiscoveryError, DhtDiscoveryFailureKind, DhtDiscoveryRecoveryAction,
    DhtKrpcProtocolRefusalErrorParamsOverrides, DhtKrpcRefusalReason,
    DhtRetryBudgetExhaustedErrorParamsOverrides, DhtSocketErrorKind, DhtSocketPhase,
    DhtUdpSocketIoErrorParamsOverrides, build_dht_bootstrap_unreachable_error_params,
    build_dht_call_deadline_expired_error_params, build_dht_clock_dependency_error_params,
    build_dht_declaration_invariant_error_params, build_dht_krpc_protocol_refusal_error_params,
    build_dht_retry_budget_exhausted_error_params, build_dht_udp_socket_io_error_params,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: SW-02@v2, XA-04@v4, BRANCH-IDENTIFIER-SPELLING, BRANCH-CLOSED-SET-ORDER
/// Contract: every closed error identifier enum maps all variants to distinct lowercase snake-case spellings and derives strictly ascending Ord matching ALL.
/// Arrange: ALL slices for DhtDiscoveryFailureKind, DhtSocketPhase, DhtSocketErrorKind, DhtKrpcRefusalReason, and DhtDiscoveryRecoveryAction.
/// Act: project name() across each ALL slice and collect each reversed ALL slice into a BTreeSet.
/// Assert: every spelling list matches the exact specification table with unique entries and every BTreeSet reproduces its ALL slice.
#[test]
fn closed_identifiers_spellings_and_strict_ascending_order() {
    // Arrange
    let failure_kinds = DhtDiscoveryFailureKind::ALL;
    let socket_phases = DhtSocketPhase::ALL;
    let socket_error_kinds = DhtSocketErrorKind::ALL;
    let krpc_reasons = DhtKrpcRefusalReason::ALL;
    let recovery_actions = DhtDiscoveryRecoveryAction::ALL;

    // Act
    let failure_names: Vec<&'static str> = failure_kinds
        .into_iter()
        .map(DhtDiscoveryFailureKind::name)
        .collect();
    let phase_names: Vec<&'static str> = socket_phases
        .into_iter()
        .map(DhtSocketPhase::name)
        .collect();
    let io_kind_names: Vec<&'static str> = socket_error_kinds
        .into_iter()
        .map(DhtSocketErrorKind::name)
        .collect();
    let krpc_names: Vec<&'static str> = krpc_reasons
        .into_iter()
        .map(DhtKrpcRefusalReason::name)
        .collect();
    let recovery_names: Vec<&'static str> = recovery_actions
        .into_iter()
        .map(DhtDiscoveryRecoveryAction::name)
        .collect();

    let ordered_failures: Vec<_> = failure_kinds
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_phases: Vec<_> = socket_phases
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_io_kinds: Vec<_> = socket_error_kinds
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_krpc: Vec<_> = krpc_reasons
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
    assert_eq!(
        failure_names,
        vec![
            "clock_dependency",
            "declaration_invariant",
            "udp_socket_io",
            "krpc_protocol_refusal",
            "bootstrap_unreachable",
            "call_deadline_expired",
            "retry_budget_exhausted",
        ]
    );
    assert_eq!(phase_names, vec!["bind", "query_send", "response_receive"]);
    assert_eq!(
        io_kind_names,
        vec![
            "permission_denied",
            "address_in_use",
            "address_not_available",
            "network_unreachable",
            "timed_out",
            "interrupted",
            "other_io",
        ]
    );
    assert_eq!(
        krpc_names,
        vec![
            "oversized_datagram",
            "malformed_bencode",
            "unexpected_transaction_id",
            "invalid_compact_peer_payload",
        ]
    );
    assert_eq!(
        recovery_names,
        vec![
            "retry_with_bounded_backoff",
            "inspect_udp_bind_scope",
            "verify_bootstrap_endpoints",
            "isolate_malformed_dht_peer",
            "check_clock_or_declaration_config",
        ]
    );
    assert_eq!(ordered_failures, failure_kinds);
    assert_eq!(ordered_phases, socket_phases);
    assert_eq!(ordered_io_kinds, socket_error_kinds);
    assert_eq!(ordered_krpc, krpc_reasons);
    assert_eq!(ordered_recovery, recovery_actions);
} // closed_identifiers_spellings_and_strict_ascending_order

/// Covers: SW-02@v2, XA-04@v4, BRANCH-SOCKET-IO-KIND-MAPPED
/// Contract: DhtSocketErrorKind::from_io_error_kind maps all six recognized UDP socket std::io::ErrorKind variants to their matching closed variants.
/// Arrange: the six recognized std::io::ErrorKind variants paired with their expected DhtSocketErrorKind variants.
/// Act: invoke DhtSocketErrorKind::from_io_error_kind for each recognized variant.
/// Assert: every mapped result equals its expected closed DhtSocketErrorKind variant.
#[test]
fn socket_error_kind_maps_recognized_io_kinds() {
    // Arrange
    let cases = [
        (
            ErrorKind::PermissionDenied,
            DhtSocketErrorKind::PermissionDenied,
        ),
        (ErrorKind::AddrInUse, DhtSocketErrorKind::AddressInUse),
        (
            ErrorKind::AddrNotAvailable,
            DhtSocketErrorKind::AddressNotAvailable,
        ),
        (
            ErrorKind::NetworkUnreachable,
            DhtSocketErrorKind::NetworkUnreachable,
        ),
        (ErrorKind::TimedOut, DhtSocketErrorKind::TimedOut),
        (ErrorKind::Interrupted, DhtSocketErrorKind::Interrupted),
    ];

    // Act
    let actual: Vec<DhtSocketErrorKind> = cases
        .into_iter()
        .map(|(io_kind, _)| DhtSocketErrorKind::from_io_error_kind(io_kind))
        .collect();

    // Assert
    let expected: Vec<DhtSocketErrorKind> = cases.into_iter().map(|(_, kind)| kind).collect();
    assert_eq!(actual, expected);
} // socket_error_kind_maps_recognized_io_kinds

/// Covers: SW-02@v2, XA-04@v4, BRANCH-SOCKET-IO-KIND-OTHER
/// Contract: DhtSocketErrorKind::from_io_error_kind maps unrecognized or platform-specific std::io::ErrorKind variants to OtherIo.
/// Arrange: four unrecognized std::io::ErrorKind variants (NotFound, BrokenPipe, WouldBlock, Other).
/// Act: invoke DhtSocketErrorKind::from_io_error_kind on each variant.
/// Assert: every call returns DhtSocketErrorKind::OtherIo.
#[test]
fn socket_error_kind_maps_unrecognized_io_kinds_to_other_io() {
    // Arrange
    let unrecognized = [
        ErrorKind::NotFound,
        ErrorKind::BrokenPipe,
        ErrorKind::WouldBlock,
        ErrorKind::Other,
    ];

    // Act
    let mapped: Vec<DhtSocketErrorKind> = unrecognized
        .into_iter()
        .map(DhtSocketErrorKind::from_io_error_kind)
        .collect();

    // Assert
    assert_eq!(mapped, vec![DhtSocketErrorKind::OtherIo; 4]);
} // socket_error_kind_maps_unrecognized_io_kinds_to_other_io

/// Covers: SW-02@v2, XA-04@v4, BRANCH-ERROR-FROM-CLOCK, BRANCH-ERROR-SOURCE-DEPENDENCY
/// Contract: DhtDiscoveryError::from_clock_error constructs a pointer-sized Send+Sync+'static error preserving operation and uniquely owned ClockError unchanged across accessors and Error::source.
/// Arrange: DhtClockDependencyErrorParams built with MonotonicSample and a PreEffectFailure ClockError wrapping SyntheticClockMemberError(MonotonicSample, 707).
/// Act: construct DhtDiscoveryError via from_clock_error and inspect size, thread-safety, accessors, and std::error::Error::source.
/// Assert: size equals usize, member is Dht, kind is ClockDependency, clock_operation is Some(MonotonicSample), clock_error and Error::source recover the exact ClockError and inner SyntheticClockMemberError, and all other accessors return None.
#[test]
fn from_clock_error_preserves_operation_and_clock_error_cause() {
    // Arrange
    let expected_member = build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides {
        operation: Some(ClockOperationKind::MonotonicSample),
        diagnostic_code: Some(707_u32),
    });
    let expected_clock_error = build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::PreEffectFailure),
        cause: Some(ClockErrorCause::from_member_error(expected_member)),
    });
    let params = build_dht_clock_dependency_error_params(DhtClockDependencyErrorParamsOverrides {
        operation: Some(ClockOperationKind::MonotonicSample),
        source: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
            disposition: Some(ClockDisposition::PreEffectFailure),
            cause: Some(ClockErrorCause::from_member_error(expected_member)),
        })),
    });

    // Act
    assert_send_sync_static::<DhtDiscoveryError>();
    let error = DhtDiscoveryError::from_clock_error(params);
    let std_source = error
        .source()
        .and_then(|src| src.downcast_ref::<clock_port::error::ClockError>());

    // Assert
    assert_eq!(
        std::mem::size_of::<DhtDiscoveryError>(),
        std::mem::size_of::<usize>()
    );
    assert!(std::mem::size_of::<DhtDiscoveryError>() <= 128);
    assert_eq!(error.member(), DiscoveryIdentifier::Dht);
    assert_eq!(error.kind(), DhtDiscoveryFailureKind::ClockDependency);
    assert_eq!(
        error.clock_operation(),
        Some(ClockOperationKind::MonotonicSample)
    );
    assert_eq!(error.clock_error(), Some(&expected_clock_error));
    assert_eq!(
        error
            .clock_error()
            .and_then(|clock_err| clock_err.downcast_member_source::<SyntheticClockMemberError>()),
        Some(&expected_member)
    );
    assert_eq!(std_source, Some(&expected_clock_error));
    assert_eq!(error.declaration_error(), None);
    assert_eq!(error.socket_phase(), None);
    assert_eq!(error.socket_error_kind(), None);
    assert_eq!(error.raw_os_code(), None);
    assert_eq!(error.krpc_refusal_reason(), None);
} // from_clock_error_preserves_operation_and_clock_error_cause

/// Covers: SW-02@v2, XA-04@v4, BRANCH-ERROR-FROM-DECLARATION, BRANCH-ERROR-SOURCE-DEPENDENCY
/// Contract: DhtDiscoveryError::from_declaration_error preserves DhtDiscoveryDeclarationError unchanged across declaration_error() and Error::source() while other variant accessors return None.
/// Arrange: DhtDeclarationInvariantErrorParams wrapping DhtDiscoveryDeclarationError::InvalidEffectOrFailurePosture.
/// Act: construct DhtDiscoveryError via from_declaration_error and inspect accessors and std::error::Error::source.
/// Assert: member is Dht, kind is DeclarationInvariant, declaration_error and Error::source return Some(&InvalidEffectOrFailurePosture), and all other variant accessors return None.
#[test]
fn from_declaration_error_preserves_declaration_cause() {
    // Arrange
    let expected = DhtDiscoveryDeclarationError::InvalidEffectOrFailurePosture;
    let params =
        build_dht_declaration_invariant_error_params(DhtDeclarationInvariantErrorParamsOverrides {
            source: Some(expected.clone()),
        });

    // Act
    let error = DhtDiscoveryError::from_declaration_error(params);
    let std_source = error
        .source()
        .and_then(|src| src.downcast_ref::<DhtDiscoveryDeclarationError>());

    // Assert
    assert_eq!(error.member(), DiscoveryIdentifier::Dht);
    assert_eq!(error.kind(), DhtDiscoveryFailureKind::DeclarationInvariant);
    assert_eq!(error.declaration_error(), Some(&expected));
    assert_eq!(std_source, Some(&expected));
    assert_eq!(error.clock_operation(), None);
    assert_eq!(error.clock_error(), None);
    assert_eq!(error.socket_phase(), None);
    assert_eq!(error.socket_error_kind(), None);
    assert_eq!(error.raw_os_code(), None);
    assert_eq!(error.krpc_refusal_reason(), None);
} // from_declaration_error_preserves_declaration_cause

/// Covers: SW-02@v2, XA-04@v4, BRANCH-ERROR-FROM-UDP-SOCKET-IO, BRANCH-ERROR-SOURCE-LEAF-NONE
/// Contract: DhtDiscoveryError::from_udp_socket_io stores closed phase, io_kind, and optional raw_os_code with zero Error::source and None on dependency/KRPC accessors.
/// Arrange: DhtUdpSocketIoErrorParams with ResponseReceive, NetworkUnreachable, and raw_os_code Some(101).
/// Act: construct DhtDiscoveryError via from_udp_socket_io and inspect all accessors and Error::source.
/// Assert: member is Dht, kind is UdpSocketIo, socket accessors match arranged values, Error::source is None, and dependency/KRPC accessors are None.
#[test]
fn from_udp_socket_io_stores_closed_fields_without_std_io_error() {
    // Arrange
    let params = build_dht_udp_socket_io_error_params(DhtUdpSocketIoErrorParamsOverrides {
        phase: Some(DhtSocketPhase::ResponseReceive),
        io_kind: Some(DhtSocketErrorKind::NetworkUnreachable),
        raw_os_code: Some(Some(101)),
    });

    // Act
    let error = DhtDiscoveryError::from_udp_socket_io(params);

    // Assert
    assert_eq!(error.member(), DiscoveryIdentifier::Dht);
    assert_eq!(error.kind(), DhtDiscoveryFailureKind::UdpSocketIo);
    assert_eq!(error.socket_phase(), Some(DhtSocketPhase::ResponseReceive));
    assert_eq!(
        error.socket_error_kind(),
        Some(DhtSocketErrorKind::NetworkUnreachable)
    );
    assert_eq!(error.raw_os_code(), Some(101));
    assert!(error.source().is_none());
    assert_eq!(error.clock_operation(), None);
    assert_eq!(error.clock_error(), None);
    assert_eq!(error.declaration_error(), None);
    assert_eq!(error.krpc_refusal_reason(), None);
} // from_udp_socket_io_stores_closed_fields_without_std_io_error

/// Covers: SW-02@v2, XA-04@v4, BRANCH-ERROR-FROM-KRPC-REFUSAL, BRANCH-ERROR-SOURCE-LEAF-NONE
/// Contract: DhtDiscoveryError::from_krpc_protocol_refusal stores closed reason and rejected byte length with zero Error::source and None on dependency/socket accessors.
/// Arrange: DhtKrpcProtocolRefusalErrorParams with UnexpectedTransactionId and datagram_byte_length 512.
/// Act: construct DhtDiscoveryError via from_krpc_protocol_refusal and inspect all accessors and Error::source.
/// Assert: member is Dht, kind is KrpcProtocolRefusal, krpc_refusal_reason is Some(UnexpectedTransactionId), Error::source is None, and dependency/socket accessors are None.
#[test]
fn from_krpc_protocol_refusal_stores_reason_without_raw_bytes() {
    // Arrange
    let params =
        build_dht_krpc_protocol_refusal_error_params(DhtKrpcProtocolRefusalErrorParamsOverrides {
            reason: Some(DhtKrpcRefusalReason::UnexpectedTransactionId),
            datagram_byte_length: Some(512),
        });

    // Act
    let error = DhtDiscoveryError::from_krpc_protocol_refusal(params);

    // Assert
    assert_eq!(error.member(), DiscoveryIdentifier::Dht);
    assert_eq!(error.kind(), DhtDiscoveryFailureKind::KrpcProtocolRefusal);
    assert_eq!(
        error.krpc_refusal_reason(),
        Some(DhtKrpcRefusalReason::UnexpectedTransactionId)
    );
    assert!(error.source().is_none());
    assert_eq!(error.clock_operation(), None);
    assert_eq!(error.clock_error(), None);
    assert_eq!(error.declaration_error(), None);
    assert_eq!(error.socket_phase(), None);
    assert_eq!(error.socket_error_kind(), None);
    assert_eq!(error.raw_os_code(), None);
} // from_krpc_protocol_refusal_stores_reason_without_raw_bytes

/// Covers: SW-02@v2, XA-04@v4, BRANCH-ERROR-FROM-BOOTSTRAP-DEADLINE-OR-RETRY, BRANCH-ERROR-SOURCE-LEAF-NONE
/// Contract: from_bootstrap_unreachable, from_call_deadline_expired, and from_retry_budget_exhausted construct pointer-sized leaf errors with matching kinds, None Error::source, and None on dependency/socket/KRPC accessors.
/// Arrange: parameter structs built for BootstrapUnreachable, CallDeadlineExpired, and RetryBudgetExhausted.
/// Act: construct all three DhtDiscoveryError variants and inspect member, kind, Error::source, and variant-specific accessors.
/// Assert: each reports DiscoveryIdentifier::Dht, its exact DhtDiscoveryFailureKind, None Error::source, and None across all dependency, socket, and KRPC accessors.
#[test]
fn from_bootstrap_deadline_and_retry_store_bounds_with_none_leaf_accessors() {
    // Arrange
    let bootstrap_params =
        build_dht_bootstrap_unreachable_error_params(DhtBootstrapUnreachableErrorParamsOverrides {
            attempted_bootstrap_nodes: Some(4),
            deadline_millis: Some(7_500),
        });
    let deadline_params =
        build_dht_call_deadline_expired_error_params(DhtCallDeadlineExpiredErrorParamsOverrides {
            deadline_millis: Some(10_000),
            attempts_completed: Some(3),
        });
    let retry_params = build_dht_retry_budget_exhausted_error_params(
        DhtRetryBudgetExhaustedErrorParamsOverrides {
            max_retry_attempts: Some(5),
            deadline_millis: Some(15_000),
        },
    );

    // Act
    let cases = [
        (
            DhtDiscoveryError::from_bootstrap_unreachable(bootstrap_params),
            DhtDiscoveryFailureKind::BootstrapUnreachable,
        ),
        (
            DhtDiscoveryError::from_call_deadline_expired(deadline_params),
            DhtDiscoveryFailureKind::CallDeadlineExpired,
        ),
        (
            DhtDiscoveryError::from_retry_budget_exhausted(retry_params),
            DhtDiscoveryFailureKind::RetryBudgetExhausted,
        ),
    ];

    // Assert
    for (error, expected_kind) in cases {
        assert_eq!(error.member(), DiscoveryIdentifier::Dht);
        assert_eq!(error.kind(), expected_kind);
        assert!(error.source().is_none());
        assert_eq!(error.clock_operation(), None);
        assert_eq!(error.clock_error(), None);
        assert_eq!(error.declaration_error(), None);
        assert_eq!(error.socket_phase(), None);
        assert_eq!(error.socket_error_kind(), None);
        assert_eq!(error.raw_os_code(), None);
        assert_eq!(error.krpc_refusal_reason(), None);
    }
} // from_bootstrap_deadline_and_retry_store_bounds_with_none_leaf_accessors

/// Covers: SW-02@v2, XA-04@v4, BRANCH-DISPOSITION-FROM-CLOCK-ERROR
/// Contract: DhtDiscoveryError::disposition preserves all four ClockDisposition variants onto their exact DiscoveryDisposition counterparts.
/// Arrange: four ClockDependency DhtDiscoveryError values covering ValueRefusal, PreEffectFailure, SettledPostEffectFailure, and AmbiguousInFlightFailure.
/// Act: evaluate disposition() on each error.
/// Assert: each maps 1-to-1 to the matching DiscoveryDisposition variant.
#[test]
fn disposition_preserves_all_four_clock_dispositions() {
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
        .into_iter()
        .map(|(clock_disp, _)| {
            let err = DhtDiscoveryError::from_clock_error(build_dht_clock_dependency_error_params(
                DhtClockDependencyErrorParamsOverrides {
                    operation: None,
                    source: Some(build_clock_error(ClockErrorConstructorParamsOverrides {
                        disposition: Some(clock_disp),
                        cause: None,
                    })),
                },
            ));
            err.disposition()
        })
        .collect();

    // Assert
    let expected: Vec<DiscoveryDisposition> = cases.into_iter().map(|(_, d)| d).collect();
    assert_eq!(actual, expected);
} // disposition_preserves_all_four_clock_dispositions

/// Covers: SW-02@v2, BRANCH-DISPOSITION-VALUE-REFUSAL, BRANCH-DISPOSITION-PRE-EFFECT-FAILURE
/// Contract: DeclarationInvariant and KrpcProtocolRefusal project to ValueRefusal, while UdpSocketIo, BootstrapUnreachable, CallDeadlineExpired, and RetryBudgetExhausted project to PreEffectFailure.
/// Arrange: one DhtDiscoveryError instance for each of the six non-clock variants built via mock parameter builders.
/// Act: evaluate disposition() on each instance.
/// Assert: DeclarationInvariant and KrpcProtocolRefusal return ValueRefusal; the four operational/network variants return PreEffectFailure.
#[test]
fn disposition_classifies_value_refusal_and_pre_effect_variants() {
    // Arrange
    let declaration =
        DhtDiscoveryError::from_declaration_error(build_dht_declaration_invariant_error_params(
            DhtDeclarationInvariantErrorParamsOverrides::default(),
        ));
    let krpc = DhtDiscoveryError::from_krpc_protocol_refusal(
        build_dht_krpc_protocol_refusal_error_params(
            DhtKrpcProtocolRefusalErrorParamsOverrides::default(),
        ),
    );
    let udp = DhtDiscoveryError::from_udp_socket_io(build_dht_udp_socket_io_error_params(
        DhtUdpSocketIoErrorParamsOverrides::default(),
    ));
    let bootstrap = DhtDiscoveryError::from_bootstrap_unreachable(
        build_dht_bootstrap_unreachable_error_params(
            DhtBootstrapUnreachableErrorParamsOverrides::default(),
        ),
    );
    let deadline = DhtDiscoveryError::from_call_deadline_expired(
        build_dht_call_deadline_expired_error_params(
            DhtCallDeadlineExpiredErrorParamsOverrides::default(),
        ),
    );
    let retry = DhtDiscoveryError::from_retry_budget_exhausted(
        build_dht_retry_budget_exhausted_error_params(
            DhtRetryBudgetExhaustedErrorParamsOverrides::default(),
        ),
    );

    // Act
    let actual = [
        declaration.disposition(),
        krpc.disposition(),
        udp.disposition(),
        bootstrap.disposition(),
        deadline.disposition(),
        retry.disposition(),
    ];

    // Assert
    assert_eq!(
        actual,
        [
            DiscoveryDisposition::ValueRefusal,
            DiscoveryDisposition::ValueRefusal,
            DiscoveryDisposition::PreEffectFailure,
            DiscoveryDisposition::PreEffectFailure,
            DiscoveryDisposition::PreEffectFailure,
            DiscoveryDisposition::PreEffectFailure,
        ]
    );
} // disposition_classifies_value_refusal_and_pre_effect_variants
