//! Unit tests covering closed error identifiers, canonical ordering, `std::io::ErrorKind`
//! classification, and `LocalDiscoveryError` constructors and accessors for [`super`].

use std::collections::BTreeSet;
use std::io::ErrorKind;

use clock_port::declaration::ClockOperationKind;
use clock_port::error::{
    ClockDisposition, ClockErrorCause, ClockErrorConstructorParamsOverrides,
    SyntheticClockMemberError, SyntheticClockMemberErrorOverrides, build_clock_error,
    build_synthetic_clock_member_error,
};
use discovery_port::declaration::DiscoveryIdentifier;

use crate::declaration::LocalDiscoveryDeclarationError;

use super::{
    CallDeadlineExpiredErrorParams, CallDeadlineExpiredErrorParamsOverrides,
    ClockDependencyErrorParams, ClockDependencyErrorParamsOverrides,
    DeclarationInvariantErrorParams, DeclarationInvariantErrorParamsOverrides, LocalDiscoveryError,
    LocalDiscoveryErrorOverrides, LocalDiscoveryFailureKind, LocalDiscoveryRecoveryAction,
    LocalDiscoverySocketErrorKind, LocalDiscoverySocketPhase, MalformedPeerDatagramErrorParams,
    MalformedPeerDatagramErrorParamsOverrides, RetryBudgetExhaustedErrorParams,
    RetryBudgetExhaustedErrorParamsOverrides, SocketIoErrorParams, SocketIoErrorParamsOverrides,
    build_call_deadline_expired_error_params, build_clock_dependency_error_params,
    build_clock_local_discovery_error, build_declaration_invariant_error_params,
    build_local_discovery_error, build_malformed_peer_datagram_error_params,
    build_retry_budget_exhausted_error_params, build_socket_io_error_params,
    build_socket_io_local_discovery_error,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: SW-02@v2, XA-04@v4, BRANCH-IDENTIFIER-SPELLING
/// Contract: every closed identifier enum in adapter_discovery_local::error maps all variants in ALL to distinct canonical lowercase snake-case spellings.
/// Arrange: ALL slices for LocalDiscoveryFailureKind, LocalDiscoverySocketPhase, LocalDiscoverySocketErrorKind, and LocalDiscoveryRecoveryAction.
/// Act: project name() across each ALL slice and collect unique spellings into a BTreeSet.
/// Assert: each spelling list matches the exact specification table and has zero duplicates.
#[test]
fn closed_identifiers_project_canonical_spellings() {
    // Arrange
    let failure_kinds = LocalDiscoveryFailureKind::ALL;
    let socket_phases = LocalDiscoverySocketPhase::ALL;
    let socket_error_kinds = LocalDiscoverySocketErrorKind::ALL;
    let recovery_actions = LocalDiscoveryRecoveryAction::ALL;

    // Act
    let failure_names: Vec<&'static str> = failure_kinds
        .into_iter()
        .map(LocalDiscoveryFailureKind::name)
        .collect();
    let phase_names: Vec<&'static str> = socket_phases
        .into_iter()
        .map(LocalDiscoverySocketPhase::name)
        .collect();
    let io_kind_names: Vec<&'static str> = socket_error_kinds
        .into_iter()
        .map(LocalDiscoverySocketErrorKind::name)
        .collect();
    let recovery_names: Vec<&'static str> = recovery_actions
        .into_iter()
        .map(LocalDiscoveryRecoveryAction::name)
        .collect();

    // Assert
    assert_eq!(
        failure_names,
        vec![
            "clock_dependency",
            "declaration_invariant",
            "socket_io",
            "call_deadline_expired",
            "malformed_peer_datagram",
            "retry_budget_exhausted",
        ]
    );
    assert_eq!(
        failure_names.iter().copied().collect::<BTreeSet<_>>().len(),
        failure_names.len()
    );
    assert_eq!(
        phase_names,
        vec![
            "bind",
            "multicast_join",
            "broadcast_send",
            "datagram_receive",
        ]
    );
    assert_eq!(
        phase_names.iter().copied().collect::<BTreeSet<_>>().len(),
        phase_names.len()
    );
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
        io_kind_names.iter().copied().collect::<BTreeSet<_>>().len(),
        io_kind_names.len()
    );
    assert_eq!(
        recovery_names,
        vec![
            "retry_with_bounded_backoff",
            "inspect_local_network_interface",
            "isolate_malformed_lan_source",
            "check_clock_or_declaration_config",
        ]
    );
    assert_eq!(
        recovery_names
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .len(),
        recovery_names.len()
    );
} // closed_identifiers_project_canonical_spellings

/// Covers: SW-02@v2, XA-04@v4, BRANCH-CLOSED-SET-ORDER
/// Contract: derived Ord ranks every closed error identifier enum strictly ascending in declaration order matching its ALL slice.
/// Arrange: ALL slices for LocalDiscoveryFailureKind, LocalDiscoverySocketPhase, LocalDiscoverySocketErrorKind, and LocalDiscoveryRecoveryAction.
/// Act: compare adjacent pairs across each ALL slice and collect reversed ALL into a BTreeSet.
/// Assert: every adjacent pair is strictly ascending and each BTreeSet reproduces ALL verbatim.
#[test]
fn closed_identifiers_maintain_strict_ascending_order() {
    // Arrange
    let failure_kinds = LocalDiscoveryFailureKind::ALL;
    let socket_phases = LocalDiscoverySocketPhase::ALL;
    let socket_error_kinds = LocalDiscoverySocketErrorKind::ALL;
    let recovery_actions = LocalDiscoveryRecoveryAction::ALL;

    // Act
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
    let ordered_recoveries: Vec<_> = recovery_actions
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert!(failure_kinds.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(socket_phases.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(socket_error_kinds.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(recovery_actions.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(ordered_failures, failure_kinds);
    assert_eq!(ordered_phases, socket_phases);
    assert_eq!(ordered_io_kinds, socket_error_kinds);
    assert_eq!(ordered_recoveries, recovery_actions);
} // closed_identifiers_maintain_strict_ascending_order

/// Covers: SW-02@v2, XA-04@v4, BRANCH-SOCKET-IO-KIND-MAPPED
/// Contract: LocalDiscoverySocketErrorKind::from_io_error_kind maps each recognized local-socket std::io::ErrorKind to its matching closed variant.
/// Arrange: table of all 6 recognized std::io::ErrorKind inputs paired with expected LocalDiscoverySocketErrorKind outputs.
/// Act: map each std::io::ErrorKind via LocalDiscoverySocketErrorKind::from_io_error_kind.
/// Assert: every mapped variant equals its expected closed LocalDiscoverySocketErrorKind.
#[test]
fn socket_error_kind_maps_recognized_io_error_kinds() {
    // Arrange
    let cases = [
        (
            ErrorKind::PermissionDenied,
            LocalDiscoverySocketErrorKind::PermissionDenied,
        ),
        (
            ErrorKind::AddrInUse,
            LocalDiscoverySocketErrorKind::AddressInUse,
        ),
        (
            ErrorKind::AddrNotAvailable,
            LocalDiscoverySocketErrorKind::AddressNotAvailable,
        ),
        (
            ErrorKind::NetworkUnreachable,
            LocalDiscoverySocketErrorKind::NetworkUnreachable,
        ),
        (ErrorKind::TimedOut, LocalDiscoverySocketErrorKind::TimedOut),
        (
            ErrorKind::Interrupted,
            LocalDiscoverySocketErrorKind::Interrupted,
        ),
    ];

    // Act
    let actual: Vec<LocalDiscoverySocketErrorKind> = cases
        .iter()
        .map(|(input, _)| LocalDiscoverySocketErrorKind::from_io_error_kind(*input))
        .collect();

    // Assert
    let expected: Vec<LocalDiscoverySocketErrorKind> =
        cases.iter().map(|(_, expected)| *expected).collect();
    assert_eq!(actual, expected);
} // socket_error_kind_maps_recognized_io_error_kinds

/// Covers: SW-02@v2, XA-04@v4, BRANCH-SOCKET-IO-KIND-OTHER
/// Contract: LocalDiscoverySocketErrorKind::from_io_error_kind maps unrecognized std::io::ErrorKind variants to OtherIo without leaking OS I/O types.
/// Arrange: five non-mapped std::io::ErrorKind values (NotFound, ConnectionRefused, BrokenPipe, WouldBlock, Other).
/// Act: classify each std::io::ErrorKind via LocalDiscoverySocketErrorKind::from_io_error_kind.
/// Assert: every unrecognized kind maps to LocalDiscoverySocketErrorKind::OtherIo.
#[test]
fn socket_error_kind_maps_unrecognized_io_error_kinds_to_other_io() {
    // Arrange
    let unrecognized = [
        ErrorKind::NotFound,
        ErrorKind::ConnectionRefused,
        ErrorKind::BrokenPipe,
        ErrorKind::WouldBlock,
        ErrorKind::Other,
    ];

    // Act
    let classified: Vec<LocalDiscoverySocketErrorKind> = unrecognized
        .into_iter()
        .map(LocalDiscoverySocketErrorKind::from_io_error_kind)
        .collect();

    // Assert
    assert!(
        classified
            .into_iter()
            .all(|kind| kind == LocalDiscoverySocketErrorKind::OtherIo)
    );
} // socket_error_kind_maps_unrecognized_io_error_kinds_to_other_io

/// Covers: SW-02@v2, XA-04@v4, BRANCH-ERROR-FROM-CLOCK
/// Contract: LocalDiscoveryError::from_clock_error constructs a pointer-sized Send+Sync+'static error preserving ClockOperationKind and inner ClockError unchanged while returning None from other variant accessors.
/// Arrange: ClockDependencyErrorParams with MonotonicSample and a PreEffectFailure ClockError wrapping SyntheticClockMemberError (code 707).
/// Act: construct LocalDiscoveryError via from_clock_error and inspect size, thread-safety bounds, and every read-only accessor.
/// Assert: size equals usize, member is Local, kind is ClockDependency, clock_operation and clock_error match and downcast to SyntheticClockMemberError, and all non-clock accessors return None.
#[test]
fn from_clock_error_preserves_operation_and_clock_error_unchanged() {
    // Arrange
    assert_send_sync_static::<LocalDiscoveryError>();
    assert_send_sync_static::<ClockDependencyErrorParams>();
    assert_send_sync_static::<DeclarationInvariantErrorParams>();
    assert_send_sync_static::<SocketIoErrorParams>();
    assert_send_sync_static::<CallDeadlineExpiredErrorParams>();
    assert_send_sync_static::<MalformedPeerDatagramErrorParams>();
    assert_send_sync_static::<RetryBudgetExhaustedErrorParams>();

    let synthetic_member = build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides {
        operation: Some(ClockOperationKind::MonotonicSample),
        diagnostic_code: Some(707_u32),
    });
    let inner_clock_error = build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::PreEffectFailure),
        cause: Some(ClockErrorCause::from_member_error(synthetic_member)),
    });
    let expected_clock_error = build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::PreEffectFailure),
        cause: Some(ClockErrorCause::from_member_error(synthetic_member)),
    });
    let params = build_clock_dependency_error_params(ClockDependencyErrorParamsOverrides {
        operation: Some(ClockOperationKind::MonotonicSample),
        source: Some(inner_clock_error),
    });

    // Act
    let error = LocalDiscoveryError::from_clock_error(params);
    let default_built =
        build_clock_local_discovery_error(ClockDependencyErrorParamsOverrides::default());

    // Assert
    assert_eq!(
        std::mem::size_of::<LocalDiscoveryError>(),
        std::mem::size_of::<usize>()
    );
    assert!(std::mem::size_of::<LocalDiscoveryError>() <= 128);
    assert_eq!(error.member(), DiscoveryIdentifier::Local);
    assert_eq!(error.kind(), LocalDiscoveryFailureKind::ClockDependency);
    assert_eq!(
        error.clock_operation(),
        Some(ClockOperationKind::MonotonicSample)
    );
    assert_eq!(error.clock_error(), Some(&expected_clock_error));
    assert_eq!(
        error.clock_error().and_then(
            clock_port::error::ClockError::downcast_member_source::<SyntheticClockMemberError>
        ),
        Some(&synthetic_member)
    );
    assert_eq!(error.declaration_error(), None);
    assert_eq!(error.socket_phase(), None);
    assert_eq!(error.socket_error_kind(), None);
    assert_eq!(error.raw_os_code(), None);
    assert_eq!(
        default_built.clock_operation(),
        Some(ClockOperationKind::RetryBackoffWait)
    );
} // from_clock_error_preserves_operation_and_clock_error_unchanged

/// Covers: SW-02@v2, XA-04@v4, BRANCH-ERROR-FROM-DECLARATION
/// Contract: LocalDiscoveryError::from_declaration_error preserves LocalDiscoveryDeclarationError unchanged while returning None from all other variant accessors.
/// Arrange: DeclarationInvariantErrorParams carrying PlanExcludesLocalSource via build_declaration_invariant_error_params.
/// Act: construct LocalDiscoveryError via from_declaration_error and inspect all accessors.
/// Assert: member is Local, kind is DeclarationInvariant, declaration_error equals Some(&PlanExcludesLocalSource), and all non-declaration accessors return None.
#[test]
fn from_declaration_error_preserves_declaration_error_unchanged() {
    // Arrange
    let params = build_declaration_invariant_error_params(
        DeclarationInvariantErrorParamsOverrides::default(),
    );

    // Act
    let error = LocalDiscoveryError::from_declaration_error(params);

    // Assert
    assert_eq!(error.member(), DiscoveryIdentifier::Local);
    assert_eq!(
        error.kind(),
        LocalDiscoveryFailureKind::DeclarationInvariant
    );
    assert_eq!(
        error.declaration_error(),
        Some(&LocalDiscoveryDeclarationError::PlanExcludesLocalSource)
    );
    assert_eq!(error.clock_operation(), None);
    assert_eq!(error.clock_error(), None);
    assert_eq!(error.socket_phase(), None);
    assert_eq!(error.socket_error_kind(), None);
    assert_eq!(error.raw_os_code(), None);
} // from_declaration_error_preserves_declaration_error_unchanged

/// Covers: SW-02@v2, XA-04@v4, BRANCH-ERROR-FROM-SOCKET-IO
/// Contract: LocalDiscoveryError::from_socket_io stores closed socket phase, I/O error kind, and optional raw OS code while returning None from dependency accessors.
/// Arrange: SocketIoErrorParams with MulticastJoin, PermissionDenied, raw_os_code Some(13), and default SocketIoErrorParams with raw_os_code None.
/// Act: construct both errors via from_socket_io and build_socket_io_local_discovery_error and inspect all accessors.
/// Assert: member is Local, kind is SocketIo, phase/io_kind/raw_os_code match inputs, and dependency accessors return None.
#[test]
fn from_socket_io_stores_closed_phase_kind_and_raw_os_code() {
    // Arrange
    let with_code_params = build_socket_io_error_params(SocketIoErrorParamsOverrides {
        phase: Some(LocalDiscoverySocketPhase::MulticastJoin),
        io_kind: Some(LocalDiscoverySocketErrorKind::PermissionDenied),
        raw_os_code: Some(Some(13_i32)),
    });

    // Act
    let with_code = LocalDiscoveryError::from_socket_io(with_code_params);
    let without_code =
        build_socket_io_local_discovery_error(SocketIoErrorParamsOverrides::default());

    // Assert
    assert_eq!(with_code.member(), DiscoveryIdentifier::Local);
    assert_eq!(with_code.kind(), LocalDiscoveryFailureKind::SocketIo);
    assert_eq!(
        with_code.socket_phase(),
        Some(LocalDiscoverySocketPhase::MulticastJoin)
    );
    assert_eq!(
        with_code.socket_error_kind(),
        Some(LocalDiscoverySocketErrorKind::PermissionDenied)
    );
    assert_eq!(with_code.raw_os_code(), Some(13_i32));
    assert_eq!(with_code.clock_operation(), None);
    assert_eq!(with_code.clock_error(), None);
    assert_eq!(with_code.declaration_error(), None);
    assert_eq!(without_code.raw_os_code(), None);
    assert_eq!(
        without_code.socket_phase(),
        Some(LocalDiscoverySocketPhase::Bind)
    );
} // from_socket_io_stores_closed_phase_kind_and_raw_os_code

/// Covers: SW-02@v2, XA-04@v4, BRANCH-ERROR-FROM-DEADLINE-DATAGRAM-OR-RETRY
/// Contract: from_call_deadline_expired, from_malformed_peer_datagram, and from_retry_budget_exhausted construct LocalDiscoveryError with matching failure kinds and None from dependency and socket accessors.
/// Arrange: parameter structs built via test-support builders for CallDeadlineExpired, MalformedPeerDatagram, and RetryBudgetExhausted.
/// Act: construct each LocalDiscoveryError via its constructor and build_local_discovery_error, then inspect accessors.
/// Assert: each error reports DiscoveryIdentifier::Local, its matching LocalDiscoveryFailureKind, and None from all dependency and socket accessors.
#[test]
fn from_deadline_datagram_and_retry_store_bounds_with_none_dependency_accessors() {
    // Arrange
    let deadline_params =
        build_call_deadline_expired_error_params(CallDeadlineExpiredErrorParamsOverrides {
            deadline_millis: Some(2_500_u64),
            attempts_completed: Some(3_u8),
        });
    let datagram_params =
        build_malformed_peer_datagram_error_params(MalformedPeerDatagramErrorParamsOverrides {
            datagram_byte_length: Some(512_usize),
        });
    let retry_params =
        build_retry_budget_exhausted_error_params(RetryBudgetExhaustedErrorParamsOverrides {
            max_retry_attempts: Some(4_u8),
            deadline_millis: Some(8_000_u64),
        });

    // Act
    let deadline_err = build_local_discovery_error(LocalDiscoveryErrorOverrides {
        call_deadline_expired: Some(deadline_params),
        ..Default::default()
    });
    let datagram_err = build_local_discovery_error(LocalDiscoveryErrorOverrides {
        malformed_peer_datagram: Some(datagram_params),
        ..Default::default()
    });
    let retry_err = build_local_discovery_error(LocalDiscoveryErrorOverrides {
        retry_budget_exhausted: Some(retry_params),
        ..Default::default()
    });
    let default_err = build_local_discovery_error(LocalDiscoveryErrorOverrides::default());

    // Assert
    let cases = [
        (
            &deadline_err,
            LocalDiscoveryFailureKind::CallDeadlineExpired,
        ),
        (
            &datagram_err,
            LocalDiscoveryFailureKind::MalformedPeerDatagram,
        ),
        (&retry_err, LocalDiscoveryFailureKind::RetryBudgetExhausted),
    ];
    for (error, expected_kind) in cases {
        assert_eq!(error.member(), DiscoveryIdentifier::Local);
        assert_eq!(error.kind(), expected_kind);
        assert_eq!(error.clock_operation(), None);
        assert_eq!(error.clock_error(), None);
        assert_eq!(error.declaration_error(), None);
        assert_eq!(error.socket_phase(), None);
        assert_eq!(error.socket_error_kind(), None);
        assert_eq!(error.raw_os_code(), None);
    }
    assert_eq!(default_err.kind(), LocalDiscoveryFailureKind::SocketIo);
} // from_deadline_datagram_and_retry_store_bounds_with_none_dependency_accessors
