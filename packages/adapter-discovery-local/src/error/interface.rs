//! Public closed diagnostic, socket-phase, I/O-classification, and recovery-action identifiers,
//! single-struct constructor parameter types, and pointer-sized uniquely owned
//! [`LocalDiscoveryError`] surface for [`super`].

use clock_port::declaration::ClockOperationKind;
use clock_port::error::ClockError;

use crate::declaration::LocalDiscoveryDeclarationError;

/// Closed diagnostic failure kind classifying every [`LocalDiscoveryError`] variant (`SW-02@v2`, `XA-04@v4`).
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v2, XA-04@v4, BRANCH-IDENTIFIER-SPELLING, BRANCH-CLOSED-SET-ORDER
/// // Contract: LocalDiscoveryFailureKind::name maps every closed variant to its distinct snake-case spelling and ALL is strictly ascending under Ord.
/// // Arrange: LocalDiscoveryFailureKind::ALL.
/// // Act: project name() across ALL and collect reversed ALL into a BTreeSet.
/// // Assert: spellings match the 6 canonical names and BTreeSet reproduces ALL.
/// use std::collections::BTreeSet;
/// use adapter_discovery_local::error::LocalDiscoveryFailureKind;
///
/// // Arrange
/// let all = LocalDiscoveryFailureKind::ALL;
///
/// // Act
/// let names: Vec<&'static str> = all.into_iter().map(LocalDiscoveryFailureKind::name).collect();
/// let ordered: Vec<LocalDiscoveryFailureKind> = all
///     .iter()
///     .rev()
///     .copied()
///     .collect::<BTreeSet<_>>()
///     .into_iter()
///     .collect();
///
/// // Assert
/// assert_eq!(
///     names,
///     vec![
///         "clock_dependency",
///         "declaration_invariant",
///         "socket_io",
///         "call_deadline_expired",
///         "malformed_peer_datagram",
///         "retry_budget_exhausted",
///     ]
/// );
/// assert_eq!(ordered, all);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LocalDiscoveryFailureKind {
    /// Upstream `clock-port` dependency failure (`"clock_dependency"`).
    ClockDependency,
    /// Local discovery declaration invariant mismatch (`"declaration_invariant"`).
    DeclarationInvariant,
    /// Local UDP/mDNS socket I/O fault (`"socket_io"`).
    SocketIo,
    /// Operational per-query call deadline elapsed (`"call_deadline_expired"`).
    CallDeadlineExpired,
    /// Untrusted LAN peer datagram failed decoding or validation (`"malformed_peer_datagram"`).
    MalformedPeerDatagram,
    /// Bounded retry attempt budget exhausted before completion (`"retry_budget_exhausted"`).
    RetryBudgetExhausted,
}

/// Closed local UDP/mDNS socket operation phase classifying where a [`LocalDiscoveryFailureKind::SocketIo`] fault occurred.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LocalDiscoverySocketPhase {
    /// Local UDP socket bind phase (`"bind"`).
    Bind,
    /// Local multicast group join phase (`"multicast_join"`).
    MulticastJoin,
    /// Local LAN broadcast or multicast send phase (`"broadcast_send"`).
    BroadcastSend,
    /// Local LAN datagram receive phase (`"datagram_receive"`).
    DatagramReceive,
}

/// Closed local-socket I/O error classification confining `std::io::ErrorKind` inside `adapter-discovery-local`.
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v2, XA-04@v4, BRANCH-SOCKET-IO-KIND-MAPPED, BRANCH-SOCKET-IO-KIND-OTHER
/// // Contract: LocalDiscoverySocketErrorKind::from_io_error_kind maps recognized local-socket ErrorKinds to closed variants and maps unrecognized kinds to OtherIo.
/// // Arrange: std::io::ErrorKind::AddrInUse and std::io::ErrorKind::BrokenPipe.
/// // Act: classify both kinds via LocalDiscoverySocketErrorKind::from_io_error_kind.
/// // Assert: AddrInUse maps to AddressInUse ("address_in_use") and BrokenPipe maps to OtherIo ("other_io").
/// use std::io::ErrorKind;
/// use adapter_discovery_local::error::LocalDiscoverySocketErrorKind;
///
/// // Arrange
/// let mapped_input = ErrorKind::AddrInUse;
/// let other_input = ErrorKind::BrokenPipe;
///
/// // Act
/// let mapped = LocalDiscoverySocketErrorKind::from_io_error_kind(mapped_input);
/// let other = LocalDiscoverySocketErrorKind::from_io_error_kind(other_input);
///
/// // Assert
/// assert_eq!(mapped, LocalDiscoverySocketErrorKind::AddressInUse);
/// assert_eq!(mapped.name(), "address_in_use");
/// assert_eq!(other, LocalDiscoverySocketErrorKind::OtherIo);
/// assert_eq!(other.name(), "other_io");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LocalDiscoverySocketErrorKind {
    /// OS denied permission to bind, join multicast, or send/receive (`"permission_denied"`).
    PermissionDenied,
    /// Local UDP address or port is already in use (`"address_in_use"`).
    AddressInUse,
    /// Requested local interface address is not available (`"address_not_available"`).
    AddressNotAvailable,
    /// Local network or multicast route is unreachable (`"network_unreachable"`).
    NetworkUnreachable,
    /// Socket operation timed out (`"timed_out"`).
    TimedOut,
    /// Socket operation was interrupted (`"interrupted"`).
    Interrupted,
    /// Any other platform-specific or unclassified `std::io::ErrorKind` (`"other_io"`).
    OtherIo,
}

/// Closed secret-free recovery action paired with every [`LocalDiscoveryError`] (`XA-04@v4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LocalDiscoveryRecoveryAction {
    /// Retry under bounded `XA-10` backoff or rely on sibling concurrent discovery sources (`"retry_with_bounded_backoff"`).
    RetryWithBoundedBackoff,
    /// Inspect local network interface availability and admitted `LocalInterfaceScope` settings (`"inspect_local_network_interface"`).
    InspectLocalNetworkInterface,
    /// Isolate the malformed LAN packet and continue non-authoritative multi-source aggregation (`"isolate_malformed_lan_source"`).
    IsolateMalformedLanSource,
    /// Verify `clock-port` authority scope or `adapter-discovery-local` declaration parameters (`"check_clock_or_declaration_config"`).
    CheckClockOrDeclarationConfig,
}

/// Constructor parameters for [`LocalDiscoveryError::from_clock_error`].
#[derive(Debug, PartialEq, Eq)]
pub struct ClockDependencyErrorParams {
    /// Cohesive `clock-port` operation that failed.
    pub operation: ClockOperationKind,
    /// Uniquely owned inner [`ClockError`] preserved unchanged for typed downcasting.
    pub source: ClockError,
}

/// Constructor parameters for [`LocalDiscoveryError::from_declaration_error`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeclarationInvariantErrorParams {
    /// Uniquely owned inner [`LocalDiscoveryDeclarationError`] preserved unchanged for typed downcasting.
    pub source: LocalDiscoveryDeclarationError,
}

/// Constructor parameters for [`LocalDiscoveryError::from_socket_io`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SocketIoErrorParams {
    /// Closed local socket operation phase where the fault occurred.
    pub phase: LocalDiscoverySocketPhase,
    /// Closed local socket I/O error classification.
    pub io_kind: LocalDiscoverySocketErrorKind,
    /// Optional raw OS error code retained as a plain integer without leaking `std::io::Error`.
    pub raw_os_code: Option<i32>,
}

/// Constructor parameters for [`LocalDiscoveryError::from_call_deadline_expired`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CallDeadlineExpiredErrorParams {
    /// Configured operational call deadline ceiling in milliseconds (zero measured elapsed duration).
    pub deadline_millis: u64,
    /// Number of query attempts completed before the deadline expired.
    pub attempts_completed: u8,
}

/// Constructor parameters for [`LocalDiscoveryError::from_malformed_peer_datagram`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MalformedPeerDatagramErrorParams {
    /// Byte length of the rejected LAN peer datagram without retaining raw packet bytes.
    pub datagram_byte_length: usize,
}

/// Constructor parameters for [`LocalDiscoveryError::from_retry_budget_exhausted`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RetryBudgetExhaustedErrorParams {
    /// Configured maximum retry attempt budget that was exhausted.
    pub max_retry_attempts: u8,
    /// Configured operational call deadline ceiling in milliseconds.
    pub deadline_millis: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum LocalDiscoveryErrorRepr {
    ClockDependency {
        operation: ClockOperationKind,
        source: ClockError,
    },
    DeclarationInvariant {
        source: LocalDiscoveryDeclarationError,
    },
    SocketIo {
        phase: LocalDiscoverySocketPhase,
        io_kind: LocalDiscoverySocketErrorKind,
        raw_os_code: Option<i32>,
    },
    CallDeadlineExpired {
        deadline_millis: u64,
        attempts_completed: u8,
    },
    MalformedPeerDatagram {
        datagram_byte_length: usize,
    },
    RetryBudgetExhausted {
        max_retry_attempts: u8,
        deadline_millis: u64,
    },
}

/// Pointer-sized, uniquely owned, thread-safe member error for `adapter-discovery-local`
/// (`Send + Sync + 'static`, `!Clone`, zero `Arc`/`Rc`, zero `std::io::Error`, zero raw secrets).
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v2, XA-04@v4, BRANCH-ERROR-FROM-SOCKET-IO, BRANCH-DISPOSITION-PRE-EFFECT-FAILURE, BRANCH-RECOVERY-INSPECT-INTERFACE, BRANCH-INTO-DISCOVERY-ERROR
/// // Contract: LocalDiscoveryError is pointer-sized, classifies Bind SocketIo faults as PreEffectFailure with InspectLocalNetworkInterface recovery, and converts into DiscoveryError preserving &LocalDiscoveryError downcasting.
/// // Arrange: SocketIoErrorParams for Bind + AddressInUse with raw_os_code Some(98).
/// // Act: construct LocalDiscoveryError::from_socket_io, inspect accessors, convert via into_discovery_error, and downcast_member_source::<LocalDiscoveryError>.
/// // Assert: LocalDiscoveryError is pointer-sized, attributed to DiscoveryIdentifier::Local, PreEffectFailure, InspectLocalNetworkInterface, and DiscoveryError downcasts back to the identical LocalDiscoveryError.
/// use adapter_discovery_local::error::{
///     LocalDiscoveryError, LocalDiscoveryFailureKind, LocalDiscoveryRecoveryAction,
///     LocalDiscoverySocketErrorKind, LocalDiscoverySocketPhase, SocketIoErrorParams,
/// };
/// use discovery_port::declaration::DiscoveryIdentifier;
/// use discovery_port::error::DiscoveryDisposition;
///
/// // Arrange
/// let params = SocketIoErrorParams {
///     phase: LocalDiscoverySocketPhase::Bind,
///     io_kind: LocalDiscoverySocketErrorKind::AddressInUse,
///     raw_os_code: Some(98_i32),
/// };
/// let expected = LocalDiscoveryError::from_socket_io(params);
///
/// // Act
/// let error = LocalDiscoveryError::from_socket_io(params);
/// let member = error.member();
/// let kind = error.kind();
/// let disposition = error.disposition();
/// let recovery = error.recovery_action();
/// let discovery_error = error.into_discovery_error();
/// let recovered = discovery_error.downcast_member_source::<LocalDiscoveryError>();
///
/// // Assert
/// assert_eq!(
///     std::mem::size_of::<LocalDiscoveryError>(),
///     std::mem::size_of::<usize>()
/// );
/// assert_eq!(member, DiscoveryIdentifier::Local);
/// assert_eq!(kind, LocalDiscoveryFailureKind::SocketIo);
/// assert_eq!(disposition, DiscoveryDisposition::PreEffectFailure);
/// assert_eq!(recovery, LocalDiscoveryRecoveryAction::InspectLocalNetworkInterface);
/// assert_eq!(discovery_error.member(), Some(DiscoveryIdentifier::Local));
/// assert_eq!(discovery_error.disposition(), DiscoveryDisposition::PreEffectFailure);
/// assert_eq!(recovered, Some(&expected));
/// ```
#[derive(Debug)]
pub struct LocalDiscoveryError {
    pub(super) repr: Box<LocalDiscoveryErrorRepr>,
}
