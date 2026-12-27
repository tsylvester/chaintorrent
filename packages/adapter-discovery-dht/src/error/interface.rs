//! Closed UDP-socket, KRPC-refusal, failure-kind, and recovery-action identifiers,
//! named constructor parameter structs, and uniquely owned pointer-sized [`DhtDiscoveryError`]
//! surface for [`super`].

use clock_port::declaration::ClockOperationKind;
use clock_port::error::ClockError;

use crate::declaration::DhtDiscoveryDeclarationError;

/// Closed diagnostic failure-kind identifier classifying every [`DhtDiscoveryError`] variant
/// without exposing `std::io::Error`, `tokio`, or OS socket handles (`SW-02@v2`, `XA-04@v4`).
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v2, XA-04@v4, BRANCH-IDENTIFIER-SPELLING, BRANCH-CLOSED-SET-ORDER
/// // Contract: DhtDiscoveryFailureKind maps all seven closed variants to distinct lowercase snake-case spellings and ALL is strictly ascending under derived Ord.
/// // Arrange: DhtDiscoveryFailureKind::ALL.
/// // Act: project name() across ALL and collect reversed ALL into a BTreeSet.
/// // Assert: spellings match the exact seven-variant table and BTreeSet reproduces ALL.
/// use std::collections::BTreeSet;
/// use adapter_discovery_dht::error::DhtDiscoveryFailureKind;
///
/// // Arrange
/// let all = DhtDiscoveryFailureKind::ALL;
///
/// // Act
/// let names: Vec<&'static str> = all.into_iter().map(DhtDiscoveryFailureKind::name).collect();
/// let ordered: Vec<DhtDiscoveryFailureKind> = all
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
///         "udp_socket_io",
///         "krpc_protocol_refusal",
///         "bootstrap_unreachable",
///         "call_deadline_expired",
///         "retry_budget_exhausted",
///     ]
/// );
/// assert_eq!(ordered, all);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DhtDiscoveryFailureKind {
    /// Preserved upstream [`ClockError`] from [`clock_port::error`] (`"clock_dependency"`).
    ClockDependency,
    /// Preserved [`DhtDiscoveryDeclarationError`] from [`crate::declaration`] (`"declaration_invariant"`).
    DeclarationInvariant,
    /// Local non-blocking UDP socket bind, query-send, or response-receive fault (`"udp_socket_io"`).
    UdpSocketIo,
    /// Untrusted mainline DHT KRPC datagram framing or compact-peer refusal (`"krpc_protocol_refusal"`).
    KrpcProtocolRefusal,
    /// Configured mainline DHT bootstrap endpoints were unreachable within the deadline (`"bootstrap_unreachable"`).
    BootstrapUnreachable,
    /// Operational per-query call deadline elapsed before completion (`"call_deadline_expired"`).
    CallDeadlineExpired,
    /// Bounded `XA-10` retry attempt budget was exhausted (`"retry_budget_exhausted"`).
    RetryBudgetExhausted,
}

/// Closed UDP socket operation phase classifying local non-blocking UDP socket faults (`SW-02@v2`, `XA-04@v4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DhtSocketPhase {
    /// Local UDP socket bind phase (`"bind"`).
    Bind,
    /// Outbound KRPC query datagram send phase (`"query_send"`).
    QuerySend,
    /// Inbound KRPC response datagram receive phase (`"response_receive"`).
    ResponseReceive,
}

/// Closed UDP socket I/O error classification confining `std::io::ErrorKind` inside `adapter-discovery-dht` (`SW-02@v2`, `XA-04@v4`).
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v2, XA-04@v4, BRANCH-SOCKET-IO-KIND-MAPPED, BRANCH-SOCKET-IO-KIND-OTHER, BRANCH-IDENTIFIER-SPELLING
/// // Contract: DhtSocketErrorKind::from_io_error_kind maps recognized UDP socket std::io::ErrorKind variants to closed variants and unrecognized variants to OtherIo.
/// // Arrange: std::io::ErrorKind::AddrInUse and std::io::ErrorKind::BrokenPipe.
/// // Act: classify both via DhtSocketErrorKind::from_io_error_kind and project name().
/// // Assert: AddrInUse maps to AddressInUse ("address_in_use") and BrokenPipe maps to OtherIo ("other_io").
/// use std::io::ErrorKind;
/// use adapter_discovery_dht::error::DhtSocketErrorKind;
///
/// // Arrange
/// let recognized = ErrorKind::AddrInUse;
/// let unrecognized = ErrorKind::BrokenPipe;
///
/// // Act
/// let mapped = DhtSocketErrorKind::from_io_error_kind(recognized);
/// let fallback = DhtSocketErrorKind::from_io_error_kind(unrecognized);
///
/// // Assert
/// assert_eq!(mapped, DhtSocketErrorKind::AddressInUse);
/// assert_eq!(mapped.name(), "address_in_use");
/// assert_eq!(fallback, DhtSocketErrorKind::OtherIo);
/// assert_eq!(fallback.name(), "other_io");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DhtSocketErrorKind {
    /// Socket permission denied (`"permission_denied"`).
    PermissionDenied,
    /// Local UDP socket address already in use (`"address_in_use"`).
    AddressInUse,
    /// Requested local UDP bind address not available (`"address_not_available"`).
    AddressNotAvailable,
    /// Target network unreachable (`"network_unreachable"`).
    NetworkUnreachable,
    /// Socket operation timed out (`"timed_out"`).
    TimedOut,
    /// Socket operation interrupted (`"interrupted"`).
    Interrupted,
    /// Any other or platform-specific OS I/O error kind (`"other_io"`).
    OtherIo,
}

/// Closed refusal classification for untrusted mainline DHT KRPC datagrams without echoing raw packet bytes (`SW-02@v2`, `XA-04@v4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DhtKrpcRefusalReason {
    /// Inbound UDP datagram exceeded the configured `max_udp_datagram_bytes` ceiling (`"oversized_datagram"`).
    OversizedDatagram,
    /// Inbound KRPC payload failed strict bencode decoding (`"malformed_bencode"`).
    MalformedBencode,
    /// Inbound KRPC response carried an unexpected transaction identifier (`"unexpected_transaction_id"`).
    UnexpectedTransactionId,
    /// Inbound KRPC `get_peers` compact-peer payload failed length or endpoint validation (`"invalid_compact_peer_payload"`).
    InvalidCompactPeerPayload,
}

/// Closed secret-free recovery action paired with every [`DhtDiscoveryError`] that never suggests weakening peer admission or skipping checks (`XA-04@v4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DhtDiscoveryRecoveryAction {
    /// Retry under bounded `XA-10` backoff or rely on sibling concurrent discovery sources (`"retry_with_bounded_backoff"`).
    RetryWithBoundedBackoff,
    /// Inspect local UDP bind availability and admitted `DhtUdpBindScope` / `udp_bind_port` settings (`"inspect_udp_bind_scope"`).
    InspectUdpBindScope,
    /// Verify configured mainline DHT bootstrap endpoints and outbound UDP reachability (`"verify_bootstrap_endpoints"`).
    VerifyBootstrapEndpoints,
    /// Isolate the malformed DHT peer response and continue non-authoritative multi-source aggregation (`"isolate_malformed_dht_peer"`).
    IsolateMalformedDhtPeer,
    /// Verify `clock-port` authority scope or `adapter-discovery-dht` declaration parameters (`"check_clock_or_declaration_config"`).
    CheckClockOrDeclarationConfig,
}

/// Named constructor parameters for [`DhtDiscoveryError::from_clock_error`].
#[derive(Debug, PartialEq, Eq)]
pub struct DhtClockDependencyErrorParams {
    /// Clock operation kind from [`clock_port::declaration`] that failed.
    pub operation: ClockOperationKind,
    /// Uniquely owned upstream [`ClockError`] from [`clock_port::error`].
    pub source: ClockError,
}

/// Named constructor parameters for [`DhtDiscoveryError::from_declaration_error`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DhtDeclarationInvariantErrorParams {
    /// Upstream [`DhtDiscoveryDeclarationError`] from [`crate::declaration`].
    pub source: DhtDiscoveryDeclarationError,
}

/// Named constructor parameters for [`DhtDiscoveryError::from_udp_socket_io`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DhtUdpSocketIoErrorParams {
    /// Closed UDP socket phase where the I/O fault occurred.
    pub phase: DhtSocketPhase,
    /// Closed I/O error classification confining `std::io::ErrorKind`.
    pub io_kind: DhtSocketErrorKind,
    /// Optional numeric OS error code without retaining `std::io::Error`.
    pub raw_os_code: Option<i32>,
}

/// Named constructor parameters for [`DhtDiscoveryError::from_krpc_protocol_refusal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DhtKrpcProtocolRefusalErrorParams {
    /// Closed KRPC framing or compact-peer refusal reason.
    pub reason: DhtKrpcRefusalReason,
    /// Byte length of the rejected datagram with zero raw packet bytes retained.
    pub datagram_byte_length: usize,
}

/// Named constructor parameters for [`DhtDiscoveryError::from_bootstrap_unreachable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DhtBootstrapUnreachableErrorParams {
    /// Count of configured bootstrap endpoints attempted before giving up.
    pub attempted_bootstrap_nodes: usize,
    /// Configured operational call-deadline ceiling in milliseconds (zero measured elapsed duration).
    pub deadline_millis: u64,
}

/// Named constructor parameters for [`DhtDiscoveryError::from_call_deadline_expired`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DhtCallDeadlineExpiredErrorParams {
    /// Configured operational call-deadline ceiling in milliseconds (zero measured elapsed duration).
    pub deadline_millis: u64,
    /// Count of lookup attempts completed before the deadline expired.
    pub attempts_completed: u8,
}

/// Named constructor parameters for [`DhtDiscoveryError::from_retry_budget_exhausted`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DhtRetryBudgetExhaustedErrorParams {
    /// Configured maximum retry attempt ceiling that was exhausted.
    pub max_retry_attempts: u8,
    /// Configured operational call-deadline ceiling in milliseconds.
    pub deadline_millis: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum DhtDiscoveryErrorRepr {
    ClockDependency {
        operation: ClockOperationKind,
        source: ClockError,
    },
    DeclarationInvariant {
        source: DhtDiscoveryDeclarationError,
    },
    UdpSocketIo {
        phase: DhtSocketPhase,
        io_kind: DhtSocketErrorKind,
        raw_os_code: Option<i32>,
    },
    KrpcProtocolRefusal {
        reason: DhtKrpcRefusalReason,
        datagram_byte_length: usize,
    },
    BootstrapUnreachable {
        attempted_bootstrap_nodes: usize,
        deadline_millis: u64,
    },
    CallDeadlineExpired {
        deadline_millis: u64,
        attempts_completed: u8,
    },
    RetryBudgetExhausted {
        max_retry_attempts: u8,
        deadline_millis: u64,
    },
}

/// Pointer-sized, uniquely owned, thread-safe member error for `adapter-discovery-dht`
/// (`Send + Sync + 'static`, `!Clone`, zero `Arc`/`Rc`, zero `std::io::Error` or `tokio` leakage,
/// and zero raw untrusted datagram bytes or secrets; `SW-02@v2`, `XA-04@v4`).
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v2, XA-04@v4, BRANCH-ERROR-FROM-UDP-SOCKET-IO, BRANCH-DISPOSITION-PRE-EFFECT-FAILURE, BRANCH-RECOVERY-INSPECT-UDP-BIND, BRANCH-INTO-DISCOVERY-ERROR, BRANCH-ERROR-SOURCE-LEAF-NONE, BRANCH-ERROR-DISPLAY
/// // Contract: DhtDiscoveryError::from_udp_socket_io constructs a pointer-sized error on Bind that maps to PreEffectFailure and InspectUdpBindScope, reports None from Error::source, renders secret-free diagnostics, and converts into DiscoveryError preserving downcast recovery.
/// // Arrange: DhtUdpSocketIoErrorParams for Bind, AddressInUse, and raw_os_code Some(98).
/// // Act: construct DhtDiscoveryError, inspect size, accessors, Error::source, Display, and convert via into_discovery_error.
/// // Assert: size equals pointer width, member is Dht, kind is UdpSocketIo, disposition is PreEffectFailure, recovery_action is InspectUdpBindScope, source is None, Display includes canonical spellings, and DiscoveryError downcasts back to &DhtDiscoveryError.
/// use std::error::Error;
/// use adapter_discovery_dht::error::{
///     DhtDiscoveryError, DhtDiscoveryFailureKind, DhtDiscoveryRecoveryAction,
///     DhtSocketErrorKind, DhtSocketPhase, DhtUdpSocketIoErrorParams,
/// };
/// use discovery_port::declaration::DiscoveryIdentifier;
/// use discovery_port::error::DiscoveryDisposition;
///
/// // Arrange
/// let params = DhtUdpSocketIoErrorParams {
///     phase: DhtSocketPhase::Bind,
///     io_kind: DhtSocketErrorKind::AddressInUse,
///     raw_os_code: Some(98),
/// };
///
/// // Act
/// let error = DhtDiscoveryError::from_udp_socket_io(params);
/// let rendered = error.to_string();
/// let std_source_is_none = error.source().is_none();
/// let family_error = error.into_discovery_error();
/// let recovered = family_error.downcast_member_source::<DhtDiscoveryError>();
///
/// // Assert
/// assert_eq!(
///     std::mem::size_of::<DhtDiscoveryError>(),
///     std::mem::size_of::<usize>()
/// );
/// assert!(std_source_is_none);
/// assert!(rendered.contains("dht"));
/// assert!(rendered.contains("udp_socket_io"));
/// assert!(rendered.contains("pre_effect_failure"));
/// assert!(rendered.contains("inspect_udp_bind_scope"));
/// assert!(rendered.contains("bind"));
/// assert!(rendered.contains("address_in_use"));
/// assert_eq!(family_error.disposition(), DiscoveryDisposition::PreEffectFailure);
/// assert_eq!(family_error.member(), Some(DiscoveryIdentifier::Dht));
/// assert_eq!(recovered.map(DhtDiscoveryError::kind), Some(DhtDiscoveryFailureKind::UdpSocketIo));
/// assert_eq!(
///     recovered.map(DhtDiscoveryError::recovery_action),
///     Some(DhtDiscoveryRecoveryAction::InspectUdpBindScope)
/// );
/// assert_eq!(recovered.and_then(DhtDiscoveryError::socket_phase), Some(DhtSocketPhase::Bind));
/// assert_eq!(
///     recovered.and_then(DhtDiscoveryError::socket_error_kind),
///     Some(DhtSocketErrorKind::AddressInUse)
/// );
/// assert_eq!(recovered.and_then(DhtDiscoveryError::raw_os_code), Some(98));
/// ```
///
/// ```
/// // Covers: SW-02@v2, XA-04@v4, BRANCH-ERROR-FROM-DECLARATION, BRANCH-DISPOSITION-VALUE-REFUSAL, BRANCH-RECOVERY-CLOCK-OR-DECLARATION, BRANCH-ERROR-SOURCE-DEPENDENCY, BRANCH-INTO-DISCOVERY-ERROR
/// // Contract: DhtDiscoveryError::from_declaration_error preserves DhtDiscoveryDeclarationError unchanged across declaration_error(), Error::source(), and into_discovery_error() downcasting.
/// // Arrange: DhtDeclarationInvariantErrorParams wrapping DhtDiscoveryDeclarationError::PlanExcludesDhtSource.
/// // Act: construct DhtDiscoveryError, inspect accessors and Error::source(), and convert via into_discovery_error().
/// // Assert: disposition is ValueRefusal, recovery_action is CheckClockOrDeclarationConfig, declaration_error() and Error::source() return PlanExcludesDhtSource, and DiscoveryError downcasts back to &DhtDiscoveryError with the same inner cause.
/// use std::error::Error;
/// use adapter_discovery_dht::declaration::DhtDiscoveryDeclarationError;
/// use adapter_discovery_dht::error::{
///     DhtDeclarationInvariantErrorParams, DhtDiscoveryError, DhtDiscoveryFailureKind,
///     DhtDiscoveryRecoveryAction,
/// };
/// use discovery_port::error::DiscoveryDisposition;
///
/// // Arrange
/// let expected_inner = DhtDiscoveryDeclarationError::PlanExcludesDhtSource;
/// let error = DhtDiscoveryError::from_declaration_error(DhtDeclarationInvariantErrorParams {
///     source: expected_inner.clone(),
/// });
///
/// // Act
/// let kind = error.kind();
/// let disposition = error.disposition();
/// let recovery = error.recovery_action();
/// let direct_inner = error.declaration_error().cloned();
/// let std_source = error
///     .source()
///     .and_then(|src| src.downcast_ref::<DhtDiscoveryDeclarationError>())
///     .cloned();
/// let family_error = error.into_discovery_error();
/// let recovered_inner = family_error
///     .downcast_member_source::<DhtDiscoveryError>()
///     .and_then(DhtDiscoveryError::declaration_error);
///
/// // Assert
/// assert_eq!(kind, DhtDiscoveryFailureKind::DeclarationInvariant);
/// assert_eq!(disposition, DiscoveryDisposition::ValueRefusal);
/// assert_eq!(
///     recovery,
///     DhtDiscoveryRecoveryAction::CheckClockOrDeclarationConfig
/// );
/// assert_eq!(direct_inner.as_ref(), Some(&expected_inner));
/// assert_eq!(std_source.as_ref(), Some(&expected_inner));
/// assert_eq!(recovered_inner, Some(&expected_inner));
/// ```
#[derive(Debug)]
pub struct DhtDiscoveryError {
    pub(super) repr: Box<DhtDiscoveryErrorRepr>,
}
