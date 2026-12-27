//! Public closed identifier enums, constructor parameter structs, and uniquely owned pointer-sized
//! [`PexDiscoveryError`] surface for [`super`].

use clock_port::declaration::ClockOperationKind;
use clock_port::error::ClockError;

/// Closed failure-classification identifier for every [`PexDiscoveryError`] variant (`SW-02@v2`, `XA-04@v4`).
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v2, XA-04@v4, BRANCH-PEX-ERROR-IDENTIFIER-SPELLING, BRANCH-PEX-ERROR-CLOSED-SET-ORDER
/// // Contract: PexDiscoveryErrorKind::name maps all five variants to distinct canonical snake-case spellings and ALL is strictly ascending under Ord.
/// // Arrange: PexDiscoveryErrorKind::ALL.
/// // Act: project name() across ALL and collect reversed ALL into a BTreeSet.
/// // Assert: spellings match the five canonical names and BTreeSet reproduces ALL.
/// use std::collections::BTreeSet;
/// use adapter_discovery_pex::error::PexDiscoveryErrorKind;
///
/// // Arrange
/// let all = PexDiscoveryErrorKind::ALL;
///
/// // Act
/// let names: Vec<&'static str> = all.into_iter().map(PexDiscoveryErrorKind::name).collect();
/// let ordered: Vec<PexDiscoveryErrorKind> = all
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
///         "socket_transport",
///         "protocol_framing",
///         "unsupported_target",
///         "call_deadline_exceeded",
///         "inner_clock",
///     ]
/// );
/// assert_eq!(ordered, all);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PexDiscoveryErrorKind {
    /// Local OS socket or runtime transport fault (`"socket_transport"`).
    SocketTransport,
    /// Untrusted BEP-11 `ut_pex` framing or payload refusal (`"protocol_framing"`).
    ProtocolFraming,
    /// Query target incompatible with BEP-11 peer exchange (`"unsupported_target"`).
    UnsupportedTarget,
    /// Configured per-call deadline exceeded before completion (`"call_deadline_exceeded"`).
    CallDeadlineExceeded,
    /// Upstream `clock-port` dependency failure (`"inner_clock"`).
    InnerClock,
}

/// Closed socket operation kind identifying where a [`PexDiscoveryErrorKind::SocketTransport`] fault occurred.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PexSocketOperationKind {
    /// Local socket bind operation (`"bind"`).
    Bind,
    /// Outbound peer socket connect operation (`"connect"`).
    Connect,
    /// Outbound BEP-11 message send operation (`"send"`).
    Send,
    /// Inbound BEP-11 message receive operation (`"receive"`).
    Receive,
    /// Socket option configuration operation (`"set_socket_option"`).
    SetSocketOption,
}

/// Closed socket failure classification confining OS and runtime transport faults inside `adapter-discovery-pex`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PexSocketFailureClass {
    /// OS denied permission for the socket operation (`"permission_denied"`).
    PermissionDenied,
    /// Requested local socket address is already in use (`"address_in_use"`).
    AddressInUse,
    /// Requested socket address is unavailable (`"address_unavailable"`).
    AddressUnavailable,
    /// Target network is unreachable (`"network_unreachable"`).
    NetworkUnreachable,
    /// Peer refused or reset the transport connection (`"connection_refused_or_reset"`).
    ConnectionRefusedOrReset,
    /// Socket operation timed out (`"timed_out"`).
    TimedOut,
    /// Async socket runtime handle or driver is unavailable (`"runtime_unavailable"`).
    RuntimeUnavailable,
    /// Any other unclassified OS I/O error (`"other_io"`).
    OtherIo,
}

/// Closed BEP-11 `ut_pex` protocol framing refusal reason (`SW-02@v2`, `XA-04@v4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PexProtocolRefusalReason {
    /// Incoming frame exceeded the configured `max_pex_message_bytes` ceiling (`"frame_exceeds_max_byte_length"`).
    FrameExceedsMaxByteLength,
    /// Incoming `ut_pex` payload failed bencode decoding (`"malformed_bencode"`).
    MalformedBencode,
    /// BEP-10/BEP-11 extension header was malformed or inconsistent (`"invalid_extension_header"`).
    InvalidExtensionHeader,
    /// Compact IPv4/IPv6 peer list length or encoding was invalid (`"malformed_compact_peer_list"`).
    MalformedCompactPeerList,
    /// Decoded peer candidates exceeded the configured per-query ceiling (`"candidate_batch_exceeds_limit"`).
    CandidateBatchExceedsLimit,
}

/// Closed query-target refusal reason for unsupported PEX discovery targets (`SW-02@v2`, `XA-04@v4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PexTargetRefusalReason {
    /// Locator kind is not supported by BEP-11 peer exchange (`"unsupported_locator_kind"`).
    UnsupportedLocatorKind,
    /// Target locator lacks the required 20-byte BitTorrent v1 infohash (`"missing_infohash"`).
    MissingInfohash,
    /// No admitted seed peers are available to initiate peer exchange (`"no_admitted_seed_peers"`).
    NoAdmittedSeedPeers,
}

/// Closed secret-free recovery action paired with every [`PexDiscoveryError`] (`XA-04@v4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PexRecoveryAction {
    /// Retry within the configured `XA-10` backoff ceiling while sibling discovery sources remain active (`"retry_within_backoff_ceiling"`).
    RetryWithinBackoffCeiling,
    /// Discard the malformed peer frame and continue discovery with other peers (`"isolate_peer_and_continue_discovery"`).
    IsolatePeerAndContinueDiscovery,
    /// Inspect locator compatibility and admitted PEX settings without relaxing admission (`"check_locator_compatibility_and_settings"`).
    CheckLocatorCompatibilityAndSettings,
    /// Inspect the upstream `clock-port` service and retry (`"inspect_clock_service_and_retry"`).
    InspectClockServiceAndRetry,
}

/// Constructor parameters for [`PexDiscoveryError::socket_transport`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PexSocketTransportErrorParams {
    /// Closed socket operation during which the transport fault occurred.
    pub operation: PexSocketOperationKind,
    /// Closed socket failure class confining the OS or runtime error.
    pub failure_class: PexSocketFailureClass,
}

/// Constructor parameters for [`PexDiscoveryError::protocol_framing`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PexProtocolFramingErrorParams {
    /// Closed BEP-11 `ut_pex` framing or payload refusal reason.
    pub reason: PexProtocolRefusalReason,
    /// Optional observed wire frame byte length without retaining untrusted bytes.
    pub observed_byte_length: Option<usize>,
}

/// Constructor parameters for [`PexDiscoveryError::unsupported_target`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PexUnsupportedTargetErrorParams {
    /// Closed query-target refusal reason.
    pub reason: PexTargetRefusalReason,
}

/// Constructor parameters for [`PexDiscoveryError::call_deadline_exceeded`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PexCallDeadlineExceededErrorParams {
    /// Configured operational call deadline ceiling in milliseconds (zero measured elapsed duration).
    pub deadline_millis: u64,
}

/// Constructor parameters for [`PexDiscoveryError::inner_clock`].
#[derive(Debug, PartialEq, Eq)]
pub struct PexInnerClockErrorParams {
    /// Cohesive `clock-port` operation that failed.
    pub operation: ClockOperationKind,
    /// Uniquely owned inner [`ClockError`] preserved unchanged for typed downcasting.
    pub source: ClockError,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum PexDiscoveryErrorRepr {
    SocketTransport {
        operation: PexSocketOperationKind,
        failure_class: PexSocketFailureClass,
    },
    ProtocolFraming {
        reason: PexProtocolRefusalReason,
        observed_byte_length: Option<usize>,
    },
    UnsupportedTarget {
        reason: PexTargetRefusalReason,
    },
    CallDeadlineExceeded {
        deadline_millis: u64,
    },
    InnerClock {
        operation: ClockOperationKind,
        source: ClockError,
    },
}

/// Uniquely owned, pointer-sized, thread-safe member error for `adapter-discovery-pex`
/// (`Send + Sync + 'static`, `!Clone`, zero `Default`, zero `Arc`/`Rc`, zero `unsafe`, zero raw secrets).
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v2, XA-04@v4, BRANCH-PEX-ERROR-CONSTRUCT-SOCKET-TRANSPORT, BRANCH-PEX-ERROR-INSPECT-MEMBER-AND-KIND, BRANCH-PEX-ERROR-DISPOSITION-PRE-EFFECT-FAILURE, BRANCH-PEX-ERROR-RECOVERY-RETRY-BACKOFF, BRANCH-PEX-ERROR-INTO-DISCOVERY-ERROR-PRE-EFFECT-FAILURE
/// // Contract: PexDiscoveryError::socket_transport constructs a pointer-sized error classified as PreEffectFailure with RetryWithinBackoffCeiling recovery and converts into DiscoveryError preserving &PexDiscoveryError downcasting.
/// // Arrange: PexSocketTransportErrorParams for Connect + TimedOut.
/// // Act: construct PexDiscoveryError::socket_transport, inspect accessors, convert via into_discovery_error, and downcast_member_source::<PexDiscoveryError>.
/// // Assert: size equals usize, member is Pex, kind is SocketTransport, disposition is PreEffectFailure, recovery is RetryWithinBackoffCeiling, and DiscoveryError downcasts back to the equal PexDiscoveryError.
/// use adapter_discovery_pex::error::{
///     PexDiscoveryError, PexDiscoveryErrorKind, PexRecoveryAction, PexSocketFailureClass,
///     PexSocketOperationKind, PexSocketTransportErrorParams,
/// };
/// use discovery_port::declaration::DiscoveryIdentifier;
/// use discovery_port::error::{DiscoveryDisposition, DiscoveryErrorCauseKind};
///
/// // Arrange
/// let params = PexSocketTransportErrorParams {
///     operation: PexSocketOperationKind::Connect,
///     failure_class: PexSocketFailureClass::TimedOut,
/// };
/// let expected = PexDiscoveryError::socket_transport(params);
///
/// // Act
/// let error = PexDiscoveryError::socket_transport(params);
/// let member = error.member();
/// let kind = error.kind();
/// let disposition = error.discovery_disposition();
/// let recovery = error.recovery_action();
/// let discovery_error = error.into_discovery_error();
/// let recovered = discovery_error.downcast_member_source::<PexDiscoveryError>();
///
/// // Assert
/// assert_eq!(
///     std::mem::size_of::<PexDiscoveryError>(),
///     std::mem::size_of::<usize>()
/// );
/// assert_eq!(member, DiscoveryIdentifier::Pex);
/// assert_eq!(kind, PexDiscoveryErrorKind::SocketTransport);
/// assert_eq!(disposition, DiscoveryDisposition::PreEffectFailure);
/// assert_eq!(recovery, PexRecoveryAction::RetryWithinBackoffCeiling);
/// assert_eq!(discovery_error.member(), Some(DiscoveryIdentifier::Pex));
/// assert_eq!(
///     discovery_error.disposition(),
///     DiscoveryDisposition::PreEffectFailure
/// );
/// assert_eq!(
///     discovery_error.cause_kind(),
///     DiscoveryErrorCauseKind::OpaqueMemberSource
/// );
/// assert_eq!(recovered, Some(&expected));
/// ```
#[derive(Debug)]
pub struct PexDiscoveryError {
    pub(super) repr: Box<PexDiscoveryErrorRepr>,
}
