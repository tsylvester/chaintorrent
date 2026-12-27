//! Closed tracker error identifier enums, constructor parameter structs, private boxed
//! representation, and uniquely owned thread-safe [`TrackerDiscoveryError`] surface for [`super`].

use clock_port::declaration::ClockOperationKind;
use clock_port::error::ClockError;

/// Closed discriminant classifying every [`TrackerDiscoveryError`] failure category (`SW-02@v2`,
/// `XA-04@v4`).
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v2, XA-04@v4, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING, BRANCH-KIND-DEFAULT-DISPOSITION-VALUE-REFUSAL, BRANCH-KIND-DEFAULT-DISPOSITION-PRE-EFFECT
/// // Contract: TrackerDiscoveryErrorKind::ALL is strictly ascending under Ord, maps each variant to its canonical snake-case name(), and classifies ValueRefusal vs PreEffectFailure default dispositions.
/// // Arrange: TrackerDiscoveryErrorKind::ALL and representative ValueRefusal and PreEffectFailure kinds.
/// // Act: inspect name() and default_disposition() on ProtocolResponse and SocketTransport and verify ascending Ord across ALL.
/// // Assert: ALL is strictly ascending, ProtocolResponse renders "protocol_response" with ValueRefusal, and SocketTransport renders "socket_transport" with PreEffectFailure.
/// use adapter_discovery_tracker::error::TrackerDiscoveryErrorKind;
/// use discovery_port::error::DiscoveryDisposition;
///
/// // Arrange
/// let all = TrackerDiscoveryErrorKind::ALL;
/// let protocol = TrackerDiscoveryErrorKind::ProtocolResponse;
/// let socket = TrackerDiscoveryErrorKind::SocketTransport;
///
/// // Act
/// let strictly_ascending = all.windows(2).all(|pair| pair[0] < pair[1]);
/// let protocol_name = protocol.name();
/// let protocol_disposition = protocol.default_disposition();
/// let socket_name = socket.name();
/// let socket_disposition = socket.default_disposition();
///
/// // Assert
/// assert!(strictly_ascending);
/// assert_eq!(protocol_name, "protocol_response");
/// assert_eq!(protocol_disposition, DiscoveryDisposition::ValueRefusal);
/// assert_eq!(socket_name, "socket_transport");
/// assert_eq!(socket_disposition, DiscoveryDisposition::PreEffectFailure);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TrackerDiscoveryErrorKind {
    /// Local TCP/UDP socket bind, connect, send, or receive fault (`"socket_transport"`).
    SocketTransport,
    /// Untrusted HTTP (BEP-3) or UDP (BEP-15) tracker protocol or response refusal (`"protocol_response"`).
    ProtocolResponse,
    /// Query-form, output-codec, BitTorrent v1 infohash, or endpoint-availability refusal (`"target_refusal"`).
    TargetRefusal,
    /// Per-call announce deadline elapsed before response completion (`"call_deadline_exceeded"`).
    CallDeadlineExceeded,
    /// Propagated inner [`ClockError`] from `clock-port` (`"inner_clock_failure"`).
    InnerClockFailure,
}

/// Closed two-protocol tracker transport scheme identifier (`"http"` or `"udp"`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TrackerProtocolScheme {
    /// BEP-3 HTTP/HTTPS tracker announce transport (`"http"`).
    Http,
    /// BEP-15 binary UDP tracker announce transport (`"udp"`).
    Udp,
}

/// Closed local socket lifecycle stage classifying transport faults without leaking OS or vendor
/// socket types.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TrackerSocketStage {
    /// Local socket bind stage (`"bind"`).
    Bind,
    /// Remote tracker socket connect stage (`"connect"`).
    Connect,
    /// Tracker request write/send stage (`"send"`).
    Send,
    /// Tracker response read/receive stage (`"receive"`).
    Receive,
}

/// Closed HTTP (BEP-3) and UDP (BEP-15) tracker protocol and response refusal reason identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TrackerProtocolRefusalReason {
    /// HTTP tracker returned a non-200 status code (`"http_status_rejected"`).
    HttpStatusRejected,
    /// HTTP tracker returned syntactically invalid bencode (`"malformed_bencode"`).
    MalformedBencode,
    /// Tracker returned an explicit failure-reason response (`"tracker_failure_reason"`).
    TrackerFailureReason,
    /// Received tracker response frame was truncated below required length (`"truncated_frame"`).
    TruncatedFrame,
    /// Received tracker response exceeded the configured byte ceiling (`"oversized_response"`).
    OversizedResponse,
    /// UDP tracker response transaction ID disagreed with the request (`"transaction_id_mismatch"`).
    TransactionIdMismatch,
    /// UDP tracker response carried an unexpected action code (`"unexpected_action"`).
    UnexpectedAction,
    /// Decoded tracker peer list was structurally malformed (`"malformed_peer_list"`).
    MalformedPeerList,
}

/// Closed query-form, output-codec, infohash, and endpoint-availability refusal reason identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TrackerTargetRefusalReason {
    /// Received query form is not in the tracker adapter's accepted query-form set (`"unaccepted_query_form"`).
    UnacceptedQueryForm,
    /// Requested output codec is not supported by the tracker adapter (`"unsupported_output_codec"`).
    UnsupportedOutputCodec,
    /// Query locator lacked a 20-byte BitTorrent v1 infohash (`"missing_bittorrent_v1_infohash"`).
    MissingBitTorrentV1Infohash,
    /// Admitted tracker settings contained no usable tracker endpoints (`"no_admitted_tracker_endpoints"`).
    NoAdmittedTrackerEndpoints,
}

/// Constructor parameters for [`TrackerDiscoveryError::socket_transport`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrackerSocketTransportErrorParams {
    /// Tracker transport protocol scheme (`Http` or `Udp`).
    pub scheme: TrackerProtocolScheme,
    /// Local socket operation stage that failed.
    pub stage: TrackerSocketStage,
    /// Zero-based index into the admitted tracker endpoint list.
    pub endpoint_index: usize,
}

/// Constructor parameters for [`TrackerDiscoveryError::protocol_response`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrackerProtocolResponseErrorParams {
    /// Tracker transport protocol scheme (`Http` or `Udp`).
    pub scheme: TrackerProtocolScheme,
    /// Closed protocol/response refusal reason.
    pub reason: TrackerProtocolRefusalReason,
    /// Zero-based index into the admitted tracker endpoint list.
    pub endpoint_index: usize,
    /// Optional HTTP status code when `reason` is HTTP-status related.
    pub status_code: Option<u16>,
}

/// Constructor parameters for [`TrackerDiscoveryError::target_refusal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrackerTargetRefusalErrorParams {
    /// Closed query/target refusal reason.
    pub reason: TrackerTargetRefusalReason,
}

/// Constructor parameters for [`TrackerDiscoveryError::call_deadline_exceeded`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrackerCallDeadlineErrorParams {
    /// Tracker transport protocol scheme (`Http` or `Udp`).
    pub scheme: TrackerProtocolScheme,
    /// Zero-based index into the admitted tracker endpoint list.
    pub endpoint_index: usize,
    /// Elapsed call deadline ceiling in milliseconds.
    pub deadline_millis: u64,
}

/// Constructor parameters for [`TrackerDiscoveryError::inner_clock_failure`].
#[derive(Debug, PartialEq, Eq)]
pub struct TrackerInnerClockErrorParams {
    /// Clock operation kind active when the inner `clock-port` call failed.
    pub operation: ClockOperationKind,
    /// Uniquely owned inner [`ClockError`] preserved unchanged.
    pub source: ClockError,
}

#[derive(Debug)]
pub(super) enum TrackerDiscoveryErrorRepr {
    SocketTransport {
        scheme: TrackerProtocolScheme,
        stage: TrackerSocketStage,
        endpoint_index: usize,
    },
    ProtocolResponse {
        scheme: TrackerProtocolScheme,
        reason: TrackerProtocolRefusalReason,
        endpoint_index: usize,
        status_code: Option<u16>,
    },
    TargetRefusal {
        reason: TrackerTargetRefusalReason,
    },
    CallDeadlineExceeded {
        scheme: TrackerProtocolScheme,
        endpoint_index: usize,
        deadline_millis: u64,
    },
    InnerClockFailure {
        operation: ClockOperationKind,
        source: ClockError,
    },
}

/// Uniquely owned, pointer-sized, thread-safe member error for `adapter-discovery-tracker`
/// (`Send + Sync + 'static`, `!Clone`, zero `Arc`/`Rc`, zero `unsafe`, zero raw secrets).
///
/// # Examples
///
/// ```
/// // Covers: SW-02@v2, XA-04@v4, BRANCH-TRACKER-ERROR-PROTOCOL-RESPONSE, BRANCH-TRACKER-ERROR-DISPOSITION-VALUE-REFUSAL, BRANCH-TRACKER-ERROR-INSPECT-PRESENT, BRANCH-TRACKER-ERROR-INSPECT-ABSENT, BRANCH-TRACKER-ERROR-INTO-DISCOVERY-VALUE-REFUSAL, BRANCH-TRACKER-ERROR-DISPLAY-NON-CLOCK, BRANCH-TRACKER-ERROR-SOURCE-NONE
/// // Contract: TrackerDiscoveryError::protocol_response constructs a pointer-sized ValueRefusal error carrying protocol metadata with None Error::source and converts into DiscoveryError attributed to DiscoveryIdentifier::Tracker with typed reference downcasting.
/// // Arrange: TrackerProtocolResponseErrorParams for HTTP HttpStatusRejected at endpoint_index 1 with status_code Some(503), plus expected whole TrackerDiscoveryError and DiscoveryError values.
/// // Act: construct TrackerDiscoveryError::protocol_response, inspect accessors/Display/Error::source, convert via into_discovery_error, and downcast_member_source::<TrackerDiscoveryError>().
/// // Assert: TrackerDiscoveryError is pointer-sized, kind/disposition/accessors match, Error::source is None, Display renders canonical names, and DiscoveryError equals the expected whole outer error with recoverable whole TrackerDiscoveryError.
/// use std::error::Error;
/// use adapter_discovery_tracker::error::{
///     TrackerDiscoveryError, TrackerDiscoveryErrorKind, TrackerProtocolRefusalReason,
///     TrackerProtocolResponseErrorParams, TrackerProtocolScheme,
/// };
/// use discovery_port::declaration::DiscoveryIdentifier;
/// use discovery_port::error::{
///     DiscoveryDisposition, DiscoveryError, DiscoveryMemberSourceErrorParams,
/// };
///
/// // Arrange
/// let params = TrackerProtocolResponseErrorParams {
///     scheme: TrackerProtocolScheme::Http,
///     reason: TrackerProtocolRefusalReason::HttpStatusRejected,
///     endpoint_index: 1,
///     status_code: Some(503),
/// };
/// let expected_tracker_err = TrackerDiscoveryError::protocol_response(params);
/// let expected_discovery_err =
///     DiscoveryError::from_member_source(DiscoveryMemberSourceErrorParams {
///         disposition: DiscoveryDisposition::ValueRefusal,
///         member: DiscoveryIdentifier::Tracker,
///         source: Box::new(TrackerDiscoveryError::protocol_response(params)),
///     });
///
/// // Act
/// let err = TrackerDiscoveryError::protocol_response(params);
/// let rendered = err.to_string();
/// let has_source = err.source().is_some();
/// let kind = err.kind();
/// let disposition = err.disposition();
/// let scheme = err.scheme();
/// let reason = err.protocol_refusal_reason();
/// let status_code = err.status_code();
/// let deadline = err.deadline_millis();
/// let discovery_err = err.into_discovery_error();
/// let recovered = discovery_err.downcast_member_source::<TrackerDiscoveryError>();
///
/// // Assert
/// assert_eq!(
///     std::mem::size_of::<TrackerDiscoveryError>(),
///     std::mem::size_of::<usize>()
/// );
/// assert_eq!(kind, TrackerDiscoveryErrorKind::ProtocolResponse);
/// assert_eq!(disposition, DiscoveryDisposition::ValueRefusal);
/// assert_eq!(scheme, Some(TrackerProtocolScheme::Http));
/// assert_eq!(reason, Some(TrackerProtocolRefusalReason::HttpStatusRejected));
/// assert_eq!(status_code, Some(503));
/// assert_eq!(deadline, None);
/// assert!(!has_source);
/// assert!(rendered.contains("protocol_response"));
/// assert!(rendered.contains("http_status_rejected"));
/// assert_eq!(discovery_err, expected_discovery_err);
/// assert_eq!(recovered, Some(&expected_tracker_err));
/// ```
///
/// ```
/// // Covers: SW-02@v2, XA-04@v4, BRANCH-TRACKER-ERROR-INNER-CLOCK, BRANCH-TRACKER-ERROR-DISPOSITION-PRE-EFFECT, BRANCH-TRACKER-ERROR-INTO-DISCOVERY-PRE-EFFECT, BRANCH-TRACKER-ERROR-DISPLAY-INNER-CLOCK, BRANCH-TRACKER-ERROR-SOURCE-INNER-CLOCK
/// // Contract: TrackerDiscoveryError::inner_clock_failure preserves ClockError unchanged via Error::source and converts into PreEffectFailure DiscoveryError while retaining multi-hop ClockError downcasting.
/// // Arrange: PreEffectFailure ClockError wrapping ClockDeclarationError::ZeroRetryDelay under ClockOperationKind::RetryBackoffWait, plus expected whole outer and inner error values.
/// // Act: construct TrackerDiscoveryError::inner_clock_failure, inspect Display, inner_clock_error, and Error::source, convert via into_discovery_error, and traverse DiscoveryError -> TrackerDiscoveryError -> ClockError.
/// // Assert: Display includes canonical spellings, inner_clock_error and Error::source recover the whole ClockError, and DiscoveryError equals the expected whole PreEffectFailure error with recoverable whole TrackerDiscoveryError, ClockError, and ClockDeclarationError.
/// use std::error::Error;
/// use adapter_discovery_tracker::error::{
///     TrackerDiscoveryError, TrackerInnerClockErrorParams,
/// };
/// use clock_port::declaration::{ClockDeclarationError, ClockOperationKind};
/// use clock_port::error::{
///     ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams,
/// };
/// use discovery_port::declaration::DiscoveryIdentifier;
/// use discovery_port::error::{
///     DiscoveryDisposition, DiscoveryError, DiscoveryMemberSourceErrorParams,
/// };
///
/// // Arrange
/// let make_clock_err = || {
///     ClockError::new(ClockErrorConstructorParams {
///         disposition: ClockDisposition::PreEffectFailure,
///         cause: ClockErrorCause::from_member_error(ClockDeclarationError::ZeroRetryDelay),
///     })
/// };
/// let expected_clock_err = make_clock_err();
/// let expected_tracker_err =
///     TrackerDiscoveryError::inner_clock_failure(TrackerInnerClockErrorParams {
///         operation: ClockOperationKind::RetryBackoffWait,
///         source: make_clock_err(),
///     });
/// let expected_discovery_err =
///     DiscoveryError::from_member_source(DiscoveryMemberSourceErrorParams {
///         disposition: DiscoveryDisposition::PreEffectFailure,
///         member: DiscoveryIdentifier::Tracker,
///         source: Box::new(TrackerDiscoveryError::inner_clock_failure(
///             TrackerInnerClockErrorParams {
///                 operation: ClockOperationKind::RetryBackoffWait,
///                 source: make_clock_err(),
///             },
///         )),
///     });
///
/// // Act
/// let err = TrackerDiscoveryError::inner_clock_failure(TrackerInnerClockErrorParams {
///     operation: ClockOperationKind::RetryBackoffWait,
///     source: make_clock_err(),
/// });
/// let rendered = err.to_string();
/// let inner_clock_matches = err.inner_clock_error() == Some(&expected_clock_err);
/// let direct_clock_matches = err
///     .source()
///     .and_then(|source| source.downcast_ref::<ClockError>())
///     == Some(&expected_clock_err);
/// let discovery_err = err.into_discovery_error();
/// let recovered_tracker = discovery_err.downcast_member_source::<TrackerDiscoveryError>();
/// let recovered_clock = recovered_tracker
///     .and_then(|tracker_err| tracker_err.source())
///     .and_then(|source| source.downcast_ref::<ClockError>());
///
/// // Assert
/// assert!(rendered.contains("inner_clock_failure"));
/// assert!(rendered.contains("retry_backoff_wait"));
/// assert!(inner_clock_matches);
/// assert!(direct_clock_matches);
/// assert_eq!(discovery_err, expected_discovery_err);
/// assert_eq!(recovered_tracker, Some(&expected_tracker_err));
/// assert_eq!(recovered_clock, Some(&expected_clock_err));
/// assert_eq!(
///     recovered_clock.and_then(|c| c.downcast_member_source::<ClockDeclarationError>()),
///     Some(&ClockDeclarationError::ZeroRetryDelay)
/// );
/// ```
#[derive(Debug)]
pub struct TrackerDiscoveryError {
    pub(super) repr: Box<TrackerDiscoveryErrorRepr>,
}

const _: () = assert!(
    std::mem::size_of::<TrackerDiscoveryError>() == std::mem::size_of::<usize>(),
    "TrackerDiscoveryError must remain pointer-sized"
);
const _: () = assert!(
    std::mem::size_of::<TrackerDiscoveryError>() <= 128,
    "TrackerDiscoveryError must remain within clippy::result_large_err bounds"
);
