//! Closed-set adapter error identifiers, uniquely owned [`UnixSocketIpcErrorCause`], move-only parameter and decomposition records, and pointer-sized [`UnixSocketIpcError`] types for [`super`].

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use entropy_port::declaration::EntropyIdentifier;
use entropy_port::error::EntropyError;
use ipc_port::declaration::{
    IpcDeclarationError, IpcFrameDirection, IpcOperationIdentifier, IpcPresenceConfirmationSurface,
};
use ipc_port::error::IpcUnconsumedInputs;

/// Closed identifier domain naming the closed-set error vocabularies owned by [`super`].
///
/// # Examples
///
/// ```
/// // Covers: XA-04, BRANCH-ERROR-CLOSED-SET-ORDER-AND-NAME
/// // Contract: UnixSocketIpcErrorDomain::ALL is strictly ascending and name()/Display emit canonical lowercase snake-case spellings.
/// // Arrange: iterate over UnixSocketIpcErrorDomain::ALL.
/// // Act: collect name() and Display strings for every variant.
/// // Assert: spellings equal ["socket_operation", "os_failure_kind", "cause_kind"] and ALL is strictly ascending.
/// use adapter_ipc_unix_socket::error::UnixSocketIpcErrorDomain;
///
/// // Arrange
/// let all = UnixSocketIpcErrorDomain::ALL;
///
/// // Act
/// let names: Vec<&'static str> = all.iter().map(|domain| domain.name()).collect();
/// let displayed: Vec<String> = all.iter().map(ToString::to_string).collect();
///
/// // Assert
/// assert_eq!(
///     names,
///     vec!["socket_operation", "os_failure_kind", "cause_kind"]
/// );
/// assert_eq!(displayed, names);
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UnixSocketIpcErrorDomain {
    /// Domain of [`UnixSocketOperation`] (`"socket_operation"`).
    SocketOperation,
    /// Domain of [`UnixSocketOsFailureKind`] (`"os_failure_kind"`).
    OsFailureKind,
    /// Domain of [`UnixSocketIpcCauseKind`] (`"cause_kind"`).
    CauseKind,
}

/// Closed local Unix domain socket adapter execution stage for [`UnixSocketIpcErrorCause::OsTransport`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UnixSocketOperation {
    /// Private `0o700` runtime socket directory creation or permission verification (`"runtime_directory_setup"`).
    RuntimeDirectorySetup,
    /// Private `0o600` Unix domain socket bind and listen initialization (`"socket_bind_and_listen"`).
    SocketBindAndListen,
    /// Local Unix domain socket client connection establishment (`"socket_connect"`).
    SocketConnect,
    /// OS peer-credential (`UID`/`GID`) or user-only token-file verification (`"peer_credential_verification"`).
    PeerCredentialVerification,
    /// Bounded canonical wire frame send or receive exchange (`"frame_exchange"`).
    FrameExchange,
    /// Daemon-owned `XA-02@v2` `SingleUsePresenceNonce` generation over `entropy-port` (`"presence_nonce_generation"`).
    PresenceNonceGeneration,
}

/// Closed classification of OS Unix domain socket failures confining raw file descriptors and `std::io::Error` locally.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UnixSocketOsFailureKind {
    /// POSIX `0o700`/`0o600` permission or ownership isolation violation (`"permission_or_ownership_violation"`).
    PermissionOrOwnershipViolation,
    /// OS peer-credential check rejected caller identity (`"peer_credentials_rejected"`).
    PeerCredentialsRejected,
    /// User-only token-file authentication verification failed (`"token_file_verification_failed"`).
    TokenFileVerificationFailed,
    /// Local daemon Unix domain socket endpoint was absent or refused connection (`"endpoint_unavailable"`).
    EndpointUnavailable,
    /// Local peer closed the Unix domain socket connection unexpectedly mid-exchange (`"connection_closed_unexpectedly"`).
    ConnectionClosedUnexpectedly,
    /// Classified local Unix domain socket read or write I/O error (`"socket_io_failed"`).
    SocketIoFailed,
    /// Bounded per-call process-boundary deadline elapsed before completion (`"call_deadline_exceeded"`).
    CallDeadlineExceeded,
    /// Adapter transport was closed prior to completing the local call (`"transport_closed"`).
    TransportClosed,
}

/// Closed bounded resource ceiling kind saturated during local Unix domain socket IPC execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UnixSocketResourceCeiling {
    /// Outside-fed inbound IPC frame queue depth ceiling (`"inbound_queue_depth"`).
    InboundQueueDepth,
    /// Bounded concurrent local Unix domain socket connection ceiling (`"concurrent_connections"`).
    ConcurrentConnections,
    /// Bounded pending daemon-owned `XA-02@v2` presence-nonce table ceiling (`"pending_presence_nonces"`).
    PendingPresenceNonces,
}

/// Closed cause-arm discriminant for [`UnixSocketIpcErrorCause`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UnixSocketIpcCauseKind {
    /// Classified OS Unix domain socket transport or authentication failure (`"os_transport"`).
    OsTransport,
    /// Untrusted wire frame length prefix exceeding pre-parse bounds (`"pre_parse_frame_bound_exceeded"`).
    PreParseFrameBoundExceeded,
    /// Bounded queue, connection, or pending presence-nonce ceiling saturated (`"resource_ceiling_reached"`).
    ResourceCeilingReached,
    /// Missing, declined, or expired daemon-owned `XA-02@v2` local-presence confirmation (`"presence_confirmation_denied"`).
    PresenceConfirmationDenied,
    /// Preserved inner `entropy-port` failure raised during presence-nonce generation (`"inner_entropy"`).
    InnerEntropy,
    /// Preserved upstream [`ipc_port::declaration`] conformance refusal (`"boundary_declaration"`).
    BoundaryDeclaration,
    /// Preserved upstream [`boundary_wrappers::idempotency_primitives`] refusal (`"idempotency_primitive"`).
    IdempotencyPrimitive,
}

/// Closed uniquely owned cause union for [`UnixSocketIpcError`] (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero OS handles or secret bytes).
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, XA-04, XA-09@v2, BRANCH-CAUSE-PRE-PARSE-FRAME-BOUND-EXCEEDED
/// // Contract: PreParseFrameBoundExceeded classifies as ValueRefusal under FrameBoundaryValidation countering UntrustedFrameAbuse.
/// // Arrange: construct PreParseFrameBoundExceeded for an inbound frame declaring 4096 bytes against a 1024-byte ceiling.
/// // Act: query cause_kind(), pre_effect_disposition(), failed_capability(), recovery_action(), and countered_threat().
/// // Assert: every classification matches the pre-parse frame-boundary refusal contract.
/// use adapter_ipc_unix_socket::error::{UnixSocketIpcCauseKind, UnixSocketIpcErrorCause};
/// use ipc_port::declaration::{IpcFrameDirection, IpcSupplyChainThreatKind};
/// use ipc_port::error::{IpcFailedCapability, IpcPreEffectDisposition, IpcRecoveryAction};
///
/// // Arrange
/// let cause = UnixSocketIpcErrorCause::PreParseFrameBoundExceeded {
///     direction: IpcFrameDirection::Inbound,
///     declared_frame_bytes: 4_096,
///     max_bound_bytes: 1_024,
/// };
///
/// // Act
/// let kind = cause.cause_kind();
/// let disposition = cause.pre_effect_disposition();
/// let capability = cause.failed_capability();
/// let recovery = cause.recovery_action();
/// let threat = cause.countered_threat();
///
/// // Assert
/// assert_eq!(kind, UnixSocketIpcCauseKind::PreParseFrameBoundExceeded);
/// assert_eq!(disposition, IpcPreEffectDisposition::ValueRefusal);
/// assert_eq!(capability, IpcFailedCapability::FrameBoundaryValidation);
/// assert_eq!(recovery, IpcRecoveryAction::SendValidBoundedIpcFrame);
/// assert_eq!(threat, Some(IpcSupplyChainThreatKind::UntrustedFrameAbuse));
/// ```
pub enum UnixSocketIpcErrorCause {
    /// Classified OS Unix domain socket boundary failure confining raw file descriptors, socket paths, and `std::io::Error` locally.
    OsTransport {
        /// Local Unix domain socket execution stage that failed.
        operation: UnixSocketOperation,
        /// Closed OS failure classification.
        failure_kind: UnixSocketOsFailureKind,
        /// Optional configured per-call deadline in milliseconds when applicable.
        deadline_millis: Option<u64>,
    },
    /// Untrusted wire frame length prefix exceeding admitted pre-parse frame bounds ahead of buffer allocation or parsing (`XA-01@v2`, `XA-09@v2`).
    PreParseFrameBoundExceeded {
        /// Direction (`Inbound` or `Outbound`) of the oversized wire frame.
        direction: IpcFrameDirection,
        /// Untrusted frame byte length declared by the wire prefix.
        declared_frame_bytes: u32,
        /// Admitted pre-parse frame size ceiling in bytes.
        max_bound_bytes: u32,
    },
    /// Bounded inbound queue depth, concurrent local connection cap, or pending `XA-02@v2` presence-nonce ceiling saturated (`XA-01@v2`, `XA-02@v2`, `XA-09@v2`).
    ResourceCeilingReached {
        /// Bounded resource ceiling that reached saturation.
        ceiling_kind: UnixSocketResourceCeiling,
        /// Configured ceiling limit.
        limit: u16,
    },
    /// Missing, interactively declined, or expired daemon-owned `XA-02@v2` local-presence confirmation (`XA-02@v2`, `XA-04`, `XA-09@v2`).
    PresenceConfirmationDenied {
        /// Presence-required IPC operation identifier that was denied.
        operation: IpcOperationIdentifier,
        /// Optional daemon-owned interactive confirmation surface involved in the denial.
        surface: Option<IpcPresenceConfirmationSurface>,
        /// `true` when the denial resulted from an expired presence confirmation TTL, `false` when absent or declined.
        expired: bool,
    },
    /// Inner `entropy-port` failure preserved unchanged by value during daemon-issued `SingleUsePresenceNonce` generation (`XA-02@v2`, `XA-04`).
    InnerEntropy {
        /// Selected inner `entropy-port` member identifier that failed.
        inner_member_id: EntropyIdentifier,
        /// Preserved inner `EntropyError` carried unchanged by value.
        source: EntropyError,
    },
    /// Upstream [`ipc_port::declaration`] boundary product or wire-decoding conformance refusal preserved unchanged (`XA-01@v2`, `XA-02@v2`, `XA-09@v2`).
    BoundaryDeclaration(IpcDeclarationError),
    /// Upstream [`boundary_wrappers::idempotency_primitives`] correlation, `StageIdempotencyKey`, or `InputFingerprint` refusal preserved unchanged (`XA-01@v2`, `XA-04`, `XA-09@v2`).
    IdempotencyPrimitive(IdempotencyPrimitiveError),
}

/// Move-only constructor parameters for [`UnixSocketIpcError::new`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub struct UnixSocketIpcErrorConstructorParams {
    /// Classified adapter failure cause.
    pub cause: UnixSocketIpcErrorCause,
    /// Move-only unconsumed boundary inputs preserved for pre-effect caller recovery.
    pub unconsumed_inputs: IpcUnconsumedInputs,
}

/// Move-only constructor parameters for [`UnixSocketIpcError::from_inner_entropy`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub struct InnerEntropyErrorParams {
    /// Selected inner `entropy-port` member identifier that failed.
    pub inner_member_id: EntropyIdentifier,
    /// Preserved inner `EntropyError` carried unchanged by value.
    pub source: EntropyError,
    /// Move-only unconsumed boundary inputs preserved for pre-effect caller recovery.
    pub unconsumed_inputs: IpcUnconsumedInputs,
}

/// Move-only decomposed owned parts returned by [`UnixSocketIpcError::into_parts`] (`!Clone`, `!Copy`, `Send + Sync + 'static`).
pub struct UnixSocketIpcErrorParts {
    /// Classified adapter failure cause.
    pub cause: UnixSocketIpcErrorCause,
    /// Move-only unconsumed boundary inputs recovered by move.
    pub unconsumed_inputs: IpcUnconsumedInputs,
}

pub(super) struct UnixSocketIpcErrorInner {
    pub(super) cause: UnixSocketIpcErrorCause,
    pub(super) unconsumed_inputs: IpcUnconsumedInputs,
}

/// Uniquely owned, pointer-sized, thread-safe adapter error for `adapter-ipc-unix-socket` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01@v2, XA-02@v2, XA-04, XA-09@v2, BRANCH-ERROR-NEW-AND-FROM-INNER-ENTROPY, BRANCH-ERROR-INTO-IPC-ERROR, BRANCH-ERROR-DISPLAY-AND-DEBUG-SECRET-FREE, BRANCH-ERROR-STD-SOURCE-LOCAL
/// // Contract: UnixSocketIpcError binds UNIX_SOCKET_IPC_IDENTIFIER, classifies pre-effect failures, renders secret-free diagnostics, and converts into IpcError while remaining downcastable by reference.
/// // Arrange: construct an OsTransport PeerCredentialsRejected UnixSocketIpcError with empty unconsumed inputs.
/// // Act: inspect member_id(), pre_effect_disposition(), Display, Error::source(), then convert via into_ipc_error() and downcast_member_source().
/// // Assert: member_id is UnixSocket, disposition is ValueRefusal, Error::source is None, and IpcError downcasts back to UnixSocketIpcError with matching cause kind.
/// use std::error::Error;
/// use adapter_ipc_unix_socket::declaration::UNIX_SOCKET_IPC_IDENTIFIER;
/// use adapter_ipc_unix_socket::error::{
///     UnixSocketIpcCauseKind, UnixSocketIpcError, UnixSocketIpcErrorCause,
///     UnixSocketIpcErrorConstructorParams, UnixSocketOperation, UnixSocketOsFailureKind,
/// };
/// use ipc_port::error::{IpcDisposition, IpcPreEffectDisposition, IpcUnconsumedInputs};
///
/// // Arrange
/// let error = UnixSocketIpcError::new(UnixSocketIpcErrorConstructorParams {
///     cause: UnixSocketIpcErrorCause::OsTransport {
///         operation: UnixSocketOperation::PeerCredentialVerification,
///         failure_kind: UnixSocketOsFailureKind::PeerCredentialsRejected,
///         deadline_millis: None,
///     },
///     unconsumed_inputs: IpcUnconsumedInputs::empty(),
/// });
///
/// // Act
/// let member_id = error.member_id();
/// let pre_effect = error.pre_effect_disposition();
/// let rendered = format!("{error}");
/// let has_source = error.source().is_some();
/// let ipc_error = error.into_ipc_error();
/// let downcast_kind = ipc_error
///     .downcast_member_source::<UnixSocketIpcError>()
///     .map(UnixSocketIpcError::cause_kind);
///
/// // Assert
/// assert_eq!(member_id, UNIX_SOCKET_IPC_IDENTIFIER);
/// assert_eq!(pre_effect, IpcPreEffectDisposition::ValueRefusal);
/// assert!(!has_source);
/// assert!(rendered.contains("peer_credentials_rejected"));
/// assert_eq!(ipc_error.disposition(), IpcDisposition::ValueRefusal);
/// assert_eq!(ipc_error.member_id(), Some(UNIX_SOCKET_IPC_IDENTIFIER));
/// assert_eq!(downcast_kind, Some(UnixSocketIpcCauseKind::OsTransport));
/// ```
pub struct UnixSocketIpcError {
    pub(super) inner: Box<UnixSocketIpcErrorInner>,
}
