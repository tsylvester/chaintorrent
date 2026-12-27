//! Canonical `ALL` tables, lowercase snake-case `name` mappings, and `Display` implementations for the closed-set error identifiers in [`super`].

use std::fmt::{Display, Formatter, Result as FmtResult};

use super::interface::{
    UnixSocketIpcCauseKind, UnixSocketIpcErrorDomain, UnixSocketOperation, UnixSocketOsFailureKind,
    UnixSocketResourceCeiling,
};

impl UnixSocketIpcErrorDomain {
    /// Complete closed set of [`UnixSocketIpcErrorDomain`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 3] = [Self::SocketOperation, Self::OsFailureKind, Self::CauseKind];

    /// Canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SocketOperation => "socket_operation",
            Self::OsFailureKind => "os_failure_kind",
            Self::CauseKind => "cause_kind",
        }
    }
}

impl Display for UnixSocketIpcErrorDomain {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.write_str(self.name())
    }
}

impl UnixSocketOperation {
    /// Complete closed set of [`UnixSocketOperation`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 6] = [
        Self::RuntimeDirectorySetup,
        Self::SocketBindAndListen,
        Self::SocketConnect,
        Self::PeerCredentialVerification,
        Self::FrameExchange,
        Self::PresenceNonceGeneration,
    ];

    /// Canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RuntimeDirectorySetup => "runtime_directory_setup",
            Self::SocketBindAndListen => "socket_bind_and_listen",
            Self::SocketConnect => "socket_connect",
            Self::PeerCredentialVerification => "peer_credential_verification",
            Self::FrameExchange => "frame_exchange",
            Self::PresenceNonceGeneration => "presence_nonce_generation",
        }
    }
}

impl Display for UnixSocketOperation {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.write_str(self.name())
    }
}

impl UnixSocketOsFailureKind {
    /// Complete closed set of [`UnixSocketOsFailureKind`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 8] = [
        Self::PermissionOrOwnershipViolation,
        Self::PeerCredentialsRejected,
        Self::TokenFileVerificationFailed,
        Self::EndpointUnavailable,
        Self::ConnectionClosedUnexpectedly,
        Self::SocketIoFailed,
        Self::CallDeadlineExceeded,
        Self::TransportClosed,
    ];

    /// Canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PermissionOrOwnershipViolation => "permission_or_ownership_violation",
            Self::PeerCredentialsRejected => "peer_credentials_rejected",
            Self::TokenFileVerificationFailed => "token_file_verification_failed",
            Self::EndpointUnavailable => "endpoint_unavailable",
            Self::ConnectionClosedUnexpectedly => "connection_closed_unexpectedly",
            Self::SocketIoFailed => "socket_io_failed",
            Self::CallDeadlineExceeded => "call_deadline_exceeded",
            Self::TransportClosed => "transport_closed",
        }
    }
}

impl Display for UnixSocketOsFailureKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.write_str(self.name())
    }
}

impl UnixSocketResourceCeiling {
    /// Complete closed set of [`UnixSocketResourceCeiling`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 3] = [
        Self::InboundQueueDepth,
        Self::ConcurrentConnections,
        Self::PendingPresenceNonces,
    ];

    /// Canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::InboundQueueDepth => "inbound_queue_depth",
            Self::ConcurrentConnections => "concurrent_connections",
            Self::PendingPresenceNonces => "pending_presence_nonces",
        }
    }
}

impl Display for UnixSocketResourceCeiling {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.write_str(self.name())
    }
}

impl UnixSocketIpcCauseKind {
    /// Complete closed set of [`UnixSocketIpcCauseKind`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 7] = [
        Self::OsTransport,
        Self::PreParseFrameBoundExceeded,
        Self::ResourceCeilingReached,
        Self::PresenceConfirmationDenied,
        Self::InnerEntropy,
        Self::BoundaryDeclaration,
        Self::IdempotencyPrimitive,
    ];

    /// Canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::OsTransport => "os_transport",
            Self::PreParseFrameBoundExceeded => "pre_parse_frame_bound_exceeded",
            Self::ResourceCeilingReached => "resource_ceiling_reached",
            Self::PresenceConfirmationDenied => "presence_confirmation_denied",
            Self::InnerEntropy => "inner_entropy",
            Self::BoundaryDeclaration => "boundary_declaration",
            Self::IdempotencyPrimitive => "idempotency_primitive",
        }
    }
}

impl Display for UnixSocketIpcCauseKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.write_str(self.name())
    }
}
