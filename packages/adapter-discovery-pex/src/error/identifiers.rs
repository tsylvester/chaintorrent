//! Exhaustive `ALL` arrays and canonical lowercase snake-case `name` spellings for [`super`]
//! closed identifier enums.

use super::interface::{
    PexDiscoveryErrorKind, PexProtocolRefusalReason, PexRecoveryAction, PexSocketFailureClass,
    PexSocketOperationKind, PexTargetRefusalReason,
};

impl PexDiscoveryErrorKind {
    /// Complete strictly ascending array of all five closed [`PexDiscoveryErrorKind`] variants.
    pub const ALL: [Self; 5] = [
        Self::SocketTransport,
        Self::ProtocolFraming,
        Self::UnsupportedTarget,
        Self::CallDeadlineExceeded,
        Self::InnerClock,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this error kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SocketTransport => "socket_transport",
            Self::ProtocolFraming => "protocol_framing",
            Self::UnsupportedTarget => "unsupported_target",
            Self::CallDeadlineExceeded => "call_deadline_exceeded",
            Self::InnerClock => "inner_clock",
        }
    }
}

impl PexSocketOperationKind {
    /// Complete strictly ascending array of all five closed [`PexSocketOperationKind`] variants.
    pub const ALL: [Self; 5] = [
        Self::Bind,
        Self::Connect,
        Self::Send,
        Self::Receive,
        Self::SetSocketOption,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this socket operation kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Bind => "bind",
            Self::Connect => "connect",
            Self::Send => "send",
            Self::Receive => "receive",
            Self::SetSocketOption => "set_socket_option",
        }
    }
}

impl PexSocketFailureClass {
    /// Complete strictly ascending array of all eight closed [`PexSocketFailureClass`] variants.
    pub const ALL: [Self; 8] = [
        Self::PermissionDenied,
        Self::AddressInUse,
        Self::AddressUnavailable,
        Self::NetworkUnreachable,
        Self::ConnectionRefusedOrReset,
        Self::TimedOut,
        Self::RuntimeUnavailable,
        Self::OtherIo,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this socket failure class.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PermissionDenied => "permission_denied",
            Self::AddressInUse => "address_in_use",
            Self::AddressUnavailable => "address_unavailable",
            Self::NetworkUnreachable => "network_unreachable",
            Self::ConnectionRefusedOrReset => "connection_refused_or_reset",
            Self::TimedOut => "timed_out",
            Self::RuntimeUnavailable => "runtime_unavailable",
            Self::OtherIo => "other_io",
        }
    }
}

impl PexProtocolRefusalReason {
    /// Complete strictly ascending array of all five closed [`PexProtocolRefusalReason`] variants.
    pub const ALL: [Self; 5] = [
        Self::FrameExceedsMaxByteLength,
        Self::MalformedBencode,
        Self::InvalidExtensionHeader,
        Self::MalformedCompactPeerList,
        Self::CandidateBatchExceedsLimit,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this protocol refusal reason.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::FrameExceedsMaxByteLength => "frame_exceeds_max_byte_length",
            Self::MalformedBencode => "malformed_bencode",
            Self::InvalidExtensionHeader => "invalid_extension_header",
            Self::MalformedCompactPeerList => "malformed_compact_peer_list",
            Self::CandidateBatchExceedsLimit => "candidate_batch_exceeds_limit",
        }
    }
}

impl PexTargetRefusalReason {
    /// Complete strictly ascending array of all three closed [`PexTargetRefusalReason`] variants.
    pub const ALL: [Self; 3] = [
        Self::UnsupportedLocatorKind,
        Self::MissingInfohash,
        Self::NoAdmittedSeedPeers,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this target refusal reason.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::UnsupportedLocatorKind => "unsupported_locator_kind",
            Self::MissingInfohash => "missing_infohash",
            Self::NoAdmittedSeedPeers => "no_admitted_seed_peers",
        }
    }
}

impl PexRecoveryAction {
    /// Complete strictly ascending array of all four closed [`PexRecoveryAction`] variants.
    pub const ALL: [Self; 4] = [
        Self::RetryWithinBackoffCeiling,
        Self::IsolatePeerAndContinueDiscovery,
        Self::CheckLocatorCompatibilityAndSettings,
        Self::InspectClockServiceAndRetry,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this recovery action.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RetryWithinBackoffCeiling => "retry_within_backoff_ceiling",
            Self::IsolatePeerAndContinueDiscovery => "isolate_peer_and_continue_discovery",
            Self::CheckLocatorCompatibilityAndSettings => {
                "check_locator_compatibility_and_settings"
            }
            Self::InspectClockServiceAndRetry => "inspect_clock_service_and_retry",
        }
    }
}
