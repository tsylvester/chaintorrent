//! Closed-set identifier `ALL` arrays, canonical lowercase snake-case `name()` projections, and
//! `TrackerDiscoveryErrorKind::default_disposition` for [`super`].

use discovery_port::error::DiscoveryDisposition;

use super::interface::{
    TrackerDiscoveryErrorKind, TrackerProtocolRefusalReason, TrackerProtocolScheme,
    TrackerSocketStage, TrackerTargetRefusalReason,
};

impl TrackerDiscoveryErrorKind {
    /// Complete closed member array in strictly ascending derived `Ord` declaration order.
    pub const ALL: [Self; 5] = [
        Self::SocketTransport,
        Self::ProtocolResponse,
        Self::TargetRefusal,
        Self::CallDeadlineExceeded,
        Self::InnerClockFailure,
    ];

    /// Returns this error kind's canonical lowercase snake-case boundary spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SocketTransport => "socket_transport",
            Self::ProtocolResponse => "protocol_response",
            Self::TargetRefusal => "target_refusal",
            Self::CallDeadlineExceeded => "call_deadline_exceeded",
            Self::InnerClockFailure => "inner_clock_failure",
        }
    }

    /// Returns this error kind's default concrete-independent [`DiscoveryDisposition`].
    #[must_use]
    pub const fn default_disposition(self) -> DiscoveryDisposition {
        match self {
            Self::ProtocolResponse | Self::TargetRefusal => DiscoveryDisposition::ValueRefusal,
            Self::SocketTransport | Self::CallDeadlineExceeded | Self::InnerClockFailure => {
                DiscoveryDisposition::PreEffectFailure
            }
        }
    }
}

impl TrackerProtocolScheme {
    /// Complete closed member array in strictly ascending derived `Ord` declaration order.
    pub const ALL: [Self; 2] = [Self::Http, Self::Udp];

    /// Returns this tracker transport scheme's canonical lowercase snake-case boundary spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Udp => "udp",
        }
    }
}

impl TrackerSocketStage {
    /// Complete closed member array in strictly ascending derived `Ord` declaration order.
    pub const ALL: [Self; 4] = [Self::Bind, Self::Connect, Self::Send, Self::Receive];

    /// Returns this socket stage's canonical lowercase snake-case boundary spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Bind => "bind",
            Self::Connect => "connect",
            Self::Send => "send",
            Self::Receive => "receive",
        }
    }
}

impl TrackerProtocolRefusalReason {
    /// Complete closed member array in strictly ascending derived `Ord` declaration order.
    pub const ALL: [Self; 8] = [
        Self::HttpStatusRejected,
        Self::MalformedBencode,
        Self::TrackerFailureReason,
        Self::TruncatedFrame,
        Self::OversizedResponse,
        Self::TransactionIdMismatch,
        Self::UnexpectedAction,
        Self::MalformedPeerList,
    ];

    /// Returns this protocol refusal reason's canonical lowercase snake-case boundary spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::HttpStatusRejected => "http_status_rejected",
            Self::MalformedBencode => "malformed_bencode",
            Self::TrackerFailureReason => "tracker_failure_reason",
            Self::TruncatedFrame => "truncated_frame",
            Self::OversizedResponse => "oversized_response",
            Self::TransactionIdMismatch => "transaction_id_mismatch",
            Self::UnexpectedAction => "unexpected_action",
            Self::MalformedPeerList => "malformed_peer_list",
        }
    }
}

impl TrackerTargetRefusalReason {
    /// Complete closed member array in strictly ascending derived `Ord` declaration order.
    pub const ALL: [Self; 4] = [
        Self::UnacceptedQueryForm,
        Self::UnsupportedOutputCodec,
        Self::MissingBitTorrentV1Infohash,
        Self::NoAdmittedTrackerEndpoints,
    ];

    /// Returns this target refusal reason's canonical lowercase snake-case boundary spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::UnacceptedQueryForm => "unaccepted_query_form",
            Self::UnsupportedOutputCodec => "unsupported_output_codec",
            Self::MissingBitTorrentV1Infohash => "missing_bittorrent_v1_infohash",
            Self::NoAdmittedTrackerEndpoints => "no_admitted_tracker_endpoints",
        }
    }
}
