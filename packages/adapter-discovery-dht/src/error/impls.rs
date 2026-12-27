//! Closed-set identifier tables and canonical spellings, `std::io::ErrorKind` confinement,
//! total [`DhtDiscoveryError`] constructors, `const fn` read-only accessors, disposition and
//! recovery-action projections, and [`DiscoveryError`] conversion for [`super`].

use clock_port::declaration::ClockOperationKind;
use clock_port::error::{ClockDisposition, ClockError};
use discovery_port::declaration::DiscoveryIdentifier;
use discovery_port::error::{
    DiscoveryDisposition, DiscoveryError, DiscoveryMemberSourceErrorParams,
};

use crate::declaration::DhtDiscoveryDeclarationError;

use super::interface::{
    DhtBootstrapUnreachableErrorParams, DhtCallDeadlineExpiredErrorParams,
    DhtClockDependencyErrorParams, DhtDeclarationInvariantErrorParams, DhtDiscoveryError,
    DhtDiscoveryErrorRepr, DhtDiscoveryFailureKind, DhtDiscoveryRecoveryAction,
    DhtKrpcProtocolRefusalErrorParams, DhtKrpcRefusalReason, DhtRetryBudgetExhaustedErrorParams,
    DhtSocketErrorKind, DhtSocketPhase, DhtUdpSocketIoErrorParams,
};

impl DhtDiscoveryFailureKind {
    /// Complete strictly ascending array of all seven closed [`DhtDiscoveryFailureKind`] variants.
    pub const ALL: [Self; 7] = [
        Self::ClockDependency,
        Self::DeclarationInvariant,
        Self::UdpSocketIo,
        Self::KrpcProtocolRefusal,
        Self::BootstrapUnreachable,
        Self::CallDeadlineExpired,
        Self::RetryBudgetExhausted,
    ];

    /// Returns the canonical lowercase snake-case diagnostic spelling for this failure kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ClockDependency => "clock_dependency",
            Self::DeclarationInvariant => "declaration_invariant",
            Self::UdpSocketIo => "udp_socket_io",
            Self::KrpcProtocolRefusal => "krpc_protocol_refusal",
            Self::BootstrapUnreachable => "bootstrap_unreachable",
            Self::CallDeadlineExpired => "call_deadline_expired",
            Self::RetryBudgetExhausted => "retry_budget_exhausted",
        }
    }
}

impl DhtSocketPhase {
    /// Complete strictly ascending array of all three closed [`DhtSocketPhase`] variants.
    pub const ALL: [Self; 3] = [Self::Bind, Self::QuerySend, Self::ResponseReceive];

    /// Returns the canonical lowercase snake-case diagnostic spelling for this socket phase.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Bind => "bind",
            Self::QuerySend => "query_send",
            Self::ResponseReceive => "response_receive",
        }
    }
}

impl DhtSocketErrorKind {
    /// Complete strictly ascending array of all seven closed [`DhtSocketErrorKind`] variants.
    pub const ALL: [Self; 7] = [
        Self::PermissionDenied,
        Self::AddressInUse,
        Self::AddressNotAvailable,
        Self::NetworkUnreachable,
        Self::TimedOut,
        Self::Interrupted,
        Self::OtherIo,
    ];

    /// Returns the canonical lowercase snake-case diagnostic spelling for this socket error kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PermissionDenied => "permission_denied",
            Self::AddressInUse => "address_in_use",
            Self::AddressNotAvailable => "address_not_available",
            Self::NetworkUnreachable => "network_unreachable",
            Self::TimedOut => "timed_out",
            Self::Interrupted => "interrupted",
            Self::OtherIo => "other_io",
        }
    }

    /// Classifies a `std::io::ErrorKind` into a closed [`DhtSocketErrorKind`] so `std::io::Error`
    /// never escapes `adapter-discovery-dht`.
    #[must_use]
    pub const fn from_io_error_kind(kind: std::io::ErrorKind) -> Self {
        if let std::io::ErrorKind::PermissionDenied = kind {
            Self::PermissionDenied
        } else if let std::io::ErrorKind::AddrInUse = kind {
            Self::AddressInUse
        } else if let std::io::ErrorKind::AddrNotAvailable = kind {
            Self::AddressNotAvailable
        } else if let std::io::ErrorKind::NetworkUnreachable = kind {
            Self::NetworkUnreachable
        } else if let std::io::ErrorKind::TimedOut = kind {
            Self::TimedOut
        } else if let std::io::ErrorKind::Interrupted = kind {
            Self::Interrupted
        } else {
            Self::OtherIo
        }
    }
}

impl DhtKrpcRefusalReason {
    /// Complete strictly ascending array of all four closed [`DhtKrpcRefusalReason`] variants.
    pub const ALL: [Self; 4] = [
        Self::OversizedDatagram,
        Self::MalformedBencode,
        Self::UnexpectedTransactionId,
        Self::InvalidCompactPeerPayload,
    ];

    /// Returns the canonical lowercase snake-case diagnostic spelling for this KRPC refusal reason.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::OversizedDatagram => "oversized_datagram",
            Self::MalformedBencode => "malformed_bencode",
            Self::UnexpectedTransactionId => "unexpected_transaction_id",
            Self::InvalidCompactPeerPayload => "invalid_compact_peer_payload",
        }
    }
}

impl DhtDiscoveryRecoveryAction {
    /// Complete strictly ascending array of all five closed [`DhtDiscoveryRecoveryAction`] variants.
    pub const ALL: [Self; 5] = [
        Self::RetryWithBoundedBackoff,
        Self::InspectUdpBindScope,
        Self::VerifyBootstrapEndpoints,
        Self::IsolateMalformedDhtPeer,
        Self::CheckClockOrDeclarationConfig,
    ];

    /// Returns the canonical lowercase snake-case diagnostic spelling for this recovery action.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RetryWithBoundedBackoff => "retry_with_bounded_backoff",
            Self::InspectUdpBindScope => "inspect_udp_bind_scope",
            Self::VerifyBootstrapEndpoints => "verify_bootstrap_endpoints",
            Self::IsolateMalformedDhtPeer => "isolate_malformed_dht_peer",
            Self::CheckClockOrDeclarationConfig => "check_clock_or_declaration_config",
        }
    }
}

impl DhtDiscoveryError {
    /// Constructs a pointer-sized [`DhtDiscoveryError`] preserving an upstream [`ClockError`] unchanged.
    #[must_use]
    pub fn from_clock_error(params: DhtClockDependencyErrorParams) -> Self {
        Self {
            repr: Box::new(DhtDiscoveryErrorRepr::ClockDependency {
                operation: params.operation,
                source: params.source,
            }),
        }
    }

    /// Constructs a pointer-sized [`DhtDiscoveryError`] preserving an upstream [`DhtDiscoveryDeclarationError`] unchanged.
    #[must_use]
    pub fn from_declaration_error(params: DhtDeclarationInvariantErrorParams) -> Self {
        Self {
            repr: Box::new(DhtDiscoveryErrorRepr::DeclarationInvariant {
                source: params.source,
            }),
        }
    }

    /// Constructs a pointer-sized [`DhtDiscoveryError`] recording a local UDP socket fault without retaining `std::io::Error`.
    #[must_use]
    pub fn from_udp_socket_io(params: DhtUdpSocketIoErrorParams) -> Self {
        Self {
            repr: Box::new(DhtDiscoveryErrorRepr::UdpSocketIo {
                phase: params.phase,
                io_kind: params.io_kind,
                raw_os_code: params.raw_os_code,
            }),
        }
    }

    /// Constructs a pointer-sized [`DhtDiscoveryError`] recording an untrusted KRPC refusal without retaining raw datagram bytes.
    #[must_use]
    pub fn from_krpc_protocol_refusal(params: DhtKrpcProtocolRefusalErrorParams) -> Self {
        Self {
            repr: Box::new(DhtDiscoveryErrorRepr::KrpcProtocolRefusal {
                reason: params.reason,
                datagram_byte_length: params.datagram_byte_length,
            }),
        }
    }

    /// Constructs a pointer-sized [`DhtDiscoveryError`] recording bootstrap exhaustion with configured deadline ceiling.
    #[must_use]
    pub fn from_bootstrap_unreachable(params: DhtBootstrapUnreachableErrorParams) -> Self {
        Self {
            repr: Box::new(DhtDiscoveryErrorRepr::BootstrapUnreachable {
                attempted_bootstrap_nodes: params.attempted_bootstrap_nodes,
                deadline_millis: params.deadline_millis,
            }),
        }
    }

    /// Constructs a pointer-sized [`DhtDiscoveryError`] recording operational call-deadline expiry with configured ceiling.
    #[must_use]
    pub fn from_call_deadline_expired(params: DhtCallDeadlineExpiredErrorParams) -> Self {
        Self {
            repr: Box::new(DhtDiscoveryErrorRepr::CallDeadlineExpired {
                deadline_millis: params.deadline_millis,
                attempts_completed: params.attempts_completed,
            }),
        }
    }

    /// Constructs a pointer-sized [`DhtDiscoveryError`] recording exhausted bounded retry attempts.
    #[must_use]
    pub fn from_retry_budget_exhausted(params: DhtRetryBudgetExhaustedErrorParams) -> Self {
        Self {
            repr: Box::new(DhtDiscoveryErrorRepr::RetryBudgetExhausted {
                max_retry_attempts: params.max_retry_attempts,
                deadline_millis: params.deadline_millis,
            }),
        }
    }

    /// Returns the discovery member identifier attributed to this error (always [`DiscoveryIdentifier::Dht`]).
    #[must_use]
    pub const fn member(&self) -> DiscoveryIdentifier {
        DiscoveryIdentifier::Dht
    }

    /// Returns the closed [`DhtDiscoveryFailureKind`] classifying this error.
    #[must_use]
    pub const fn kind(&self) -> DhtDiscoveryFailureKind {
        match &*self.repr {
            DhtDiscoveryErrorRepr::ClockDependency { .. } => {
                DhtDiscoveryFailureKind::ClockDependency
            }
            DhtDiscoveryErrorRepr::DeclarationInvariant { .. } => {
                DhtDiscoveryFailureKind::DeclarationInvariant
            }
            DhtDiscoveryErrorRepr::UdpSocketIo { .. } => DhtDiscoveryFailureKind::UdpSocketIo,
            DhtDiscoveryErrorRepr::KrpcProtocolRefusal { .. } => {
                DhtDiscoveryFailureKind::KrpcProtocolRefusal
            }
            DhtDiscoveryErrorRepr::BootstrapUnreachable { .. } => {
                DhtDiscoveryFailureKind::BootstrapUnreachable
            }
            DhtDiscoveryErrorRepr::CallDeadlineExpired { .. } => {
                DhtDiscoveryFailureKind::CallDeadlineExpired
            }
            DhtDiscoveryErrorRepr::RetryBudgetExhausted { .. } => {
                DhtDiscoveryFailureKind::RetryBudgetExhausted
            }
        }
    }

    /// Projects this member error onto its concrete-independent [`DiscoveryDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> DiscoveryDisposition {
        match &*self.repr {
            DhtDiscoveryErrorRepr::ClockDependency { source, .. } => match source.disposition() {
                ClockDisposition::ValueRefusal => DiscoveryDisposition::ValueRefusal,
                ClockDisposition::PreEffectFailure => DiscoveryDisposition::PreEffectFailure,
                ClockDisposition::SettledPostEffectFailure => {
                    DiscoveryDisposition::SettledPostEffectFailure
                }
                ClockDisposition::AmbiguousInFlightFailure => {
                    DiscoveryDisposition::AmbiguousInFlightFailure
                }
            },
            DhtDiscoveryErrorRepr::DeclarationInvariant { .. }
            | DhtDiscoveryErrorRepr::KrpcProtocolRefusal { .. } => {
                DiscoveryDisposition::ValueRefusal
            }
            DhtDiscoveryErrorRepr::UdpSocketIo { .. }
            | DhtDiscoveryErrorRepr::BootstrapUnreachable { .. }
            | DhtDiscoveryErrorRepr::CallDeadlineExpired { .. }
            | DhtDiscoveryErrorRepr::RetryBudgetExhausted { .. } => {
                DiscoveryDisposition::PreEffectFailure
            }
        }
    }

    /// Returns the safe, secret-free [`DhtDiscoveryRecoveryAction`] paired with this error.
    #[must_use]
    pub const fn recovery_action(&self) -> DhtDiscoveryRecoveryAction {
        match &*self.repr {
            DhtDiscoveryErrorRepr::DeclarationInvariant { .. } => {
                DhtDiscoveryRecoveryAction::CheckClockOrDeclarationConfig
            }
            DhtDiscoveryErrorRepr::ClockDependency { source, .. } => match source.disposition() {
                ClockDisposition::ValueRefusal => {
                    DhtDiscoveryRecoveryAction::CheckClockOrDeclarationConfig
                }
                ClockDisposition::PreEffectFailure
                | ClockDisposition::SettledPostEffectFailure
                | ClockDisposition::AmbiguousInFlightFailure => {
                    DhtDiscoveryRecoveryAction::RetryWithBoundedBackoff
                }
            },
            DhtDiscoveryErrorRepr::UdpSocketIo { phase, .. } => match phase {
                DhtSocketPhase::Bind => DhtDiscoveryRecoveryAction::InspectUdpBindScope,
                DhtSocketPhase::QuerySend | DhtSocketPhase::ResponseReceive => {
                    DhtDiscoveryRecoveryAction::RetryWithBoundedBackoff
                }
            },
            DhtDiscoveryErrorRepr::BootstrapUnreachable { .. } => {
                DhtDiscoveryRecoveryAction::VerifyBootstrapEndpoints
            }
            DhtDiscoveryErrorRepr::KrpcProtocolRefusal { .. } => {
                DhtDiscoveryRecoveryAction::IsolateMalformedDhtPeer
            }
            DhtDiscoveryErrorRepr::CallDeadlineExpired { .. }
            | DhtDiscoveryErrorRepr::RetryBudgetExhausted { .. } => {
                DhtDiscoveryRecoveryAction::RetryWithBoundedBackoff
            }
        }
    }

    /// Returns the [`ClockOperationKind`] when this error is `ClockDependency`.
    #[must_use]
    pub const fn clock_operation(&self) -> Option<ClockOperationKind> {
        match &*self.repr {
            DhtDiscoveryErrorRepr::ClockDependency { operation, .. } => Some(*operation),
            DhtDiscoveryErrorRepr::DeclarationInvariant { .. }
            | DhtDiscoveryErrorRepr::UdpSocketIo { .. }
            | DhtDiscoveryErrorRepr::KrpcProtocolRefusal { .. }
            | DhtDiscoveryErrorRepr::BootstrapUnreachable { .. }
            | DhtDiscoveryErrorRepr::CallDeadlineExpired { .. }
            | DhtDiscoveryErrorRepr::RetryBudgetExhausted { .. } => None,
        }
    }

    /// Borrows the preserved upstream [`ClockError`] when this error is `ClockDependency`.
    #[must_use]
    pub const fn clock_error(&self) -> Option<&ClockError> {
        match &*self.repr {
            DhtDiscoveryErrorRepr::ClockDependency { source, .. } => Some(source),
            DhtDiscoveryErrorRepr::DeclarationInvariant { .. }
            | DhtDiscoveryErrorRepr::UdpSocketIo { .. }
            | DhtDiscoveryErrorRepr::KrpcProtocolRefusal { .. }
            | DhtDiscoveryErrorRepr::BootstrapUnreachable { .. }
            | DhtDiscoveryErrorRepr::CallDeadlineExpired { .. }
            | DhtDiscoveryErrorRepr::RetryBudgetExhausted { .. } => None,
        }
    }

    /// Borrows the preserved [`DhtDiscoveryDeclarationError`] when this error is `DeclarationInvariant`.
    #[must_use]
    pub const fn declaration_error(&self) -> Option<&DhtDiscoveryDeclarationError> {
        match &*self.repr {
            DhtDiscoveryErrorRepr::DeclarationInvariant { source } => Some(source),
            DhtDiscoveryErrorRepr::ClockDependency { .. }
            | DhtDiscoveryErrorRepr::UdpSocketIo { .. }
            | DhtDiscoveryErrorRepr::KrpcProtocolRefusal { .. }
            | DhtDiscoveryErrorRepr::BootstrapUnreachable { .. }
            | DhtDiscoveryErrorRepr::CallDeadlineExpired { .. }
            | DhtDiscoveryErrorRepr::RetryBudgetExhausted { .. } => None,
        }
    }

    /// Returns the closed [`DhtSocketPhase`] when this error is `UdpSocketIo`.
    #[must_use]
    pub const fn socket_phase(&self) -> Option<DhtSocketPhase> {
        match &*self.repr {
            DhtDiscoveryErrorRepr::UdpSocketIo { phase, .. } => Some(*phase),
            DhtDiscoveryErrorRepr::ClockDependency { .. }
            | DhtDiscoveryErrorRepr::DeclarationInvariant { .. }
            | DhtDiscoveryErrorRepr::KrpcProtocolRefusal { .. }
            | DhtDiscoveryErrorRepr::BootstrapUnreachable { .. }
            | DhtDiscoveryErrorRepr::CallDeadlineExpired { .. }
            | DhtDiscoveryErrorRepr::RetryBudgetExhausted { .. } => None,
        }
    }

    /// Returns the closed [`DhtSocketErrorKind`] when this error is `UdpSocketIo`.
    #[must_use]
    pub const fn socket_error_kind(&self) -> Option<DhtSocketErrorKind> {
        match &*self.repr {
            DhtDiscoveryErrorRepr::UdpSocketIo { io_kind, .. } => Some(*io_kind),
            DhtDiscoveryErrorRepr::ClockDependency { .. }
            | DhtDiscoveryErrorRepr::DeclarationInvariant { .. }
            | DhtDiscoveryErrorRepr::KrpcProtocolRefusal { .. }
            | DhtDiscoveryErrorRepr::BootstrapUnreachable { .. }
            | DhtDiscoveryErrorRepr::CallDeadlineExpired { .. }
            | DhtDiscoveryErrorRepr::RetryBudgetExhausted { .. } => None,
        }
    }

    /// Returns the optional numeric OS error code when this error is `UdpSocketIo`.
    #[must_use]
    pub const fn raw_os_code(&self) -> Option<i32> {
        match &*self.repr {
            DhtDiscoveryErrorRepr::UdpSocketIo { raw_os_code, .. } => *raw_os_code,
            DhtDiscoveryErrorRepr::ClockDependency { .. }
            | DhtDiscoveryErrorRepr::DeclarationInvariant { .. }
            | DhtDiscoveryErrorRepr::KrpcProtocolRefusal { .. }
            | DhtDiscoveryErrorRepr::BootstrapUnreachable { .. }
            | DhtDiscoveryErrorRepr::CallDeadlineExpired { .. }
            | DhtDiscoveryErrorRepr::RetryBudgetExhausted { .. } => None,
        }
    }

    /// Returns the closed [`DhtKrpcRefusalReason`] when this error is `KrpcProtocolRefusal`.
    #[must_use]
    pub const fn krpc_refusal_reason(&self) -> Option<DhtKrpcRefusalReason> {
        match &*self.repr {
            DhtDiscoveryErrorRepr::KrpcProtocolRefusal { reason, .. } => Some(*reason),
            DhtDiscoveryErrorRepr::ClockDependency { .. }
            | DhtDiscoveryErrorRepr::DeclarationInvariant { .. }
            | DhtDiscoveryErrorRepr::UdpSocketIo { .. }
            | DhtDiscoveryErrorRepr::BootstrapUnreachable { .. }
            | DhtDiscoveryErrorRepr::CallDeadlineExpired { .. }
            | DhtDiscoveryErrorRepr::RetryBudgetExhausted { .. } => None,
        }
    }

    /// Consumes `self` and moves it unchanged into [`DiscoveryError`] attributed to [`DiscoveryIdentifier::Dht`].
    #[must_use]
    pub fn into_discovery_error(self) -> DiscoveryError {
        let disposition = self.disposition();
        DiscoveryError::from_member_source(DiscoveryMemberSourceErrorParams {
            disposition,
            member: DiscoveryIdentifier::Dht,
            source: Box::new(self),
        })
    }
}
