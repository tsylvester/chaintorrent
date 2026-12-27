//! Exhaustive `ALL` arrays, canonical lowercase snake-case `name` spellings, and
//! `std::io::ErrorKind` classification for [`super`] closed identifier enums.

use std::io::ErrorKind;

use super::interface::{
    LocalDiscoveryFailureKind, LocalDiscoveryRecoveryAction, LocalDiscoverySocketErrorKind,
    LocalDiscoverySocketPhase,
};

impl LocalDiscoveryFailureKind {
    /// Complete strictly ascending array of all six closed [`LocalDiscoveryFailureKind`] variants.
    pub const ALL: [Self; 6] = [
        Self::ClockDependency,
        Self::DeclarationInvariant,
        Self::SocketIo,
        Self::CallDeadlineExpired,
        Self::MalformedPeerDatagram,
        Self::RetryBudgetExhausted,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this failure kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ClockDependency => "clock_dependency",
            Self::DeclarationInvariant => "declaration_invariant",
            Self::SocketIo => "socket_io",
            Self::CallDeadlineExpired => "call_deadline_expired",
            Self::MalformedPeerDatagram => "malformed_peer_datagram",
            Self::RetryBudgetExhausted => "retry_budget_exhausted",
        }
    }
}

impl LocalDiscoverySocketPhase {
    /// Complete strictly ascending array of all four closed [`LocalDiscoverySocketPhase`] variants.
    pub const ALL: [Self; 4] = [
        Self::Bind,
        Self::MulticastJoin,
        Self::BroadcastSend,
        Self::DatagramReceive,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this socket phase.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Bind => "bind",
            Self::MulticastJoin => "multicast_join",
            Self::BroadcastSend => "broadcast_send",
            Self::DatagramReceive => "datagram_receive",
        }
    }
}

impl LocalDiscoverySocketErrorKind {
    /// Complete strictly ascending array of all seven closed [`LocalDiscoverySocketErrorKind`] variants.
    pub const ALL: [Self; 7] = [
        Self::PermissionDenied,
        Self::AddressInUse,
        Self::AddressNotAvailable,
        Self::NetworkUnreachable,
        Self::TimedOut,
        Self::Interrupted,
        Self::OtherIo,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this socket I/O error kind.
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

    /// Maps any `std::io::ErrorKind` onto a closed [`LocalDiscoverySocketErrorKind`] so `std::io::Error`
    /// never leaks onto `adapter-discovery-local`'s public surface.
    #[must_use]
    pub const fn from_io_error_kind(kind: ErrorKind) -> Self {
        match kind {
            ErrorKind::PermissionDenied => Self::PermissionDenied,
            ErrorKind::AddrInUse => Self::AddressInUse,
            ErrorKind::AddrNotAvailable => Self::AddressNotAvailable,
            ErrorKind::NetworkUnreachable => Self::NetworkUnreachable,
            ErrorKind::TimedOut => Self::TimedOut,
            ErrorKind::Interrupted => Self::Interrupted,
            ErrorKind::NotFound
            | ErrorKind::ConnectionRefused
            | ErrorKind::ConnectionReset
            | ErrorKind::HostUnreachable
            | ErrorKind::ConnectionAborted
            | ErrorKind::NotConnected
            | ErrorKind::NetworkDown
            | ErrorKind::BrokenPipe
            | ErrorKind::AlreadyExists
            | ErrorKind::WouldBlock
            | ErrorKind::NotADirectory
            | ErrorKind::IsADirectory
            | ErrorKind::DirectoryNotEmpty
            | ErrorKind::ReadOnlyFilesystem
            | ErrorKind::StaleNetworkFileHandle
            | ErrorKind::InvalidInput
            | ErrorKind::InvalidData
            | ErrorKind::WriteZero
            | ErrorKind::StorageFull
            | ErrorKind::NotSeekable
            | ErrorKind::QuotaExceeded
            | ErrorKind::FileTooLarge
            | ErrorKind::ResourceBusy
            | ErrorKind::ExecutableFileBusy
            | ErrorKind::Deadlock
            | ErrorKind::CrossesDevices
            | ErrorKind::TooManyLinks
            | ErrorKind::InvalidFilename
            | ErrorKind::ArgumentListTooLong
            | ErrorKind::Unsupported
            | ErrorKind::UnexpectedEof
            | ErrorKind::OutOfMemory
            | ErrorKind::Other
            | _ => Self::OtherIo,
        }
    }
}

impl LocalDiscoveryRecoveryAction {
    /// Complete strictly ascending array of all four closed [`LocalDiscoveryRecoveryAction`] variants.
    pub const ALL: [Self; 4] = [
        Self::RetryWithBoundedBackoff,
        Self::InspectLocalNetworkInterface,
        Self::IsolateMalformedLanSource,
        Self::CheckClockOrDeclarationConfig,
    ];

    /// Returns the distinct canonical lowercase snake-case spelling for this recovery action.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RetryWithBoundedBackoff => "retry_with_bounded_backoff",
            Self::InspectLocalNetworkInterface => "inspect_local_network_interface",
            Self::IsolateMalformedLanSource => "isolate_malformed_lan_source",
            Self::CheckClockOrDeclarationConfig => "check_clock_or_declaration_config",
        }
    }
}
