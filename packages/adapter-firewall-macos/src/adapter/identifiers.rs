//! Closed-set identifier methods (`ALL`, `name`, `wire_code`, `try_from_name`, `try_from_wire_code`, `TryFrom`), [`MacosFirewallAdapterSetupError`] `Display`/`Error`, and poison-recovering mutex lock helper for [`super`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::sync::{Mutex, MutexGuard};

use super::interface::{
    MacosFirewallAdapterDomain, MacosFirewallAdapterDomainAdmissionReturn,
    MacosFirewallAdapterHealthState, MacosFirewallAdapterHealthStateAdmissionReturn,
    MacosFirewallAdapterSetupError, MacosFirewallAdapterState,
};

pub(super) fn lock_state(
    mutex: &Mutex<MacosFirewallAdapterState>,
) -> MutexGuard<'_, MacosFirewallAdapterState> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl MacosFirewallAdapterDomain {
    /// Exhaustive list of [`MacosFirewallAdapterDomain`] variants in strictly ascending `Ord` and nonzero `wire_code` order.
    pub const ALL: [Self; 2] = [Self::Domain, Self::HealthState];

    /// Returns the canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::HealthState => "health_state",
        }
    }

    /// Returns the distinct nonzero `u8` wire code for `self` (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::HealthState => 2_u8,
        }
    }

    /// Admits a canonical boundary text spelling or fails closed with [`MacosFirewallAdapterSetupError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> MacosFirewallAdapterDomainAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(MacosFirewallAdapterSetupError::UnknownIdentifierName {
            domain: Self::Domain,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a nonzero boundary wire code or fails closed with [`MacosFirewallAdapterSetupError::UnknownWireCode`].
    pub fn try_from_wire_code(code: u8) -> MacosFirewallAdapterDomainAdmissionReturn {
        for variant in Self::ALL {
            if variant.wire_code() == code {
                return Ok(variant);
            }
        }
        Err(MacosFirewallAdapterSetupError::UnknownWireCode {
            domain: Self::Domain,
            wire_code: code,
        })
    }
}

impl TryFrom<&str> for MacosFirewallAdapterDomain {
    type Error = MacosFirewallAdapterSetupError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for MacosFirewallAdapterDomain {
    type Error = MacosFirewallAdapterSetupError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::try_from_wire_code(value)
    }
}

impl MacosFirewallAdapterHealthState {
    /// Exhaustive list of [`MacosFirewallAdapterHealthState`] variants in strictly ascending `Ord` and nonzero `wire_code` order.
    pub const ALL: [Self; 3] = [Self::Ready, Self::DegradedPortMapping, Self::Unavailable];

    /// Returns the canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::DegradedPortMapping => "degraded_port_mapping",
            Self::Unavailable => "unavailable",
        }
    }

    /// Returns the distinct nonzero `u8` wire code for `self` (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Ready => 1_u8,
            Self::DegradedPortMapping => 2_u8,
            Self::Unavailable => 3_u8,
        }
    }

    /// Admits a canonical boundary text spelling or fails closed with [`MacosFirewallAdapterSetupError::UnknownIdentifierName`].
    pub fn try_from_name(name: &str) -> MacosFirewallAdapterHealthStateAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(MacosFirewallAdapterSetupError::UnknownIdentifierName {
            domain: MacosFirewallAdapterDomain::HealthState,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a nonzero boundary wire code or fails closed with [`MacosFirewallAdapterSetupError::UnknownWireCode`].
    pub fn try_from_wire_code(code: u8) -> MacosFirewallAdapterHealthStateAdmissionReturn {
        for variant in Self::ALL {
            if variant.wire_code() == code {
                return Ok(variant);
            }
        }
        Err(MacosFirewallAdapterSetupError::UnknownWireCode {
            domain: MacosFirewallAdapterDomain::HealthState,
            wire_code: code,
        })
    }
}

impl TryFrom<&str> for MacosFirewallAdapterHealthState {
    type Error = MacosFirewallAdapterSetupError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for MacosFirewallAdapterHealthState {
    type Error = MacosFirewallAdapterSetupError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::try_from_wire_code(value)
    }
}

impl Display for MacosFirewallAdapterSetupError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::FirewallDeclaration(inner) => {
                write!(
                    formatter,
                    "macos firewall declaration setup failed: {inner}"
                )
            }
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                formatter,
                "unrecognized identifier name '{unrecognized_name}' for macos firewall adapter domain '{}'",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                formatter,
                "unrecognized wire code {wire_code} for macos firewall adapter domain '{}'",
                domain.name()
            ),
            Self::EmptyIdempotencyStoreMembers => write!(
                formatter,
                "macos firewall adapter requires at least one registered idempotency-store member"
            ),
            Self::UnregisteredIdempotencyStoreMember { identifier } => write!(
                formatter,
                "idempotency-store member '{}' is not registered or disagrees with its declared identifier",
                identifier.name()
            ),
            Self::MissingRequiredStoreTable { required_table } => write!(
                formatter,
                "idempotency-store collaborator does not admit required table '{}'",
                required_table.name()
            ),
            Self::MissingRequiredStoreOperation { required_operation } => write!(
                formatter,
                "idempotency-store collaborator does not admit required operation '{}'",
                required_operation.name()
            ),
            Self::ZeroCallStartTimestamp => write!(
                formatter,
                "initial_call_started_at_unix_millis must be at least MIN_ISSUED_AT_UNIX_MILLIS"
            ),
        }
    }
}

impl Error for MacosFirewallAdapterSetupError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::FirewallDeclaration(inner) => Some(inner),
            Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::EmptyIdempotencyStoreMembers
            | Self::UnregisteredIdempotencyStoreMember { .. }
            | Self::MissingRequiredStoreTable { .. }
            | Self::MissingRequiredStoreOperation { .. }
            | Self::ZeroCallStartTimestamp => None,
        }
    }
}
