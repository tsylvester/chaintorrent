//! Closed-set identifier implementations and local/post-custody cause projections and widening for [`super`].

use super::interface::{
    MacosFirewallBackendSurface, MacosFirewallBackendSurfaceAdmissionReturn, MacosFirewallCause,
    MacosFirewallErrorConstructionError, MacosFirewallErrorDomain,
    MacosFirewallErrorDomainAdmissionReturn, MacosFirewallFailureKind,
    MacosFirewallFailureKindAdmissionReturn, MacosFirewallLocalCause,
    MacosFirewallPostCustodyCause,
};

impl MacosFirewallErrorDomain {
    /// Complete list of all [`MacosFirewallErrorDomain`] variants in strictly ascending `Ord` and nonzero `wire_code` order.
    pub const ALL: &'static [Self] = &[Self::Domain, Self::BackendSurface, Self::FailureKind];

    /// Returns the canonical lowercase snake-case spelling of this domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::BackendSurface => "backend_surface",
            Self::FailureKind => "failure_kind",
        }
    }

    /// Returns the distinct nonzero wire code of this domain (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::BackendSurface => 2_u8,
            Self::FailureKind => 3_u8,
        }
    }

    /// Admits a canonical lowercase snake-case spelling into [`MacosFirewallErrorDomain`].
    pub fn try_from_name(name: &str) -> MacosFirewallErrorDomainAdmissionReturn {
        for &variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(MacosFirewallErrorConstructionError::UnknownIdentifierName {
            domain: Self::Domain,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a canonical nonzero wire code into [`MacosFirewallErrorDomain`].
    pub fn try_from_wire_code(code: u8) -> MacosFirewallErrorDomainAdmissionReturn {
        for &variant in Self::ALL {
            if variant.wire_code() == code {
                return Ok(variant);
            }
        }
        Err(MacosFirewallErrorConstructionError::UnknownWireCode {
            domain: Self::Domain,
            unrecognized_code: code,
        })
    }
}

impl TryFrom<&str> for MacosFirewallErrorDomain {
    type Error = MacosFirewallErrorConstructionError;

    fn try_from(value: &str) -> MacosFirewallErrorDomainAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for MacosFirewallErrorDomain {
    type Error = MacosFirewallErrorConstructionError;

    fn try_from(value: u8) -> MacosFirewallErrorDomainAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl MacosFirewallBackendSurface {
    /// Complete list of all [`MacosFirewallBackendSurface`] variants in strictly ascending `Ord` and nonzero `wire_code` order.
    pub const ALL: &'static [Self] = &[
        Self::ApplicationFirewall,
        Self::PacketFilterAnchor,
        Self::IdempotencyCustody,
    ];

    /// Returns the canonical lowercase snake-case spelling of this backend surface.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ApplicationFirewall => "application_firewall",
            Self::PacketFilterAnchor => "packet_filter_anchor",
            Self::IdempotencyCustody => "idempotency_custody",
        }
    }

    /// Returns the distinct nonzero wire code of this backend surface (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ApplicationFirewall => 1_u8,
            Self::PacketFilterAnchor => 2_u8,
            Self::IdempotencyCustody => 3_u8,
        }
    }

    /// Admits a canonical lowercase snake-case spelling into [`MacosFirewallBackendSurface`].
    pub fn try_from_name(name: &str) -> MacosFirewallBackendSurfaceAdmissionReturn {
        for &variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(MacosFirewallErrorConstructionError::UnknownIdentifierName {
            domain: MacosFirewallErrorDomain::BackendSurface,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a canonical nonzero wire code into [`MacosFirewallBackendSurface`].
    pub fn try_from_wire_code(code: u8) -> MacosFirewallBackendSurfaceAdmissionReturn {
        for &variant in Self::ALL {
            if variant.wire_code() == code {
                return Ok(variant);
            }
        }
        Err(MacosFirewallErrorConstructionError::UnknownWireCode {
            domain: MacosFirewallErrorDomain::BackendSurface,
            unrecognized_code: code,
        })
    }
}

impl TryFrom<&str> for MacosFirewallBackendSurface {
    type Error = MacosFirewallErrorConstructionError;

    fn try_from(value: &str) -> MacosFirewallBackendSurfaceAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for MacosFirewallBackendSurface {
    type Error = MacosFirewallErrorConstructionError;

    fn try_from(value: u8) -> MacosFirewallBackendSurfaceAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl MacosFirewallFailureKind {
    /// Complete list of all [`MacosFirewallFailureKind`] variants in strictly ascending `Ord` and nonzero `wire_code` order.
    pub const ALL: &'static [Self] = &[
        Self::ConsentDenied,
        Self::PrivilegeRequired,
        Self::AnchorUnavailable,
        Self::RuleConflict,
        Self::CallDeadlineElapsed,
        Self::BackendCommandRejected,
        Self::DeclarationViolation,
        Self::IdempotencyStoreFault,
    ];

    /// Returns the canonical lowercase snake-case spelling of this failure kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ConsentDenied => "consent_denied",
            Self::PrivilegeRequired => "privilege_required",
            Self::AnchorUnavailable => "anchor_unavailable",
            Self::RuleConflict => "rule_conflict",
            Self::CallDeadlineElapsed => "call_deadline_elapsed",
            Self::BackendCommandRejected => "backend_command_rejected",
            Self::DeclarationViolation => "declaration_violation",
            Self::IdempotencyStoreFault => "idempotency_store_fault",
        }
    }

    /// Returns the distinct nonzero wire code of this failure kind (`0_u8` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::ConsentDenied => 1_u8,
            Self::PrivilegeRequired => 2_u8,
            Self::AnchorUnavailable => 3_u8,
            Self::RuleConflict => 4_u8,
            Self::CallDeadlineElapsed => 5_u8,
            Self::BackendCommandRejected => 6_u8,
            Self::DeclarationViolation => 7_u8,
            Self::IdempotencyStoreFault => 8_u8,
        }
    }

    /// Admits a canonical lowercase snake-case spelling into [`MacosFirewallFailureKind`].
    pub fn try_from_name(name: &str) -> MacosFirewallFailureKindAdmissionReturn {
        for &variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(MacosFirewallErrorConstructionError::UnknownIdentifierName {
            domain: MacosFirewallErrorDomain::FailureKind,
            unrecognized_name: name.to_owned(),
        })
    }

    /// Admits a canonical nonzero wire code into [`MacosFirewallFailureKind`].
    pub fn try_from_wire_code(code: u8) -> MacosFirewallFailureKindAdmissionReturn {
        for &variant in Self::ALL {
            if variant.wire_code() == code {
                return Ok(variant);
            }
        }
        Err(MacosFirewallErrorConstructionError::UnknownWireCode {
            domain: MacosFirewallErrorDomain::FailureKind,
            unrecognized_code: code,
        })
    }
}

impl TryFrom<&str> for MacosFirewallFailureKind {
    type Error = MacosFirewallErrorConstructionError;

    fn try_from(value: &str) -> MacosFirewallFailureKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for MacosFirewallFailureKind {
    type Error = MacosFirewallErrorConstructionError;

    fn try_from(value: u8) -> MacosFirewallFailureKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl MacosFirewallPostCustodyCause {
    /// Projects the closed [`MacosFirewallFailureKind`] classifying this post-custody cause.
    #[must_use]
    pub const fn failure_kind(self) -> MacosFirewallFailureKind {
        match self {
            Self::AnchorUnavailable { .. } => MacosFirewallFailureKind::AnchorUnavailable,
            Self::RuleConflict { .. } => MacosFirewallFailureKind::RuleConflict,
            Self::CallDeadlineElapsed { .. } => MacosFirewallFailureKind::CallDeadlineElapsed,
            Self::BackendCommandRejected { .. } => MacosFirewallFailureKind::BackendCommandRejected,
        }
    }

    /// Projects the closed [`MacosFirewallBackendSurface`] carried by this post-custody cause.
    #[must_use]
    pub const fn backend_surface(self) -> MacosFirewallBackendSurface {
        match self {
            Self::AnchorUnavailable { surface, .. }
            | Self::RuleConflict { surface, .. }
            | Self::CallDeadlineElapsed { surface, .. }
            | Self::BackendCommandRejected { surface, .. } => surface,
        }
    }

    /// Infallibly widens this post-custody cause into [`MacosFirewallCause`].
    #[must_use]
    pub const fn into_cause(self) -> MacosFirewallCause {
        match self {
            Self::AnchorUnavailable {
                operation,
                surface,
                os_status_code,
            } => MacosFirewallCause::AnchorUnavailable {
                operation,
                surface,
                os_status_code,
            },
            Self::RuleConflict { operation, surface } => {
                MacosFirewallCause::RuleConflict { operation, surface }
            }
            Self::CallDeadlineElapsed {
                operation,
                surface,
                deadline_millis,
            } => MacosFirewallCause::CallDeadlineElapsed {
                operation,
                surface,
                deadline_millis,
            },
            Self::BackendCommandRejected {
                operation,
                surface,
                exit_code,
            } => MacosFirewallCause::BackendCommandRejected {
                operation,
                surface,
                exit_code,
            },
        }
    }
}

impl MacosFirewallLocalCause {
    /// Projects the closed [`MacosFirewallFailureKind`] classifying this macOS-local cause.
    #[must_use]
    pub const fn failure_kind(self) -> MacosFirewallFailureKind {
        match self {
            Self::ConsentDenied { .. } => MacosFirewallFailureKind::ConsentDenied,
            Self::PrivilegeRequired { .. } => MacosFirewallFailureKind::PrivilegeRequired,
            Self::AnchorUnavailable { .. } => MacosFirewallFailureKind::AnchorUnavailable,
            Self::RuleConflict { .. } => MacosFirewallFailureKind::RuleConflict,
            Self::CallDeadlineElapsed { .. } => MacosFirewallFailureKind::CallDeadlineElapsed,
            Self::BackendCommandRejected { .. } => MacosFirewallFailureKind::BackendCommandRejected,
        }
    }

    /// Projects the closed [`MacosFirewallBackendSurface`] carried by this macOS-local cause.
    #[must_use]
    pub const fn backend_surface(self) -> MacosFirewallBackendSurface {
        match self {
            Self::ConsentDenied { surface, .. }
            | Self::PrivilegeRequired { surface, .. }
            | Self::AnchorUnavailable { surface, .. }
            | Self::RuleConflict { surface, .. }
            | Self::CallDeadlineElapsed { surface, .. }
            | Self::BackendCommandRejected { surface, .. } => surface,
        }
    }

    /// Infallibly widens this macOS-local cause into [`MacosFirewallCause`].
    #[must_use]
    pub const fn into_cause(self) -> MacosFirewallCause {
        match self {
            Self::ConsentDenied { operation, surface } => {
                MacosFirewallCause::ConsentDenied { operation, surface }
            }
            Self::PrivilegeRequired {
                operation,
                surface,
                required_scope,
            } => MacosFirewallCause::PrivilegeRequired {
                operation,
                surface,
                required_scope,
            },
            Self::AnchorUnavailable {
                operation,
                surface,
                os_status_code,
            } => MacosFirewallCause::AnchorUnavailable {
                operation,
                surface,
                os_status_code,
            },
            Self::RuleConflict { operation, surface } => {
                MacosFirewallCause::RuleConflict { operation, surface }
            }
            Self::CallDeadlineElapsed {
                operation,
                surface,
                deadline_millis,
            } => MacosFirewallCause::CallDeadlineElapsed {
                operation,
                surface,
                deadline_millis,
            },
            Self::BackendCommandRejected {
                operation,
                surface,
                exit_code,
            } => MacosFirewallCause::BackendCommandRejected {
                operation,
                surface,
                exit_code,
            },
        }
    }
}

impl MacosFirewallCause {
    /// Projects the closed [`MacosFirewallFailureKind`] classifying this cause.
    #[must_use]
    pub const fn failure_kind(&self) -> MacosFirewallFailureKind {
        match self {
            Self::ConsentDenied { .. } => MacosFirewallFailureKind::ConsentDenied,
            Self::PrivilegeRequired { .. } => MacosFirewallFailureKind::PrivilegeRequired,
            Self::AnchorUnavailable { .. } => MacosFirewallFailureKind::AnchorUnavailable,
            Self::RuleConflict { .. } => MacosFirewallFailureKind::RuleConflict,
            Self::CallDeadlineElapsed { .. } => MacosFirewallFailureKind::CallDeadlineElapsed,
            Self::BackendCommandRejected { .. } => MacosFirewallFailureKind::BackendCommandRejected,
            Self::DeclarationViolation(_) => MacosFirewallFailureKind::DeclarationViolation,
            Self::IdempotencyStoreFault(_) => MacosFirewallFailureKind::IdempotencyStoreFault,
        }
    }

    /// Projects the closed [`MacosFirewallBackendSurface`] associated with this cause.
    #[must_use]
    pub const fn backend_surface(&self) -> MacosFirewallBackendSurface {
        match self {
            Self::ConsentDenied { surface, .. }
            | Self::PrivilegeRequired { surface, .. }
            | Self::AnchorUnavailable { surface, .. }
            | Self::RuleConflict { surface, .. }
            | Self::CallDeadlineElapsed { surface, .. }
            | Self::BackendCommandRejected { surface, .. } => *surface,
            Self::DeclarationViolation(_) => MacosFirewallBackendSurface::ApplicationFirewall,
            Self::IdempotencyStoreFault(_) => MacosFirewallBackendSurface::IdempotencyCustody,
        }
    }
}
