//! Closed identifier projections, boundary admissions, and secret-free
//! `RqbitTransportDeclarationError` `Display` and `std::error::Error` implementations for [`super`].

use std::error::Error;
use std::fmt;

use super::interface::{
    RqbitDeclarationBoundField, RqbitDeclarationBoundFieldAdmissionReturn,
    RqbitTransportDeclarationDomain, RqbitTransportDeclarationDomainAdmissionReturn,
    RqbitTransportDeclarationError, RqbitTransportDeclarationScopeKind,
    RqbitTransportDeclarationScopeKindAdmissionReturn, RqbitTransportInnerFamilyKind,
    RqbitTransportInnerFamilyKindAdmissionReturn,
};

fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: RqbitTransportDeclarationDomain,
    name: &str,
) -> Result<T, RqbitTransportDeclarationError> {
    for &variant in all {
        if name_fn(variant) == name {
            return Ok(variant);
        }
    }
    Err(RqbitTransportDeclarationError::UnknownIdentifierName {
        domain,
        unrecognized_name: name.to_owned(),
    })
}

fn admit_by_wire_code<T: Copy>(
    all: &[T],
    code_fn: fn(T) -> u8,
    domain: RqbitTransportDeclarationDomain,
    wire_code: u8,
) -> Result<T, RqbitTransportDeclarationError> {
    for &variant in all {
        if code_fn(variant) == wire_code {
            return Ok(variant);
        }
    }
    Err(RqbitTransportDeclarationError::UnknownWireCode { domain, wire_code })
}

macro_rules! impl_closed_identifier_try_from {
    ($ty:ty) => {
        impl TryFrom<&str> for $ty {
            type Error = RqbitTransportDeclarationError;

            fn try_from(value: &str) -> Result<Self, Self::Error> {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = RqbitTransportDeclarationError;

            fn try_from(value: u8) -> Result<Self, Self::Error> {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl RqbitTransportDeclarationDomain {
    /// All closed [`RqbitTransportDeclarationDomain`] variants in declaration and strictly
    /// ascending wire-code order.
    pub const ALL: &'static [Self] = &[
        Self::Domain,
        Self::ScopeKind,
        Self::InnerFamily,
        Self::BoundField,
    ];

    /// Canonical lowercase snake-case spelling of this identifier domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::ScopeKind => "scope_kind",
            Self::InnerFamily => "inner_family",
            Self::BoundField => "bound_field",
        }
    }

    /// Distinct nonzero `u8` wire code for this identifier domain (`0` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::ScopeKind => 2_u8,
            Self::InnerFamily => 3_u8,
            Self::BoundField => 4_u8,
        }
    }

    /// Admits a canonical spelling into [`RqbitTransportDeclarationDomain`].
    pub fn try_from_name(name: &str) -> RqbitTransportDeclarationDomainAdmissionReturn {
        admit_by_name(
            Self::ALL,
            Self::name,
            RqbitTransportDeclarationDomain::Domain,
            name,
        )
    }

    /// Admits a nonzero `u8` wire code into [`RqbitTransportDeclarationDomain`].
    pub fn try_from_wire_code(wire_code: u8) -> RqbitTransportDeclarationDomainAdmissionReturn {
        admit_by_wire_code(
            Self::ALL,
            Self::wire_code,
            RqbitTransportDeclarationDomain::Domain,
            wire_code,
        )
    }
}
impl_closed_identifier_try_from!(RqbitTransportDeclarationDomain);

impl RqbitTransportDeclarationScopeKind {
    /// All closed [`RqbitTransportDeclarationScopeKind`] variants in declaration and strictly
    /// ascending wire-code order.
    pub const ALL: &'static [Self] = &[Self::StaticFullCapability, Self::HolderScoped];

    /// Canonical lowercase snake-case spelling of this declaration scope kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::StaticFullCapability => "static_full_capability",
            Self::HolderScoped => "holder_scoped",
        }
    }

    /// Distinct nonzero `u8` wire code for this declaration scope kind (`0` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::StaticFullCapability => 1_u8,
            Self::HolderScoped => 2_u8,
        }
    }

    /// Admits a canonical spelling into [`RqbitTransportDeclarationScopeKind`].
    pub fn try_from_name(name: &str) -> RqbitTransportDeclarationScopeKindAdmissionReturn {
        admit_by_name(
            Self::ALL,
            Self::name,
            RqbitTransportDeclarationDomain::ScopeKind,
            name,
        )
    }

    /// Admits a nonzero `u8` wire code into [`RqbitTransportDeclarationScopeKind`].
    pub fn try_from_wire_code(wire_code: u8) -> RqbitTransportDeclarationScopeKindAdmissionReturn {
        admit_by_wire_code(
            Self::ALL,
            Self::wire_code,
            RqbitTransportDeclarationDomain::ScopeKind,
            wire_code,
        )
    }
}
impl_closed_identifier_try_from!(RqbitTransportDeclarationScopeKind);

impl RqbitTransportInnerFamilyKind {
    /// All closed [`RqbitTransportInnerFamilyKind`] variants in declaration and strictly
    /// ascending wire-code order.
    pub const ALL: &'static [Self] = &[Self::Hashing];

    /// Canonical lowercase snake-case spelling of this inner verification family.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Hashing => "hashing_port",
        }
    }

    /// Distinct nonzero `u8` wire code for this inner verification family (`0` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Hashing => 1_u8,
        }
    }

    /// Admits a canonical spelling into [`RqbitTransportInnerFamilyKind`].
    pub fn try_from_name(name: &str) -> RqbitTransportInnerFamilyKindAdmissionReturn {
        admit_by_name(
            Self::ALL,
            Self::name,
            RqbitTransportDeclarationDomain::InnerFamily,
            name,
        )
    }

    /// Admits a nonzero `u8` wire code into [`RqbitTransportInnerFamilyKind`].
    pub fn try_from_wire_code(wire_code: u8) -> RqbitTransportInnerFamilyKindAdmissionReturn {
        admit_by_wire_code(
            Self::ALL,
            Self::wire_code,
            RqbitTransportDeclarationDomain::InnerFamily,
            wire_code,
        )
    }
}
impl_closed_identifier_try_from!(RqbitTransportInnerFamilyKind);

impl RqbitDeclarationBoundField {
    /// All closed [`RqbitDeclarationBoundField`] variants in declaration and strictly ascending
    /// wire-code order.
    pub const ALL: &'static [Self] = &[
        Self::PerObjectPeerLimit,
        Self::TotalPeerLimit,
        Self::CallDeadline,
        Self::RetryBackoffCeiling,
        Self::RetryAttempts,
        Self::PeerLimitOrdering,
        Self::BackoffDeadlineOrdering,
    ];

    /// Canonical lowercase snake-case spelling of this operational bound field.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PerObjectPeerLimit => "per_object_peer_limit",
            Self::TotalPeerLimit => "total_peer_limit",
            Self::CallDeadline => "call_deadline",
            Self::RetryBackoffCeiling => "retry_backoff_ceiling",
            Self::RetryAttempts => "retry_attempts",
            Self::PeerLimitOrdering => "peer_limit_ordering",
            Self::BackoffDeadlineOrdering => "backoff_deadline_ordering",
        }
    }

    /// Distinct nonzero `u8` wire code for this operational bound field (`0` reserved).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::PerObjectPeerLimit => 1_u8,
            Self::TotalPeerLimit => 2_u8,
            Self::CallDeadline => 3_u8,
            Self::RetryBackoffCeiling => 4_u8,
            Self::RetryAttempts => 5_u8,
            Self::PeerLimitOrdering => 6_u8,
            Self::BackoffDeadlineOrdering => 7_u8,
        }
    }

    /// Admits a canonical spelling into [`RqbitDeclarationBoundField`].
    pub fn try_from_name(name: &str) -> RqbitDeclarationBoundFieldAdmissionReturn {
        admit_by_name(
            Self::ALL,
            Self::name,
            RqbitTransportDeclarationDomain::BoundField,
            name,
        )
    }

    /// Admits a nonzero `u8` wire code into [`RqbitDeclarationBoundField`].
    pub fn try_from_wire_code(wire_code: u8) -> RqbitDeclarationBoundFieldAdmissionReturn {
        admit_by_wire_code(
            Self::ALL,
            Self::wire_code,
            RqbitTransportDeclarationDomain::BoundField,
            wire_code,
        )
    }
}
impl_closed_identifier_try_from!(RqbitDeclarationBoundField);

impl fmt::Display for RqbitTransportDeclarationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized identifier '{}' for declaration domain '{}'",
                unrecognized_name,
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unrecognized wire code {wire_code} for declaration domain '{}'",
                domain.name()
            ),
            Self::UnsupportedLocatorKind { locator_kind } => write!(
                f,
                "swarm locator kind '{}' is unsupported by adapter-transport-rqbit v1",
                locator_kind.name()
            ),
            Self::IncompleteCapabilitySet { capability_field } => write!(
                f,
                "static rqbit transport member declaration omits required capability '{}'",
                capability_field.name()
            ),
            Self::ScopeSettingsMismatch { scope_kind } => write!(
                f,
                "declaration scope '{}' disagrees with supplied holder scope or operational ceilings",
                scope_kind.name()
            ),
            Self::BoundViolation {
                field,
                actual,
                limit,
            } => write!(
                f,
                "declaration operational bound '{}' value {actual} violates limit {limit}",
                field.name()
            ),
            Self::HolderScopeWidening => write!(
                f,
                "narrowed holder_scope widens capability authority beyond parent declaration"
            ),
            Self::OperationalLimitWidening {
                field,
                parent_limit,
                requested_limit,
            } => write!(
                f,
                "narrowed operational bound '{}' requested {requested_limit} exceeds parent limit {parent_limit}",
                field.name()
            ),
            Self::ExecutionScopeDisallowed { execution_scope } => write!(
                f,
                "execution scope '{}' is disallowed under non_irreversible rqbit transport finality",
                execution_scope.name()
            ),
            Self::PlanLocatorUnsupported { locator_kind } => write!(
                f,
                "stage plan locator kind '{}' is unsupported by adapter-transport-rqbit v1",
                locator_kind.name()
            ),
            Self::PlanScopeRefused {
                operation_kind,
                object_kind,
                locator_kind,
                peer_dial_policy,
            } => match peer_dial_policy {
                Some(policy) => write!(
                    f,
                    "stage plan ({}, {}, {}, {}) refused by holder_scope",
                    operation_kind.name(),
                    object_kind.name(),
                    locator_kind.name(),
                    policy.name()
                ),
                None => write!(
                    f,
                    "stage plan ({}, {}, {}, none) refused by holder_scope",
                    operation_kind.name(),
                    object_kind.name(),
                    locator_kind.name()
                ),
            },
            Self::HashingSchemeMismatch {
                identifier,
                commitment_scheme_id,
            } => write!(
                f,
                "inner hashing member '{}' does not match commitment scheme '{}'",
                identifier.name(),
                commitment_scheme_id.name()
            ),
            Self::HashingRoleMissing { missing_role } => write!(
                f,
                "inner hashing member omits required object role '{}'",
                missing_role.name()
            ),
            Self::HashingCodecMissing { missing_codec } => write!(
                f,
                "inner hashing member omits required merkle codec '{}'",
                missing_codec.name()
            ),
            Self::HashingSliceCeilingTooSmall {
                required_min_bytes,
                actual_max_bytes,
            } => write!(
                f,
                "inner hashing member verified slice ceiling {actual_max_bytes} is below required minimum {required_min_bytes}"
            ),
        }
    }
}

impl Error for RqbitTransportDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::UnsupportedLocatorKind { .. }
            | Self::IncompleteCapabilitySet { .. }
            | Self::ScopeSettingsMismatch { .. }
            | Self::BoundViolation { .. }
            | Self::HolderScopeWidening
            | Self::OperationalLimitWidening { .. }
            | Self::ExecutionScopeDisallowed { .. }
            | Self::PlanLocatorUnsupported { .. }
            | Self::PlanScopeRefused { .. }
            | Self::HashingSchemeMismatch { .. }
            | Self::HashingRoleMissing { .. }
            | Self::HashingCodecMissing { .. }
            | Self::HashingSliceCeilingTooSmall { .. } => None,
        }
    }
}
